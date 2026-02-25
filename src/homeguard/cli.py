import argparse
import ipaddress
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

import joblib
import pandas as pd


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except Exception:
        return False


def norm_mac(mac: str) -> str:
    return (mac or "").strip().lower()


def safe_print(obj: dict) -> None:
    try:
        sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    except BrokenPipeError:
        raise SystemExit(0)


def list_ifaces():
    base = Path("/sys/class/net")
    if not base.exists():
        return []
    return sorted(p.name for p in base.iterdir() if p.is_dir())


def host_macs():
    out = set()
    for iface in list_ifaces():
        p = Path("/sys/class/net") / iface / "address"
        try:
            mac = norm_mac(p.read_text().strip())
            if mac:
                out.add(mac)
        except Exception:
            pass
    return out


def follow_file(path: Path, from_begin: bool, offline: bool):
    if offline and not path.exists():
        raise FileNotFoundError(f"eve.json not found: {path}")

    pos = 0
    first = True

    while True:
        try:
            with path.open("r", encoding="utf-8", errors="ignore") as f:
                if from_begin and first:
                    f.seek(0)
                else:
                    f.seek(pos)

                first = False

                while True:
                    line = f.readline()
                    if not line:
                        pos = f.tell()
                        break
                    yield line
        except FileNotFoundError:
            if offline:
                raise

        if offline:
            return

        time.sleep(0.3)


def extract_features_from_flow(e: dict):
    if e.get("event_type") != "flow":
        return None

    flow = e.get("flow", {}) or {}

    row = {
        "proto": (e.get("proto") or "").lower(),
        "app_proto": (e.get("app_proto") or "").lower(),
        "flow_state": (flow.get("state") or "").lower(),
        "src_port": int(e.get("src_port") or 0),
        "dest_port": int(e.get("dest_port") or 0),
        "pkts_toserver": int(flow.get("pkts_toserver") or 0),
        "pkts_toclient": int(flow.get("pkts_toclient") or 0),
        "bytes_toserver": int(flow.get("bytes_toserver") or 0),
        "bytes_toclient": int(flow.get("bytes_toclient") or 0),
        "flow_age": float(flow.get("age") or 0.0),
    }

    meta = {
        "timestamp": e.get("timestamp"),
        "flow_id": e.get("flow_id"),
        "src_ip": e.get("src_ip"),
        "dest_ip": e.get("dest_ip"),
        "src_port": e.get("src_port"),
        "dest_port": e.get("dest_port"),
        "proto": e.get("proto"),
        "app_proto": e.get("app_proto"),
    }

    return row, meta


def gather_candidate_macs(e: dict):
    macs = []

    if e.get("event_type") == "arp":
        arp = e.get("arp", {}) or {}
        macs.extend([arp.get("src_mac", ""), arp.get("dest_mac", "")])

    if e.get("event_type") == "dhcp":
        dhcp = e.get("dhcp", {}) or {}
        macs.extend([dhcp.get("client_mac", "")])

    ether = e.get("ether", {}) or {}
    macs.extend([ether.get("src_mac", ""), ether.get("dest_mac", "")])
    macs.extend((ether.get("src_macs", []) or []))
    macs.extend((ether.get("dest_macs", []) or []))

    out = []
    seen = set()
    for m in macs:
        m = norm_mac(m)
        if not m or m == "ff:ff:ff:ff:ff:ff":
            continue
        if m not in seen:
            seen.add(m)
            out.append(m)
    return out


def learn_ip_for_mac(e: dict, target_mac: str):
    target_mac = norm_mac(target_mac)

    if e.get("event_type") == "arp":
        arp = e.get("arp", {}) or {}
        if norm_mac(arp.get("src_mac", "")) == target_mac and is_ip(arp.get("src_ip", "")):
            return arp.get("src_ip")
        if norm_mac(arp.get("dest_mac", "")) == target_mac and is_ip(arp.get("dest_ip", "")):
            return arp.get("dest_ip")

    if e.get("event_type") == "dhcp":
        dhcp = e.get("dhcp", {}) or {}
        if norm_mac(dhcp.get("client_mac", "")) == target_mac and is_ip(dhcp.get("assigned_ip", "")):
            return dhcp.get("assigned_ip")

    ether = e.get("ether", {}) or {}
    src_ip = e.get("src_ip", "")
    dst_ip = e.get("dest_ip", "")

    if norm_mac(ether.get("src_mac", "")) == target_mac and is_ip(src_ip):
        return src_ip
    if norm_mac(ether.get("dest_mac", "")) == target_mac and is_ip(dst_ip):
        return dst_ip

    for m in (ether.get("src_macs", []) or []):
        if norm_mac(m) == target_mac and is_ip(src_ip):
            return src_ip

    for m in (ether.get("dest_macs", []) or []):
        if norm_mac(m) == target_mac and is_ip(dst_ip):
            return dst_ip

    return None


def pick_auto_target(e: dict, local_macs: set, current_mac: str | None):
    if current_mac:
        return current_mac

    for m in gather_candidate_macs(e):
        if m not in local_macs:
            return m
    return None


def suricata_action_from_alert(e: dict):
    alert = e.get("alert", {}) or {}
    verdict = e.get("verdict", {}) or {}

    return (
        alert.get("action")
        or verdict.get("action")
        or e.get("action")
        or "alert"
    )


def start_suricata_ids(iface: str, log_dir: str, config_path: str, suricata_bin: str):
    Path(log_dir).mkdir(parents=True, exist_ok=True)
    cmd = [
        suricata_bin,
        "-i", iface,
        "-l", log_dir,
        "-c", config_path,
    ]
    return subprocess.Popen(cmd)


def wait_for_file(path: Path, timeout: int = 20):
    start = time.time()
    while time.time() - start < timeout:
        if path.exists():
            return
        time.sleep(0.3)
    raise TimeoutError(f"Timed out waiting for {path}")


def cmd_list_ifaces(_args):
    for iface in list_ifaces():
        print(iface)


def cmd_monitor(args):
    pack = joblib.load(args.model)
    pipe = pack["pipeline"]
    thr = float(pack["threshold"])
    cols = pack["columns"]

    eve_path = Path(args.eve)
    local_macs = host_macs()

    current_mac = norm_mac(args.target_mac) if args.target_mac else None
    current_ip = args.target_ip if args.target_ip else None

    auto_target = (not args.target_mac and not args.target_ip)
    alerted_flows = set()
    suri_proc = None

    try:
        if args.run_suricata:
            if args.mode == "ips-ml":
                raise SystemExit(
                    "For ips-ml, configure Suricata inline separately, then run HomeGuard without --run-suricata."
                )
            if not args.iface:
                raise SystemExit("--iface is required with --run-suricata")

            safe_print({
                "event_type": "homeguard_status",
                "status": "starting_suricata_ids",
                "iface": args.iface
            })

            suri_proc = start_suricata_ids(
                iface=args.iface,
                log_dir=args.log_dir,
                config_path=args.suricata_config,
                suricata_bin=args.suricata_bin,
            )
            wait_for_file(eve_path)

            safe_print({
                "event_type": "homeguard_status",
                "status": "suricata_started",
                "mode": args.mode,
                "iface": args.iface,
                "eve": str(eve_path)
            })

        for line in follow_file(eve_path, args.from_begin, args.offline):
            line = line.strip()
            if not line:
                continue

            try:
                e = json.loads(line)
            except Exception:
                continue

            # auto-target: pick first external MAC seen on the monitored link
            if auto_target:
                picked = pick_auto_target(e, local_macs, current_mac)
                if picked and picked != current_mac:
                    current_mac = picked
                    safe_print({
                        "event_type": "homeguard_status",
                        "status": "target_selected",
                        "target_mac": current_mac
                    })

            # if we know the MAC, keep learning current IP dynamically
            if current_mac:
                learned_ip = learn_ip_for_mac(e, current_mac)
                if learned_ip and learned_ip != current_ip:
                    current_ip = learned_ip
                    safe_print({
                        "event_type": "homeguard_status",
                        "status": "target_ip_updated",
                        "target_mac": current_mac,
                        "current_ip": current_ip
                    })

            et = e.get("event_type")

            # Suricata-first: if there's an alert on a flow, mark it as confirmed
            if et == "alert":
                flow_id = e.get("flow_id")
                action = suricata_action_from_alert(e)

                if flow_id is not None:
                    alerted_flows.add(flow_id)

                # Only emit alerts related to target once target IP is known
                if current_ip:
                    if not (e.get("src_ip") == current_ip or e.get("dest_ip") == current_ip):
                        continue

                safe_print({
                    "event_type": "suricata_alert",
                    "mode": args.mode,
                    "suricata_action": action,
                    "flow_id": flow_id,
                    "src_ip": e.get("src_ip"),
                    "dest_ip": e.get("dest_ip"),
                    "signature": (e.get("alert", {}) or {}).get("signature", ""),
                    "severity": (e.get("alert", {}) or {}).get("severity", ""),
                    "target_ip": current_ip or ""
                })
                continue

            # ML only sees flow events that Suricata did NOT confirm
            if et != "flow":
                continue

            # filter to target device once known
            if current_ip:
                if not (e.get("src_ip") == current_ip or e.get("dest_ip") == current_ip):
                    continue
            elif current_mac:
                # we know MAC but not IP yet; wait until IP is learned
                continue
            elif args.target_ip:
                if not (e.get("src_ip") == args.target_ip or e.get("dest_ip") == args.target_ip):
                    continue

            flow_id = e.get("flow_id")
            if flow_id in alerted_flows:
                # confirmed by Suricata already -> skip ML
                continue

            out = extract_features_from_flow(e)
            if not out:
                continue

            row, meta = out
            df = pd.DataFrame([row])[cols]
            score = float(pipe.decision_function(df).ravel()[0])

            if score < thr:
                safe_print({
                    "event_type": "ml_alert",
                    "mode": args.mode,
                    "decision": "SUSPICIOUS",
                    "score": score,
                    "threshold": thr,
                    "target_mac": current_mac or "",
                    "target_ip": current_ip or "",
                    "monitor_iface": args.iface or "",
                    **meta
                })

    finally:
        if suri_proc and suri_proc.poll() is None:
            try:
                suri_proc.send_signal(signal.SIGINT)
                suri_proc.wait(timeout=5)
            except Exception:
                suri_proc.kill()


def main():
    parser = argparse.ArgumentParser(prog="homeguard")
    sub = parser.add_subparsers(dest="command", required=True)

    p_if = sub.add_parser("list-ifaces", help="List system network interfaces")
    p_if.set_defaults(func=cmd_list_ifaces)

    p_mon = sub.add_parser("monitor", help="Suricata-first hybrid monitor")
    p_mon.add_argument("--mode", choices=["ids-ml", "ips-ml"], default="ids-ml")
    p_mon.add_argument("--iface", default="")
    p_mon.add_argument("--eve", default="/var/log/suricata/eve.json")
    p_mon.add_argument("--model", default="ml/ocsvm.joblib")
    p_mon.add_argument("--target-ip", default="")
    p_mon.add_argument("--target-mac", default="")
    p_mon.add_argument("--run-suricata", action="store_true", help="Start Suricata in IDS mode only")
    p_mon.add_argument("--suricata-bin", default="suricata")
    p_mon.add_argument("--suricata-config", default="/etc/suricata/suricata.yaml")
    p_mon.add_argument("--log-dir", default="/var/log/suricata")
    p_mon.add_argument("--from-begin", action="store_true")
    p_mon.add_argument("--offline", action="store_true")
    p_mon.set_defaults(func=cmd_monitor)

    args = parser.parse_args()

    if args.command == "monitor":
        args.target_ip = args.target_ip.strip()
        args.target_mac = args.target_mac.strip().lower()
        args.iface = args.iface.strip()

        if args.target_ip and args.target_mac:
            raise SystemExit("Use either --target-ip OR --target-mac, not both.")

    args.func(args)


if __name__ == "__main__":
    main()
