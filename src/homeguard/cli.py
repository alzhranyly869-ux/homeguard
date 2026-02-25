import argparse
import ipaddress
import json
import sys
import time
from pathlib import Path
from typing import Optional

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


def event_has_mac(e: dict, target_mac: str) -> bool:
    target_mac = norm_mac(target_mac)

    if e.get("event_type") == "arp":
        arp = e.get("arp", {}) or {}
        if norm_mac(arp.get("src_mac", "")) == target_mac:
            return True
        if norm_mac(arp.get("dest_mac", "")) == target_mac:
            return True

    ether = e.get("ether", {}) or {}

    if norm_mac(ether.get("src_mac", "")) == target_mac:
        return True
    if norm_mac(ether.get("dest_mac", "")) == target_mac:
        return True

    for m in (ether.get("src_macs", []) or []):
        if norm_mac(m) == target_mac:
            return True

    for m in (ether.get("dest_macs", []) or []):
        if norm_mac(m) == target_mac:
            return True

    return False


def learn_ip_from_event(e: dict, target_mac: str) -> Optional[str]:
    target_mac = norm_mac(target_mac)

    if e.get("event_type") == "arp":
        arp = e.get("arp", {}) or {}
        src_mac = norm_mac(arp.get("src_mac", ""))
        dst_mac = norm_mac(arp.get("dest_mac", ""))
        src_ip = arp.get("src_ip", "")
        dst_ip = arp.get("dest_ip", "")

        if src_mac == target_mac and is_ip(src_ip):
            return src_ip
        if dst_mac == target_mac and is_ip(dst_ip):
            return dst_ip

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


def cmd_monitor(args):
    pack = joblib.load(args.model)
    pipe = pack["pipeline"]
    thr = float(pack["threshold"])
    cols = pack["columns"]

    eve_path = Path(args.eve)
    current_ip = args.target_ip if args.target_ip else None

    for line in follow_file(eve_path, args.from_begin, args.offline):
        line = line.strip()
        if not line:
            continue

        try:
            e = json.loads(line)
        except Exception:
            continue

        # Dynamic mode: target by MAC
        if args.target_mac:
            if event_has_mac(e, args.target_mac):
                learned_ip = learn_ip_from_event(e, args.target_mac)
                if learned_ip and learned_ip != current_ip:
                    current_ip = learned_ip
                    safe_print({
                        "event_type": "homeguard_status",
                        "target_mac": args.target_mac,
                        "current_ip": current_ip
                    })

            # We only score flow events
            if e.get("event_type") != "flow":
                continue

            # If we learned an IP, only score traffic for that device
            if current_ip and not (e.get("src_ip") == current_ip or e.get("dest_ip") == current_ip):
                continue

            # If we still don't know the current IP, skip until discovered
            if not current_ip:
                continue

        # Static mode: target by IP
        elif args.target_ip:
            if e.get("event_type") != "flow":
                continue
            if not (e.get("src_ip") == args.target_ip or e.get("dest_ip") == args.target_ip):
                continue

        # No filter: score all flows
        else:
            if e.get("event_type") != "flow":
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
                "decision": "SUSPICIOUS",
                "score": score,
                "threshold": thr,
                "target_ip": current_ip or args.target_ip or "",
                **meta
            })


def main():
    parser = argparse.ArgumentParser(prog="homeguard")
    sub = parser.add_subparsers(dest="command", required=True)

    monitor = sub.add_parser("monitor", help="Monitor Suricata EVE and emit ML alerts (alert-only)")
    monitor.add_argument("--eve", default="/var/log/suricata/eve.json")
    monitor.add_argument("--model", default="ml/ocsvm.joblib")
    monitor.add_argument("--target-ip", default="")
    monitor.add_argument("--target-mac", default="")
    monitor.add_argument("--from-begin", action="store_true")
    monitor.add_argument("--offline", action="store_true")
    monitor.set_defaults(func=cmd_monitor)

    args = parser.parse_args()
    args.target_ip = args.target_ip.strip()
    args.target_mac = args.target_mac.strip().lower()

    if args.target_ip and args.target_mac:
        raise SystemExit("Use either --target-ip OR --target-mac, not both.")

    args.func(args)


if __name__ == "__main__":
    main()
