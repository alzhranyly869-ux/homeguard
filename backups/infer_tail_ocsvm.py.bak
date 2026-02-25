import argparse, json, time, sys
from pathlib import Path
import pandas as pd
import joblib

def extract_flow_row(e: dict):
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

def safe_print(obj: dict):
    try:
        sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    except BrokenPipeError:
        raise SystemExit(0)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eve", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--cam-ip", default="")
    ap.add_argument("--from-begin", action="store_true")
    ap.add_argument("--offline", action="store_true")
    args = ap.parse_args()

    pack = joblib.load(args.model)
    pipe = pack["pipeline"]
    thr = float(pack["threshold"])
    cols = pack["columns"]

    eve_path = Path(args.eve)

    for line in follow_file(eve_path, args.from_begin, args.offline):
        line = line.strip()
        if not line:
            continue
        try:
            e = json.loads(line)
        except Exception:
            continue

        if args.cam_ip:
            if not (e.get("src_ip") == args.cam_ip or e.get("dest_ip") == args.cam_ip):
                continue

        out = extract_flow_row(e)
        if not out:
            continue
        row, meta = out

        df = pd.DataFrame([row])[cols]
        score = float(pipe.decision_function(df).ravel()[0])  # أعلى = طبيعي
        if score < thr:
            alert = {
                "event_type": "ml_alert",
                "decision": "SUSPICIOUS",
                "score": score,
                "threshold": thr,
                **meta
            }
            safe_print(alert)

if __name__ == "__main__":
    main()
