import argparse, json
from pathlib import Path
import pandas as pd

def extract_row(e: dict):
    if e.get("event_type") != "flow":
        return None
    flow = e.get("flow", {}) or {}
    return {
        "src_ip": e.get("src_ip", ""),
        "dest_ip": e.get("dest_ip", ""),
        "src_port": int(e.get("src_port") or 0),
        "dest_port": int(e.get("dest_port") or 0),

        "proto": (e.get("proto") or "").lower(),
        "app_proto": (e.get("app_proto") or "").lower(),
        "flow_state": (flow.get("state") or "").lower(),

        "pkts_toserver": int(flow.get("pkts_toserver") or 0),
        "pkts_toclient": int(flow.get("pkts_toclient") or 0),
        "bytes_toserver": int(flow.get("bytes_toserver") or 0),
        "bytes_toclient": int(flow.get("bytes_toclient") or 0),
        "flow_age": float(flow.get("age") or 0.0),
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--eve", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cam-ip", default="")
    args = ap.parse_args()

    rows = []
    with Path(args.eve).open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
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

            r = extract_row(e)
            if r:
                rows.append(r)

    df = pd.DataFrame(rows)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(args.out, index=False)
    print(f"[OK] wrote {len(df)} rows -> {args.out}")

if __name__ == "__main__":
    main()
