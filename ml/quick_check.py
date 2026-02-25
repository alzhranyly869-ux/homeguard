import argparse, joblib
import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--csv", required=True)
ap.add_argument("--model", required=True)
args = ap.parse_args()

pack = joblib.load(args.model)
pipe = pack["pipeline"]
thr = float(pack["threshold"])
cols = pack["columns"]

df = pd.read_csv(args.csv)[cols]
scores = pipe.decision_function(df).ravel()
anom = scores < thr

print(f"rows={len(df)} anomalies={anom.sum()} anomaly_rate={(anom.mean()*100):.2f}%")
print(f"score min/mean/max = {scores.min():.4f} / {scores.mean():.4f} / {scores.max():.4f}")
print(f"threshold={thr:.6f}")
