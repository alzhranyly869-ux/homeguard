import argparse
from pathlib import Path
import numpy as np
import pandas as pd
import joblib

from sklearn.svm import OneClassSVM
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--out", default="ml/ocsvm.joblib")
    ap.add_argument("--nu", type=float, default=0.02)
    ap.add_argument("--gamma", default="scale")
    ap.add_argument("--quantile", type=float, default=0.02)
    ap.add_argument("--max-rows", type=int, default=20000)
    args = ap.parse_args()

    df = pd.read_csv(args.csv)
    if df.empty:
        raise SystemExit("CSV empty: تأكد eve.json فيه flows وأن cam-ip صحيح (أو احذف الفلتر).")

    cat_cols = ["proto", "app_proto", "flow_state"]
    num_cols = ["src_port","dest_port","pkts_toserver","pkts_toclient","bytes_toserver","bytes_toclient","flow_age"]
    cols = cat_cols + num_cols

    X = df[cols].copy()

    if args.max_rows and len(X) > args.max_rows:
        X = X.sample(n=args.max_rows, random_state=42).reset_index(drop=True)

    pre = ColumnTransformer(
        transformers=[
            ("cat", Pipeline(steps=[
                ("imp", SimpleImputer(strategy="most_frequent")),
                ("oh", OneHotEncoder(handle_unknown="ignore"))
            ]), cat_cols),
            ("num", Pipeline(steps=[
                ("imp", SimpleImputer(strategy="median")),
                ("sc", StandardScaler())
            ]), num_cols),
        ],
        remainder="drop",
        sparse_threshold=0.3
    )

    gamma = args.gamma
    if gamma not in ("scale", "auto"):
        gamma = float(gamma)

    ocsvm = OneClassSVM(kernel="rbf", nu=args.nu, gamma=gamma)

    pipe = Pipeline(steps=[("pre", pre), ("ocsvm", ocsvm)])

    n = len(X)
    idx = np.arange(n)
    np.random.seed(42)
    np.random.shuffle(idx)
    cut = int(0.8 * n)
    tr, va = idx[:cut], idx[cut:]

    pipe.fit(X.iloc[tr])

    # decision_function: أعلى = طبيعي
    val_scores = pipe.decision_function(X.iloc[va]).ravel()
    thr = float(np.quantile(val_scores, args.quantile))

    pack = {
        "pipeline": pipe,
        "threshold": thr,
        "quantile": args.quantile,
        "nu": args.nu,
        "gamma": args.gamma,
        "columns": cols,
        "meta": {"rows": int(n), "train_rows": int(len(tr)), "val_rows": int(len(va))}
    }

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pack, args.out)

    print(f"[OK] saved: {args.out}")
    print(f"[OK] meta: {pack['meta']}")
    print(f"[OK] nu={args.nu} gamma={args.gamma} threshold={thr:.6f} (q={args.quantile})")

if __name__ == "__main__":
    main()
