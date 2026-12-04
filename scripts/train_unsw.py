"""Train and benchmark CyberFluxAI ML Threat Detector on the real UNSW-NB15 dataset."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OrdinalEncoder

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT_DIR / "data" / "unsw_nb15" / "UNSW_NB15_training-set.csv"
MODEL_DIR = ROOT_DIR / "data" / "models"

UNSW_CAT_COLS = ["proto", "service", "state"]
UNSW_NUM_COLS = [
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "sttl",
    "dttl",
    "sload",
    "dload",
    "sloss",
    "dloss",
    "sinpkt",
    "dinpkt",
    "sjit",
    "djit",
    "swin",
    "dwin",
    "tcprtt",
    "synack",
    "ackdat",
    "smean",
    "dmean",
    "trans_depth",
    "response_body_len",
    "ct_srv_src",
    "ct_state_ttl",
    "ct_dst_ltm",
    "ct_src_dport_ltm",
    "ct_dst_sport_ltm",
    "ct_dst_src_ltm",
    "is_ftp_login",
    "ct_ftp_cmd",
    "ct_flw_http_mthd",
    "ct_src_ltm",
    "ct_srv_dst",
    "is_sm_ips_ports",
]
UNSW_FEATURE_COLS = UNSW_CAT_COLS + UNSW_NUM_COLS


def main() -> None:
    if not DATA_PATH.exists():
        raise FileNotFoundError(
            f"UNSW-NB15 CSV not found at {DATA_PATH}. Download Mouwiya/UNSW-NB15 first."
        )

    t0 = time.time()
    df = pd.read_csv(DATA_PATH)
    df["attack_cat"] = df["attack_cat"].fillna("Normal").astype(str).str.strip()
    for col in UNSW_CAT_COLS:
        df[col] = df[col].fillna("-").astype(str)
    for col in UNSW_NUM_COLS:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)

    X_raw = df[UNSW_FEATURE_COLS].copy()
    y_cat = df["attack_cat"].values
    y_bin = df["label"].astype(int).values

    idx_all = np.arange(len(df))
    idx_train, idx_test = train_test_split(
        idx_all, test_size=0.2, random_state=42, stratify=y_cat
    )

    encoder = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
    X_train = X_raw.iloc[idx_train].copy()
    X_test = X_raw.iloc[idx_test].copy()
    X_train[UNSW_CAT_COLS] = encoder.fit_transform(X_train[UNSW_CAT_COLS])
    X_test[UNSW_CAT_COLS] = encoder.transform(X_test[UNSW_CAT_COLS])

    X_train_np = X_train.to_numpy(dtype=np.float32)
    X_test_np = X_test.to_numpy(dtype=np.float32)
    y_train_cat = y_cat[idx_train]
    y_test_cat = y_cat[idx_test]
    y_test_bin = y_bin[idx_test]

    clf = RandomForestClassifier(
        n_estimators=120,
        max_depth=22,
        min_samples_leaf=2,
        n_jobs=-1,
        random_state=42,
        class_weight="balanced_subsample",
    )
    clf.fit(X_train_np, y_train_cat)

    preds_cat = clf.predict(X_test_np)
    probs = clf.predict_proba(X_test_np)
    classes = list(clf.classes_)
    normal_idx = classes.index("Normal")
    attack_probs = 1.0 - probs[:, normal_idx]
    preds_bin = (attack_probs >= 0.5).astype(int)

    # Normal baseline vector for XAI marginal feature attributions
    normal_mask = y_train_cat == "Normal"
    normal_baseline = np.median(X_train_np[normal_mask], axis=0)

    metrics: Dict[str, Any] = {
        "dataset": "Mouwiya/UNSW-NB15 (UNSW_NB15_training-set.csv)",
        "total_rows": int(len(df)),
        "train_rows": int(len(idx_train)),
        "test_rows": int(len(idx_test)),
        "num_features": len(UNSW_FEATURE_COLS),
        "binary_detection": {
            "accuracy": round(float(accuracy_score(y_test_bin, preds_bin)), 4),
            "precision": round(float(precision_score(y_test_bin, preds_bin)), 4),
            "recall": round(float(recall_score(y_test_bin, preds_bin)), 4),
            "f1": round(float(f1_score(y_test_bin, preds_bin)), 4),
            "roc_auc": round(float(roc_auc_score(y_test_bin, attack_probs)), 4),
        },
        "multiclass_attack_cat": {
            "accuracy": round(float(accuracy_score(y_test_cat, preds_cat)), 4),
            "weighted_f1": round(float(f1_score(y_test_cat, preds_cat, average="weighted")), 4),
            "macro_f1": round(float(f1_score(y_test_cat, preds_cat, average="macro")), 4),
            "macro_precision": round(
                float(precision_score(y_test_cat, preds_cat, average="macro", zero_division=0)), 4
            ),
            "macro_recall": round(
                float(recall_score(y_test_cat, preds_cat, average="macro", zero_division=0)), 4
            ),
        },
        "training_seconds": round(time.time() - t0, 2),
    }

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    bundle = {
        "model": clf,
        "encoder": encoder,
        "feature_cols": UNSW_FEATURE_COLS,
        "cat_cols": UNSW_CAT_COLS,
        "num_cols": UNSW_NUM_COLS,
        "normal_baseline": normal_baseline,
        "metrics": metrics,
    }
    joblib.dump(bundle, MODEL_DIR / "unsw_rf_model.joblib", compress=3)
    (MODEL_DIR / "unsw_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    # Export a clean 12-row test sample CSV (attacks + normal) for Streamlit CSV upload demos
    test_df = df.iloc[idx_test].copy()
    sample_parts = [
        test_df[test_df["attack_cat"] == cat].head(2)
        for cat in ["Normal", "Exploits", "DoS", "Reconnaissance", "Backdoor", "Generic"]
        if (test_df["attack_cat"] == cat).any()
    ]
    sample_df = pd.concat(sample_parts, ignore_index=True)
    sample_df.drop(columns=["attack_cat", "label"], errors="ignore").to_csv(
        ROOT_DIR / "data" / "unsw_sample_flows.csv", index=False
    )

    print(json.dumps(metrics, indent=2))
    print("\nPer-class report:")
    print(classification_report(y_test_cat, preds_cat, zero_division=0))


if __name__ == "__main__":
    main()
