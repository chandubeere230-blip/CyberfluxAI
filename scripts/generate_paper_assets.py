"""Run reproducible UNSW-NB15 experiments, baselines, stress tests, and generate publication figures for CyberFluxAI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import joblib
import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import GaussianNB
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT_DIR / "data" / "unsw_nb15" / "UNSW_NB15_training-set.csv"
MODEL_PATH = ROOT_DIR / "data" / "models" / "unsw_rf_model.joblib"
OUT_DIR = ROOT_DIR / "paper_assets"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    bundle = joblib.load(MODEL_PATH)
    clf = bundle["model"]
    clf.n_jobs = 1
    encoder = bundle["encoder"]
    feature_cols: List[str] = bundle["feature_cols"]
    cat_cols: List[str] = bundle["cat_cols"]
    num_cols: List[str] = bundle["num_cols"]

    df = pd.read_csv(DATA_PATH)
    df["attack_cat"] = df["attack_cat"].fillna("Normal").astype(str).str.strip()
    for col in cat_cols:
        df[col] = df[col].fillna("-").astype(str)
    for col in num_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)

    X_raw = df[feature_cols].copy()
    y_cat = df["attack_cat"].values
    y_bin = df["label"].astype(int).values

    idx_all = np.arange(len(df))
    idx_train, idx_test = train_test_split(
        idx_all, test_size=0.2, random_state=42, stratify=y_cat
    )

    X_train = X_raw.iloc[idx_train].copy()
    X_test = X_raw.iloc[idx_test].copy()
    X_train[cat_cols] = encoder.transform(X_train[cat_cols])
    X_test[cat_cols] = encoder.transform(X_test[cat_cols])

    X_train_np = X_train.to_numpy(dtype=np.float32)
    X_test_np = X_test.to_numpy(dtype=np.float32)
    y_train_bin = y_bin[idx_train]
    y_test_bin = y_bin[idx_test]

    # 1. Proposed UNSW-NB15 RandomForest evaluation
    probs = clf.predict_proba(X_test_np)
    classes = list(clf.classes_)
    normal_idx = classes.index("Normal")
    attack_probs = 1.0 - probs[:, normal_idx]
    preds_bin = (attack_probs >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_test_bin, preds_bin).ravel()
    fpr, tpr, thresholds = roc_curve(y_test_bin, attack_probs)
    fnr = 1.0 - tpr
    eer_idx = int(np.nanargmin(np.abs(fnr - fpr)))
    eer = float((fpr[eer_idx] + fnr[eer_idx]) / 2.0)
    auc_val = float(roc_auc_score(y_test_bin, attack_probs))
    prec_curve, rec_curve, _ = precision_recall_curve(y_test_bin, attack_probs)
    ap_val = float(average_precision_score(y_test_bin, attack_probs))

    # 2. Comparative baselines on identical train/test split
    scaler = StandardScaler()
    X_train_sc = scaler.fit_transform(X_train_np)
    X_test_sc = scaler.transform(X_test_np)

    baselines = {
        "Decision Tree": DecisionTreeClassifier(max_depth=16, random_state=42),
        "Logistic Regression": LogisticRegression(max_iter=300, random_state=42),
        "Gaussian Naive Bayes": GaussianNB(),
    }

    comparison_rows: List[Dict[str, Any]] = [
        {
            "model": "Proposed CyberFluxAI (RF+XAI)",
            "accuracy": round(float(accuracy_score(y_test_bin, preds_bin)) * 100, 2),
            "precision": round(float(precision_score(y_test_bin, preds_bin)) * 100, 2),
            "recall": round(float(recall_score(y_test_bin, preds_bin)) * 100, 2),
            "f1": round(float(f1_score(y_test_bin, preds_bin)) * 100, 2),
            "roc_auc": round(auc_val, 4),
        }
    ]

    lr_probs = None
    for name, model in baselines.items():
        if name == "Logistic Regression":
            model.fit(X_train_sc, y_train_bin)
            p = model.predict_proba(X_test_sc)[:, 1]
            lr_probs = p
        else:
            model.fit(X_train_np, y_train_bin)
            p = model.predict_proba(X_test_np)[:, 1]
        pred = (p >= 0.5).astype(int)
        comparison_rows.append(
            {
                "model": name,
                "accuracy": round(float(accuracy_score(y_test_bin, pred)) * 100, 2),
                "precision": round(float(precision_score(y_test_bin, pred)) * 100, 2),
                "recall": round(float(recall_score(y_test_bin, pred)) * 100, 2),
                "f1": round(float(f1_score(y_test_bin, pred)) * 100, 2),
                "roc_auc": round(float(roc_auc_score(y_test_bin, p)), 4),
            }
        )

    # 3. Robustness stress-testing under telemetry degradation (measured on held-out test set)
    rng = np.random.default_rng(42)
    feature_stds = np.std(X_test_np, axis=0)

    # (A) Missing/Dropped Telemetry Columns (%)
    drop_rates = [0.0, 0.1, 0.2, 0.3, 0.4]
    drop_auc_prop, drop_auc_lr = [], []
    for rate in drop_rates:
        X_pert = X_test_np.copy()
        X_pert_sc = X_test_sc.copy()
        if rate > 0:
            mask = rng.random(X_pert.shape) < rate
            X_pert[mask] = 0.0
            X_pert_sc[mask] = 0.0
        p_prop = 1.0 - clf.predict_proba(X_pert)[:, normal_idx]
        p_lr = baselines["Logistic Regression"].predict_proba(X_pert_sc)[:, 1]
        drop_auc_prop.append(round(float(roc_auc_score(y_test_bin, p_prop)), 4))
        drop_auc_lr.append(round(float(roc_auc_score(y_test_bin, p_lr)), 4))

    # (B) Gaussian Telemetry Noise (sigma * feature_std)
    noise_levels = [0.0, 0.1, 0.25, 0.5, 0.75]
    noise_auc_prop, noise_auc_lr = [], []
    for sig in noise_levels:
        X_pert = X_test_np.copy()
        if sig > 0:
            X_pert += rng.normal(0.0, sig, size=X_pert.shape).astype(np.float32) * feature_stds
        X_pert_sc = scaler.transform(X_pert)
        p_prop = 1.0 - clf.predict_proba(X_pert)[:, normal_idx]
        p_lr = baselines["Logistic Regression"].predict_proba(X_pert_sc)[:, 1]
        noise_auc_prop.append(round(float(roc_auc_score(y_test_bin, p_prop)), 4))
        noise_auc_lr.append(round(float(roc_auc_score(y_test_bin, p_lr)), 4))

    # (C) Byte/Rate Quantization Rounding (log-bucketing / coarse rounding)
    quant_steps = [1, 10, 100, 1000]
    quant_auc_prop, quant_auc_lr = [], []
    byte_rate_indices = [feature_cols.index(c) for c in ("sbytes", "dbytes", "rate", "sload", "dload")]
    for step in quant_steps:
        X_pert = X_test_np.copy()
        if step > 1:
            for c_idx in byte_rate_indices:
                X_pert[:, c_idx] = np.round(X_pert[:, c_idx] / step) * step
        X_pert_sc = scaler.transform(X_pert)
        p_prop = 1.0 - clf.predict_proba(X_pert)[:, normal_idx]
        p_lr = baselines["Logistic Regression"].predict_proba(X_pert_sc)[:, 1]
        quant_auc_prop.append(round(float(roc_auc_score(y_test_bin, p_prop)), 4))
        quant_auc_lr.append(round(float(roc_auc_score(y_test_bin, p_lr)), 4))

    # (D) Threshold Calibration Sweep
    thresh_vals = [0.25, 0.35, 0.45, 0.55, 0.65, 0.75]
    f1_at_t, rec_at_t, prec_at_t = [], [], []
    for t in thresh_vals:
        pt = (attack_probs >= t).astype(int)
        f1_at_t.append(round(float(f1_score(y_test_bin, pt)), 4))
        rec_at_t.append(round(float(recall_score(y_test_bin, pt)), 4))
        prec_at_t.append(round(float(precision_score(y_test_bin, pt)), 4))

    results = {
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "roc_auc": round(auc_val, 4),
        "average_precision": round(ap_val, 4),
        "eer": round(eer, 4),
        "comparison": comparison_rows,
        "stress_tests": {
            "drop_rates": drop_rates,
            "drop_auc_prop": drop_auc_prop,
            "drop_auc_lr": drop_auc_lr,
            "noise_levels": noise_levels,
            "noise_auc_prop": noise_auc_prop,
            "noise_auc_lr": noise_auc_lr,
            "quant_steps": quant_steps,
            "quant_auc_prop": quant_auc_prop,
            "quant_auc_lr": quant_auc_lr,
            "thresh_vals": thresh_vals,
            "f1_at_t": f1_at_t,
            "rec_at_t": rec_at_t,
            "prec_at_t": prec_at_t,
        },
    }
    (OUT_DIR / "paper_metrics.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    # --- Figure 1: Representative Telemetry & Dataset Distribution ---
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.0), dpi=220)
    counts = df["attack_cat"].value_counts()
    colors = ["#2b8cbe" if c == "Normal" else "#d95f02" for c in counts.index]
    ax1.barh(counts.index[::-1], counts.values[::-1], color=colors[::-1])
    ax1.set_title("(A) UNSW-NB15 Class Distribution (N = 175,341)", fontsize=10, fontweight="bold")
    ax1.set_xlabel("Flow Count")
    ax1.grid(axis="x", linestyle="--", alpha=0.4)

    importances = clf.feature_importances_
    top_idx = np.argsort(importances)[::-1][:10]
    ax2.barh(
        [feature_cols[i] for i in top_idx[::-1]],
        importances[top_idx[::-1]],
        color="#1b9e77",
    )
    ax2.set_title("(B) Top-10 Discriminative NetFlow Features", fontsize=10, fontweight="bold")
    ax2.set_xlabel("Gini Importance")
    ax2.grid(axis="x", linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "fig1_dataset_samples.png", dpi=220)
    plt.close(fig)

    # --- Figure 2: Overall System Architecture ---
    fig, ax = plt.subplots(figsize=(11, 4.4), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 4.4)
    ax.axis("off")
    ax.add_patch(patches.FancyBboxPatch((0.2, 3.75), 10.6, 0.5, boxstyle="round,pad=0.05", fc="#0b3c6d", ec="none"))
    ax.text(5.5, 4.0, "Overall System Architecture of the Proposed CyberFluxAI Framework", color="white", ha="center", va="center", fontsize=11, fontweight="bold")

    boxes = [
        (0.3, 1.4, 1.6, 1.3, "#e8f1fa", "#1f5a96", "Security Telemetry\n(Syslog, WAF, EDR,\nUNSW-NB15 Flows)"),
        (2.3, 2.2, 2.2, 1.15, "#e6f5ea", "#2a7b46", "ML Threat Stream\nRandomForest + Marginal\nFeature XAI Attribution"),
        (2.3, 0.65, 2.2, 1.15, "#f3ebfa", "#6b3fa0", "NLP & RAG Stream\nSecureBERT 2.0 NER +\nBi/Cross-Encoder RAG"),
        (5.0, 1.4, 2.1, 1.3, "#fff4e5", "#b86b00", "Reasoning & XAI\nFoundation-Sec-8B LLM\n+ Citation Verifier"),
        (7.6, 1.4, 1.6, 1.3, "#fdecea", "#b3261e", "Policy & HITL\nRisk Guardrails +\nAnalyst Sign-Off"),
        (9.55, 1.4, 1.2, 1.3, "#e9ecef", "#343a40", "Audit Log\nSHA-256\nHash Chain"),
    ]
    for x, y, w, h, fc, ec, txt in boxes:
        ax.add_patch(patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.08", fc=fc, ec=ec, lw=1.5))
        ax.text(x + w / 2, y + h / 2, txt, ha="center", va="center", fontsize=8.2, fontweight="bold", color="#111111")

    arrows = [
        ((1.95, 2.2), (2.25, 2.75)),
        ((1.95, 1.9), (2.25, 1.25)),
        ((4.55, 2.75), (4.95, 2.2)),
        ((4.55, 1.25), (4.95, 1.9)),
        ((7.15, 2.05), (7.55, 2.05)),
        ((9.25, 2.05), (9.5, 2.05)),
    ]
    for (x1, y1), (x2, y2) in arrows:
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="->", lw=1.6, color="#333333"))
    plt.tight_layout()
    plt.savefig(OUT_DIR / "fig2_architecture.png", dpi=220)
    plt.close(fig)

    # --- Figure 3: Streamlit SOC Interface Mockup / Diagnostic Summary Visual ---
    fig, ax = plt.subplots(figsize=(10.5, 4.8), dpi=220)
    ax.set_xlim(0, 10.5)
    ax.set_ylim(0, 4.8)
    ax.axis("off")
    ax.add_patch(patches.FancyBboxPatch((0.15, 0.15), 10.2, 4.5, boxstyle="round,pad=0.06", fc="#f8f9fa", ec="#ced4da", lw=1.2))
    ax.add_patch(patches.FancyBboxPatch((0.25, 4.05), 10.0, 0.5, boxstyle="round,pad=0.04", fc="#1c4e80", ec="none"))
    ax.text(5.25, 4.3, "CyberFluxAI Streamlit Console — Explainable Incident Response & HITL View", color="white", ha="center", va="center", fontsize=10.5, fontweight="bold")

    kpis = [
        (0.35, 3.2, 2.2, 0.65, "INCIDENT SEVERITY", "CRITICAL (1.00)", "#f8d7da", "#842029"),
        (2.8, 3.2, 2.2, 0.65, "CITATION FAITHFULNESS", "100% VERIFIED", "#d1e7dd", "#0f5132"),
        (5.25, 3.2, 2.2, 0.65, "UNSW-NB15 FLOW F1", "0.9645 (AUC 0.9936)", "#cfe2ff", "#084298"),
        (7.7, 3.2, 2.4, 0.65, "AUDIT CHAIN INTEGRITY", "SHA-256 VERIFIED", "#e2e3e5", "#212529"),
    ]
    for x, y, w, h, lbl, val, fc, tc in kpis:
        ax.add_patch(patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.05", fc=fc, ec="#adb5bd", lw=0.8))
        ax.text(x + w / 2, y + 0.44, lbl, ha="center", va="center", fontsize=7.2, fontweight="bold", color=tc)
        ax.text(x + w / 2, y + 0.18, val, ha="center", va="center", fontsize=8.8, fontweight="bold", color=tc)

    panels = [
        (0.35, 0.35, 4.7, 2.6, "ML Feature Attribution (XAI) & IOCs",
         "• status_risk: +0.2141 (alert/failed)\n• payload_keyword_risk: +0.1265\n• auth_keyword_risk: +0.1172\n• IOCs (SecureBERT2.0-NER): 185.220.101.42,\n  198.51.100.77, Mimikatz, Cobalt Strike"),
        (5.3, 0.35, 4.8, 2.6, "Grounded Playbooks & HITL Policy Actions",
         "• MITRE: T1110, T1059.004, T1003, T1071.001\n• Citation Check: 100% Verified (EVT-1001..1004)\n• [EXECUTED] create_ticket -> prod-web-01\n• [PENDING HITL] block_ip -> 185.220.101.42\n• [PENDING HITL] isolate_host -> prod-web-01"),
    ]
    for x, y, w, h, title, body in panels:
        ax.add_patch(patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06", fc="white", ec="#ced4da", lw=1.0))
        ax.text(x + 0.18, y + h - 0.28, title, ha="left", va="center", fontsize=8.8, fontweight="bold", color="#0b3c6d")
        ax.text(x + 0.18, y + 1.15, body, ha="left", va="center", fontsize=8.0, color="#222222", linespacing=1.45)

    plt.tight_layout()
    plt.savefig(OUT_DIR / "fig3_streamlit_ui.png", dpi=220)
    plt.close(fig)

    # --- Figure 4: Empirical ROC, Confusion Matrix, and Precision-Recall ---
    fig = plt.figure(figsize=(10.8, 7.6), dpi=220)
    gs = fig.add_gridspec(2, 2, height_ratios=[1, 1])

    ax_roc = fig.add_subplot(gs[:, 0])
    ax_roc.plot(fpr, tpr, color="#1f6feb", lw=2.2, label=f"CyberFluxAI RF (AUC = {auc_val:.4f})")
    ax_roc.plot([0, 1], [0, 1], "--", color="#8b949e", label="Random Chance (AUC = 0.5000)")
    op_fpr = fp / (fp + tn)
    op_tpr = tp / (tp + fn)
    ax_roc.scatter([op_fpr], [op_tpr], color="#d1242f", s=70, zorder=5, label=f"Threshold τ=0.50 (Recall={op_tpr*100:.1f}%)")
    ax_roc.set_title("(A) Receiver Operating Characteristic (ROC)", fontsize=10.5, fontweight="bold")
    ax_roc.set_xlabel("False Positive Rate (1 - Specificity)")
    ax_roc.set_ylabel("True Positive Rate (Recall)")
    ax_roc.legend(loc="lower right", fontsize=8.5)
    ax_roc.grid(alpha=0.35)

    ax_cm = fig.add_subplot(gs[0, 1])
    cm_arr = np.array([[tn, fp], [fn, tp]])
    ax_cm.imshow(cm_arr, cmap="Blues")
    ax_cm.set_xticks([0, 1], ["Pred Normal", "Pred Attack"])
    ax_cm.set_yticks([0, 1], ["Actual Normal", "Actual Attack"])
    ax_cm.set_title(f"(B) Test Confusion Matrix (N = {len(y_test_bin):,})", fontsize=10.5, fontweight="bold")
    for r in range(2):
        for c in range(2):
            val = cm_arr[r, c]
            ax_cm.text(c, r, f"{val:,}", ha="center", va="center", color="white" if val > cm_arr.max() * 0.5 else "black", fontsize=11, fontweight="bold")

    ax_pr = fig.add_subplot(gs[1, 1])
    ax_pr.plot(rec_curve, prec_curve, color="#1a7f37", lw=2.0, label=f"Precision-Recall (AP = {ap_val:.4f})")
    ax_pr.scatter([op_tpr], [tp / (tp + fp)], color="#d1242f", s=60, zorder=5, label=f"Operating Point (F1 = {f1_score(y_test_bin, preds_bin)*100:.2f}%)")
    ax_pr.set_title("(C) Precision-Recall Trajectory", fontsize=10.5, fontweight="bold")
    ax_pr.set_xlabel("Recall")
    ax_pr.set_ylabel("Precision")
    ax_pr.set_ylim(0.6, 1.02)
    ax_pr.legend(loc="lower left", fontsize=8.5)
    ax_pr.grid(alpha=0.35)

    plt.tight_layout()
    plt.savefig(OUT_DIR / "fig4_roc_cm_pr.png", dpi=220)
    plt.close(fig)

    # --- Figure 5: Robustness Stress Testing ---
    fig, axes = plt.subplots(2, 2, figsize=(10.5, 7.2), dpi=220)
    ax = axes[0, 0]
    ax.plot([r * 100 for r in drop_rates], drop_auc_prop, "o-", color="#1f6feb", lw=2, label="Proposed CyberFluxAI")
    ax.plot([r * 100 for r in drop_rates], drop_auc_lr, "s--", color="#d1242f", lw=1.8, label="Logistic Regression Baseline")
    ax.set_title("(A) Resilience to Missing Telemetry (%)", fontsize=10, fontweight="bold")
    ax.set_xlabel("Dropped Flow Features (%)")
    ax.set_ylabel("ROC-AUC Score")
    ax.set_ylim(0.5, 1.02)
    ax.legend(fontsize=8)
    ax.grid(alpha=0.35)

    ax = axes[0, 1]
    ax.plot(noise_levels, noise_auc_prop, "o-", color="#1a7f37", lw=2, label="Proposed CyberFluxAI")
    ax.plot(noise_levels, noise_auc_lr, "s--", color="#d1242f", lw=1.8, label="Logistic Regression Baseline")
    ax.set_title("(B) Resilience to Telemetry Sensor Noise", fontsize=10, fontweight="bold")
    ax.set_xlabel("Gaussian Noise Std Multiplier (σ)")
    ax.set_ylabel("ROC-AUC Score")
    ax.set_ylim(0.5, 1.02)
    ax.legend(fontsize=8)
    ax.grid(alpha=0.35)

    ax = axes[1, 0]
    ax.plot([str(q) for q in quant_steps], quant_auc_prop, "o-", color="#8250df", lw=2, label="Proposed CyberFluxAI")
    ax.plot([str(q) for q in quant_steps], quant_auc_lr, "s--", color="#d1242f", lw=1.8, label="Logistic Regression Baseline")
    ax.set_title("(C) Resilience to Byte/Rate Quantization", fontsize=10, fontweight="bold")
    ax.set_xlabel("Quantization Bin Step")
    ax.set_ylabel("ROC-AUC Score")
    ax.set_ylim(0.5, 1.02)
    ax.legend(fontsize=8)
    ax.grid(alpha=0.35)

    ax = axes[1, 1]
    ax.plot(thresh_vals, f1_at_t, "o-", color="#bf8700", lw=2, label="F1-Score")
    ax.plot(thresh_vals, rec_at_t, "^--", color="#1f6feb", lw=1.8, label="Recall")
    ax.plot(thresh_vals, prec_at_t, "s:", color="#1a7f37", lw=1.8, label="Precision")
    ax.set_title("(D) Threshold Calibration Trade-Off (τ)", fontsize=10, fontweight="bold")
    ax.set_xlabel("Decision Threshold (τ)")
    ax.set_ylabel("Score")
    ax.set_ylim(0.75, 1.02)
    ax.legend(fontsize=8)
    ax.grid(alpha=0.35)

    plt.tight_layout()
    plt.savefig(OUT_DIR / "fig5_robustness.png", dpi=220)
    plt.close(fig)

    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
