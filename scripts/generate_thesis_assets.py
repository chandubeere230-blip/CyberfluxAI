"""Generate thesis visual figures (Ch 1, 3, 4) and exact Hanley-McNeil Appendix A statistics."""

from __future__ import annotations

import json
import math
from pathlib import Path

import matplotlib.patches as patches
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent
PAPER_ASSETS = ROOT_DIR / "paper_assets"
THESIS_ASSETS = ROOT_DIR / "thesis_assets"
UNSW_CSV = ROOT_DIR / "data" / "unsw_nb15" / "UNSW_NB15_training-set.csv"


def _draw_box(ax, x, y, w, h, fc, ec, title, body="", title_color="#0b3c6d", lw=1.4):
    ax.add_patch(
        patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06", fc=fc, ec=ec, lw=lw)
    )
    if body:
        ax.text(x + w / 2, y + h - 0.32, title, ha="center", va="center", fontsize=8.8, fontweight="bold", color=title_color)
        ax.text(x + w / 2, y + h / 2 - 0.22, body, ha="center", va="center", fontsize=7.6, color="#222222", linespacing=1.35)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=8.5, fontweight="bold", color=title_color)


def make_fig1_1() -> None:
    fig, ax = plt.subplots(figsize=(11, 4.8), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 4.8)
    ax.axis("off")
    _draw_box(ax, 2.2, 4.05, 6.6, 0.55, "#0b3c6d", "none", "Taxonomy of Modern Cyber Attack & Incident Vectors", title_color="white")

    cols = [
        (0.25, "#e8f1fa", "#1f5a96", "Credential Access &\nBrute Force", "SSH/RDP Password Spray\nValid Account Abuse\nCredential Stuffing\n\nMITRE T1110 | T1078"),
        (2.9, "#e6f5ea", "#2a7b46", "Application & CVE\nExploitation", "JNDI / Log4Shell RCE\nSQLi / Web Fuzzing\nPublic-Facing Exploits\n\nMITRE T1190 | CVE-2021-44228"),
        (5.55, "#f3ebfa", "#6b3fa0", "Post-Exploitation &\nC2 Beaconing", "Curl | Bash Staging\nMimikatz LSASS Dump\nEncrypted C2 & Exfil\n\nMITRE T1059 | T1003 | T1071"),
        (8.2, "#fff4e5", "#b86b00", "Network DoS &\nReconnaissance", "Volumetric Floods\nPort / Service Scanning\nBackdoors & Shellcode\n\nMITRE T1498 | T1595"),
    ]
    for x, fc, ec, t, b in cols:
        _draw_box(ax, x, 0.45, 2.45, 3.15, fc, ec, t, b, title_color=ec)
        ax.annotate("", xy=(x + 1.225, 3.65), xytext=(5.5, 4.05), arrowprops=dict(arrowstyle="->", lw=1.3, color="#333333"))

    plt.tight_layout()
    plt.savefig(THESIS_ASSETS / "fig1_1_taxonomy.png", dpi=220)
    plt.close(fig)


def make_fig1_2() -> None:
    df = pd.read_csv(UNSW_CSV)
    counts = df["attack_cat"].fillna("Normal").value_counts()
    attack_counts = counts.drop(labels=["Normal"], errors="ignore").head(6)
    fig, ax = plt.subplots(figsize=(9.5, 4.2), dpi=220)
    labels = list(attack_counts.index)[::-1]
    vals = list(attack_counts.values)[::-1]
    colors = ["#8250df", "#1f6feb", "#bf8700", "#d95f02", "#cf222e", "#a40e26"]
    bars = ax.barh(labels, vals, color=colors[: len(labels)])
    for bar, v in zip(bars, vals):
        ax.text(v + 600, bar.get_y() + bar.get_height() / 2, f"{v:,} flows", va="center", fontsize=8.5, fontweight="bold")
    ax.set_xlim(0, max(vals) * 1.18)
    ax.set_title("UNSW-NB15 Attack Volume Spectrum Across Operational Categories (N = 119,341 Attack Flows)", fontsize=10.5, fontweight="bold")
    ax.set_xlabel("Observed Attack Flow Count")
    ax.grid(axis="x", linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig(THESIS_ASSETS / "fig1_2_severity.png", dpi=220)
    plt.close(fig)


def make_fig1_3() -> None:
    fig, ax = plt.subplots(figsize=(11, 4.6), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 4.6)
    ax.axis("off")
    _draw_box(ax, 2.4, 3.9, 6.2, 0.5, "#0b3c6d", "none", "Cybersecurity Incident Detection & Response Paradigms", title_color="white")
    cards = [
        (0.3, "#e8f1fa", "#1f5a96", "1. Static Signatures", "SIEM Rules | Sigma\nSnort / Regex IOCs\nHigh precision on known\npatterns; misses novel attacks"),
        (2.95, "#e6f5ea", "#2a7b46", "2. ML Flow Anomaly", "Random Forest | XGBoost\n95.01% UNSW-NB15 Acc\nCaptures numeric traffic;\nneeds feature XAI"),
        (5.6, "#fff4e5", "#b86b00", "3. Cyber NLP & RAG", "SecureBERT 2.0 NER\nBi/Cross-Encoder RAG\nGrounds alerts in MITRE\n& NIST 800-61 playbooks"),
        (8.25, "#f3ebfa", "#6b3fa0", "4. GenAI + HITL Governance", "Foundation-Sec-8B LLM\nCitation Verifier + Policy\nHITL Sign-Off & SHA-256\nTamper-Evident Audit"),
    ]
    for x, fc, ec, t, b in cards:
        _draw_box(ax, x, 1.35, 2.45, 2.15, fc, ec, t, b, title_color=ec)
        ax.annotate("", xy=(x + 1.225, 3.55), xytext=(5.5, 3.9), arrowprops=dict(arrowstyle="->", lw=1.2, color="#333"))
        ax.annotate("", xy=(5.5, 0.9), xytext=(x + 1.225, 1.35), arrowprops=dict(arrowstyle="->", lw=1.2, color="#333"))

    _draw_box(ax, 1.8, 0.25, 7.4, 0.65, "#f8f9fa", "#0b3c6d", "Proposed CyberFluxAI Framework: Unified ML + SecureBERT 2.0 RAG + GenAI + HITL Architecture")
    plt.tight_layout()
    plt.savefig(THESIS_ASSETS / "fig1_3_paradigms.png", dpi=220)
    plt.close(fig)


def make_fig1_4() -> None:
    fig, ax = plt.subplots(figsize=(11, 4.8), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 4.8)
    ax.axis("off")
    _draw_box(ax, 3.3, 4.15, 4.4, 0.5, "#e8f1fa", "#1f5a96", "Ingested Telemetry (JSON / CSV / Syslog / NetFlow)")

    _draw_box(ax, 0.35, 1.55, 4.8, 2.2, "#e6f5ea", "#2a7b46", "ML & Behavioral Detection Stream",
              "LogNormalizer -> 40 UNSW-NB15 / 10 Telemetry Features\nDual-Mode Random Forest (120 / 160 trees)\nBaseline-Marginal XAI Attributions\n30-Min Temporal EventCorrelator")
    _draw_box(ax, 5.85, 1.55, 4.8, 2.2, "#f3ebfa", "#6b3fa0", "NLP & Cybersecurity RAG Stream",
              "SecureBERT 2.0 NER (IOCs, CVEs, Malware)\nSecureBERT 2.0 Bi-Encoder Retrieval (Top-15)\nSecureBERT 2.0 Cross-Encoder Reranker (Top-5)\nMITRE ATT&CK / NIST 800-61 / KEV / Sigma KB")

    _draw_box(ax, 2.2, 0.78, 6.6, 0.52, "#fff4e5", "#b86b00", "Foundation-Sec-8B Reasoning + Programmatic Citation Verifier")
    _draw_box(ax, 2.2, 0.12, 6.6, 0.5, "#fdecea", "#b3261e", "YAML Policy Engine -> HITL Analyst Approval -> Safe Executor & SHA-256 Audit Log")

    ax.annotate("", xy=(2.75, 3.8), xytext=(4.8, 4.15), arrowprops=dict(arrowstyle="->", lw=1.4))
    ax.annotate("", xy=(8.25, 3.8), xytext=(6.2, 4.15), arrowprops=dict(arrowstyle="->", lw=1.4))
    ax.annotate("", xy=(4.5, 1.32), xytext=(2.75, 1.55), arrowprops=dict(arrowstyle="->", lw=1.4))
    ax.annotate("", xy=(6.5, 1.32), xytext=(8.25, 1.55), arrowprops=dict(arrowstyle="->", lw=1.4))
    ax.annotate("", xy=(5.5, 0.64), xytext=(5.5, 0.78), arrowprops=dict(arrowstyle="->", lw=1.4))
    plt.tight_layout()
    plt.savefig(THESIS_ASSETS / "fig1_4_master_arch.png", dpi=220)
    plt.close(fig)


def make_fig3_2() -> None:
    fig, ax = plt.subplots(figsize=(11, 4.6), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 4.6)
    ax.axis("off")
    _draw_box(ax, 0.4, 3.9, 10.2, 0.52, "#0b3c6d", "none", "CyberFluxAI Mathematical Transformation, Grounding, and Governance Workflow", title_color="white")
    stages = [
        (0.35, "#e8f1fa", "#1f5a96", "1. Input Vector", "Event E_i ->\nx in R^40 (UNSW)\nor R^10 (Syslog)"),
        (2.45, "#e6f5ea", "#2a7b46", "2. Threat & XAI", "S_ML(x) via RF\nphi_j = S(x)-S(x_b)\nS_agg(B) >= tau*"),
        (4.55, "#f3ebfa", "#6b3fa0", "3. Two-Stage RAG", "q = Enc_bi(B)\nTop-15 Cosine ->\nTop-5 CrossEnc"),
        (6.65, "#fff4e5", "#b86b00", "4. GenAI & Verify", "R = G_theta(B,C,Phi)\nPsi(R) checks\n100% Citations"),
        (8.75, "#fdecea", "#b3261e", "5. Policy & Audit", "Pi_policy(R, HITL)\nH_t = SHA256(\npayload || H_t-1)"),
    ]
    for i, (x, fc, ec, t, b) in enumerate(stages):
        _draw_box(ax, x, 1.45, 1.9, 2.0, fc, ec, t, b, title_color=ec)
        if i < len(stages) - 1:
            ax.annotate("", xy=(x + 2.08, 2.45), xytext=(x + 1.92, 2.45), arrowprops=dict(arrowstyle="->", lw=1.6, color="#222"))

    _draw_box(ax, 0.6, 0.3, 9.8, 0.72, "#f8f9fa", "#0b3c6d",
              "Evaluation Targets: Accuracy 95.01% | Recall 99.50% | F1 96.45% | ROC-AUC 0.9936 | RAG Recall@3 1.00 | Faithfulness 100%")
    plt.tight_layout()
    plt.savefig(THESIS_ASSETS / "fig3_2_math_flow.png", dpi=220)
    plt.close(fig)


def make_fig4_1() -> None:
    fig, ax = plt.subplots(figsize=(11, 4.8), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 4.8)
    ax.axis("off")
    _draw_box(ax, 1.0, 4.1, 9.0, 0.5, "#0b3c6d", "none", "Conventional Unimodal SOC Pipelines vs. Proposed CyberFluxAI Methodology", title_color="white")

    _draw_box(ax, 0.35, 0.35, 4.6, 3.45, "#fdecea", "#b3261e", "Conventional Existing Methodology",
              "• Isolated SIEM rules or black-box ML\n• High false-positive alert fatigue\n• Zero feature-level XAI explanations\n• No automated MITRE/NIST RAG grounding\n• Ungoverned scripts or slow manual triage\n\nLimitations:\nOpaque decisions | Hallucination risk | Slow MTTR",
              title_color="#842029")
    _draw_box(ax, 5.45, 0.35, 5.2, 3.45, "#e6f5ea", "#2a7b46", "Proposed CyberFluxAI Methodology",
              "• Dual-mode Random Forest (UNSW-NB15 + Syslog)\n• Baseline-marginal XAI feature attributions\n• SecureBERT 2.0 NER + Two-Stage RAG\n• Foundation-Sec-8B + Citation Faithfulness Verifier\n• YAML Policy Guardrails + HITL + SHA-256 Audit\n\nStrengths:\n99.50% Recall | 0.9936 AUC | 100% Grounded Citations",
              title_color="#0f5132")
    plt.tight_layout()
    plt.savefig(THESIS_ASSETS / "fig4_1_comparison_arch.png", dpi=220)
    plt.close(fig)


def compute_appendix_a_stats() -> dict:
    m = json.loads((PAPER_ASSETS / "paper_metrics.json").read_text(encoding="utf-8"))
    cm = m["confusion_matrix"]
    tp, tn, fp, fn = cm["tp"], cm["tn"], cm["fp"], cm["fn"]
    n = tp + tn + fp + fn
    n1 = tp + fn  # Actual attacks = 23,869
    n2 = tn + fp  # Actual normal = 11,200
    auc = m["roc_auc"]

    acc = (tp + tn) / n
    prec = tp / (tp + fp)
    rec = tp / (tp + fn)
    f1 = 2 * prec * rec / (prec + rec)

    # Hanley-McNeil exact standard error for ROC-AUC
    q1 = auc / (2.0 - auc)
    q2 = (2.0 * auc * auc) / (1.0 + auc)
    num = auc * (1.0 - auc) + (n1 - 1) * (q1 - auc * auc) + (n2 - 1) * (q2 - auc * auc)
    den = n1 * n2
    se_auc = math.sqrt(num / den)
    ci_half = 1.96 * se_auc

    # Binomial standard errors for confusion counts: sqrt(p*(1-p)*n)
    se_tp = math.sqrt((tp / n) * (1 - tp / n) * n)
    se_tn = math.sqrt((tn / n) * (1 - tn / n) * n)
    se_fp = math.sqrt((fp / n) * (1 - fp / n) * n)
    se_fn = math.sqrt((fn / n) * (1 - fn / n) * n)

    stats = {
        "N": n,
        "N1": n1,
        "N2": n2,
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "acc": round(acc, 6),
        "prec": round(prec, 6),
        "rec": round(rec, 6),
        "f1": round(f1, 6),
        "auc": auc,
        "q1": round(q1, 6),
        "q2": round(q2, 6),
        "num": round(num, 4),
        "den": den,
        "se_auc": round(se_auc, 6),
        "ci_low": round(auc - ci_half, 4),
        "ci_high": round(min(1.0, auc + ci_half), 4),
        "ci_half": round(ci_half, 5),
        "se_tp": round(se_tp, 2),
        "se_tn": round(se_tn, 2),
        "se_fp": round(se_fp, 2),
        "se_fn": round(se_fn, 2),
    }
    (THESIS_ASSETS / "appendix_a_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    return stats


def main() -> None:
    THESIS_ASSETS.mkdir(parents=True, exist_ok=True)
    make_fig1_1()
    make_fig1_2()
    make_fig1_3()
    make_fig1_4()
    make_fig3_2()
    make_fig4_1()
    stats = compute_appendix_a_stats()
    print("Generated thesis assets in:", THESIS_ASSETS)
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
