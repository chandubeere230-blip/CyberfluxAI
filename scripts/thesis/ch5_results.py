"""Chapter 5: Results and Discussion for the CyberFluxAI Thesis."""

from __future__ import annotations

import json
from pathlib import Path

from docx import Document

from scripts.thesis.doc_helpers import (
    add_chapter_title,
    add_figure_with_prompt,
    add_h1,
    add_h2,
    add_para,
    add_styled_table,
)


def build_chapter_5(doc: Document, assets_dir: Path, paper_assets_dir: Path) -> None:
    metrics = json.loads((paper_assets_dir / "paper_metrics.json").read_text(encoding="utf-8"))
    cm = metrics["confusion_matrix"]
    st_data = metrics["stress_tests"]

    add_chapter_title(doc, "CHAPTER 5", "RESULTS AND DISCUSSION", page_break=True)

    add_h1(doc, "5.1 Introduction")
    add_para(
        doc,
        "Today's enterprise security operations face an acute crisis of alert volume and investigative complexity resulting from the rapid evolution of automated cyberattack toolkits and distributed cloud architectures. As adversaries combine credential brute-forcing, obfuscated CVE exploitation, living-off-the-land post-exploitation scripts, and encrypted Command-and-Control channels, Security Operations Centers (SOCs) can no longer rely solely on static signature rules or disconnected manual log inspection. Evaluating an AI-powered incident response framework therefore demands multi-dimensional empirical validation spanning quantitative intrusion detection, multi-class attack categorization, explainability faithfulness, Retrieval-Augmented Generation accuracy, degradation resilience, and governance integrity."
    )
    add_para(
        doc,
        "Despite abundant academic literature on machine learning intrusion detection and generative AI security assistants, existing systems frequently suffer from structural fragility when transitioning from controlled benchmarks to practical SOC workflows. Single-stream classifiers operating purely on tabular NetFlow vectors achieve strong numerical accuracy yet fail to explain why individual sessions were flagged or map alerts to MITRE ATT&CK and NIST SP 800-61 procedures. Conversely, standalone LLMs lack reliable quantitative telemetry filtering and risk fabricating citations when ungrounded. This chapter presents the comprehensive empirical evaluation of the proposed CyberFluxAI system across four primary research dimensions: (1) large-scale flow intrusion detection on 35,069 unseen UNSW-NB15 test flows; (2) diagnostic confusion matrix and multi-class per-category error analysis; (3) end-to-end multi-stage enterprise attack correlation, SecureBERT 2.0 RAG retrieval, citation faithfulness verification, and SHA-256 audit logging; and (4) systematic telemetry degradation stress-testing and comparative baseline benchmarking."
    )
    add_para(
        doc,
        "To guarantee unbiased experimental validity without data leakage, the 175,341-flow Mouwiya/UNSW-NB15 corpus was partitioned via strict stratified 80/20 splitting into 140,272 training flows and 35,069 independent held-out test flows spanning Normal traffic (11,200 test flows) and nine distinct attack categories (23,869 test flows): Generic (8,000), Exploits (6,679), Fuzzers (3,637), DoS (2,453), Reconnaissance (2,098), Analysis (400), Backdoor (349), Shellcode (227), and Worms (26). Complementing NetFlow evaluation, enterprise application and host telemetry scenarios (sample_logs.json and unsw_sample_flows.csv) alongside five curated RAG retrieval benchmarks and a 10-test pytest regression suite verify end-to-end system integrity."
    )

    add_h1(doc, "5.2 Empirical Performance Analysis and Robustness Evaluation")

    add_h2(doc, "5.2.1 Empirical Test Performance Metrics and Benchmark Verification")
    add_para(
        doc,
        "Evaluated on the 35,069 unseen UNSW-NB15 test flows at the standard binary operating threshold tau = 0.50, CyberFluxAI's 120-tree Random Forest detector achieved strong discriminative performance across all standard evaluation metrics: (1) Overall Test Accuracy = 95.01% (33,320 of 35,069 unseen flows accurately classified); (2) Precision = 93.58%, confirming that over 93.5% of flagged alerts correspond to genuine network attacks; (3) Recall (Sensitivity) = 99.50%, accurately detecting 23,750 out of 23,869 real attack sessions; (4) F1-Score = 96.45%, reflecting tight harmonic balance between precision and recall; (5) Area Under the ROC Curve (ROC-AUC) = 0.9936; (6) Average Precision (AP) = 0.9969; and (7) Equal Error Rate (EER) = 0.0469 (4.69%). Model training over 140,272 flows completed in just 7.21 seconds on CPU hardware without requiring discrete GPU acceleration."
    )
    add_para(
        doc,
        "Beyond binary attack versus normal discrimination, evaluating the model across all 10 fine-grained UNSW-NB15 attack_cat classes yielded 77.75% multi-class accuracy, 80.45% weighted F1-score, and 60.37% macro F1-score. Notably, high-volume and structurally distinct categories achieved exceptional per-class F1 scores: Generic (Precision 1.00, Recall 0.98, F1 0.99 across 8,000 flows), Normal (Precision 0.98, Recall 0.86, F1 0.92 across 11,200 flows), Reconnaissance (Precision 0.86, Recall 0.78, F1 0.82 across 2,098 flows), Fuzzers (Precision 0.68, Recall 0.86, F1 0.76 across 3,637 flows), Shellcode (Precision 0.58, Recall 0.89, F1 0.70 across 227 flows), Exploits (Precision 0.85, Recall 0.54, F1 0.66 across 6,679 flows), and Worms (Precision 0.59, Recall 0.73, F1 0.66 across 26 flows). Rare, behaviorally overlapping categories such as DoS (F1 0.36), Analysis (F1 0.12), and Backdoor (F1 0.06) exhibited higher inter-attack class confusion—yet crucially, nearly all of these flows were still flagged accurately as malicious attacks (99.50% binary recall) rather than leaking through as false negatives."
    )
    add_styled_table(
        doc,
        "Table 5.1A: Per-Class UNSW-NB15 Classification Report on Held-Out Test Split (N = 35,069)",
        ["UNSW-NB15 Category", "Precision", "Recall", "F1-Score", "Test Support"],
        [
            ["Normal", "0.98", "0.86", "0.92", "11,200"],
            ["Generic", "1.00", "0.98", "0.99", "8,000"],
            ["Exploits", "0.85", "0.54", "0.66", "6,679"],
            ["Fuzzers", "0.68", "0.86", "0.76", "3,637"],
            ["DoS", "0.30", "0.44", "0.36", "2,453"],
            ["Reconnaissance", "0.86", "0.78", "0.82", "2,098"],
            ["Analysis", "0.09", "0.21", "0.12", "400"],
            ["Backdoor", "0.03", "0.17", "0.06", "349"],
            ["Shellcode", "0.58", "0.89", "0.70", "227"],
            ["Worms", "0.59", "0.73", "0.66", "26"],
            ["Weighted / Macro Avg", "0.85 / 0.60", "0.78 / 0.65", "0.80 / 0.60", "35,069"],
        ],
    )
    add_para(
        doc,
        "As detailed in Table 5.1A, the primary driver of multi-class overlap among DoS, Exploits, Analysis, and Backdoor stems from balanced_subsample reweighting, which deliberately amplifies minority-class sensitivity (raising Shellcode recall to 89% and Worms recall to 73%) at the expense of precision among overlapping TCP exploit and DoS flow signatures. From a SOC incident response perspective, this behavior is highly advantageous: because binary threat scoring computes 1 - P(Normal), inter-attack boundary overlap between Exploits and DoS still yields near-1.00 attack probability, triggering immediate RAG retrieval and analyst inspection rather than missing rare Worms or Shellcode intrusions."
    )
    add_para(
        doc,
        "Simultaneously, on the calibrated 5-class behavioral telemetry benchmark covering application and host attacks, MLThreatDetector achieved 1.0000 accuracy, 1.0000 macro-precision, 1.0000 macro-recall, and 1.0000 macro-F1. Evaluating the two-stage Hugging Face SecureBERT 2.0 RAG pipeline (cisco-ai/SecureBERT2.0-biencoder + cisco-ai/SecureBERT2.0-cross_encoder) loaded from local cache across five targeted cybersecurity playbook queries produced Recall@3 = 1.0000 and MRR@5 = 1.0000. On the end-to-end 8-event multi-stage enterprise attack scenario (sample_logs.json), CyberFluxAI flagged all 6 malicious events, cleared both benign corporate SSO and PostgreSQL database queries, consolidated alerts into 2 Critical incidents (INC-0001 on prod-web-01 and INC-0002 on api-gateway-02), achieved 1.0000 (100%) programmatic citation faithfulness, and verified SHA-256 audit chain integrity across all 10 passing pytest checks."
    )

    add_h2(doc, "5.2.2 Diagnostic Confusion Matrix and Comprehensive Error Analysis")
    add_para(
        doc,
        "To analyze exact error distributions across the 35,069 unseen UNSW-NB15 test flows, Table 5.1 details the complete binary confusion matrix and diagnostic rates, corresponding visually to Fig. 5.1(B)."
    )

    add_styled_table(
        doc,
        "Table 5.1: Diagnostic Confusion Matrix and Error Distribution Analysis on UNSW-NB15 Test Split (N = 35,069)",
        ["Actual Ground Truth", "Predicted Normal (Negative)", "Predicted Attack (Positive)", "Total Ground Truth", "Diagnostic Rate"],
        [
            ["Actual Normal", f"{cm['tn']:,} (TN)", f"{cm['fp']:,} (FP)", "11,200 Flows", "Specificity: 85.45% | FPR: 14.55%"],
            ["Actual Attack", f"{cm['fn']:,} (FN)", f"{cm['tp']:,} (TP)", "23,869 Flows", "Recall (TPR): 99.50% | FNR: 0.50%"],
            ["Total Predicted", "9,689 (NPV: 98.77%)", "25,380 (Prec: 93.58%)", "35,069 Flows", "Accuracy: 95.01% | F1: 96.45%"],
        ],
    )

    add_para(
        doc,
        f"As presented in Table 5.1, out of 11,200 authentic normal network flows, CyberFluxAI accurately cleared {cm['tn']:,} flows as Normal (True Negatives, Specificity = 85.45%) while flagging {cm['fp']:,} benign flows as suspicious (False Positives, FPR = 14.55%). More importantly for defensive security assurance, out of 23,869 ground-truth attack sessions, the detector successfully captured {cm['tp']:,} attacks (True Positives, Recall = 99.50%) while missing only {cm['fn']:,} attack flows—an exceptionally low False Negative Rate of just 0.50% and Negative Predictive Value (NPV) of 98.77%."
    )
    add_para(
        doc,
        "A granular inspection of the false-positive and false-negative partitions clarifies the underlying feature dynamics. Because the UNSW-NB15 model was trained with balanced_subsample class weights to maximize sensitivity toward rare Exploits, Backdoor, and Shellcode traffic, benign flows exhibiting brief connection durations, asymmetric packet counts, or transient destination service ports occasionally overlapped with Fuzzers and Reconnaissance decision leaves. Conversely, the 119 missed attacks represented stealthy low-rate connections mimicking normal TCP lifetimes and standard TTL signatures. Crucially, sweeping the decision threshold upward from tau = 0.50 to tau = 0.65 compresses false positives substantially—raising precision from 93.58% to 95.64% and lifting F1-score to 96.91%—while retaining 98.22% attack recall. In practical SOC triage, pairing near-zero missed attacks with batched baseline-marginal XAI attributions enables analysts to confirm or dismiss edge-case alerts rapidly."
    )

    add_h2(doc, "5.2.3 Multi-Stage Enterprise Incident Correlation, ROC-PR, and XAI Walkthrough")
    add_para(
        doc,
        "The empirical discriminative performance of CyberFluxAI on the 35,069 unseen UNSW-NB15 test flows is illustrated across three panels in Fig. 5.1: (A) the Receiver Operating Characteristic (ROC) curve achieving AUC = 0.9936 with the tau = 0.50 operating marker; (B) the test confusion matrix; and (C) the Precision-Recall trajectory sustaining precision above 0.93 across high-recall operating regimes with Average Precision AP = 0.9969."
    )

    add_figure_with_prompt(
        doc,
        paper_assets_dir / "fig4_roc_cm_pr.png",
        "Fig. 5.1: Empirical Evaluation Results on Held-Out UNSW-NB15 Test Set (N = 35,069): (A) ROC Curve (AUC = 0.9936), (B) Confusion Matrix, and (C) Precision-Recall Trajectory (AP = 0.9969).",
        "Create a three-panel IEEE evaluation figure on a pure white background in 16:9 layout: Left tall panel '(A) Receiver Operating Characteristic (ROC)' showing a steep blue curve hugging the top-left corner with AUC = 0.9936, dashed diagonal random baseline (0.5000), and red dot at operating threshold tau=0.50 (Recall=99.5%); Top-right panel '(B) Test Confusion Matrix (N = 35,069)' showing a 2x2 blue heatmap with cells TN=9,570, FP=1,630, FN=119, TP=23,750; Bottom-right panel '(C) Precision-Recall Trajectory' showing a green curve with AP = 0.9969 and red dot at F1 = 96.45%.",
    )

    add_para(
        doc,
        "Beyond flow benchmarks, end-to-end execution on the 8-event multi-stage enterprise scenario (sample_logs.json) demonstrates full-stack explainable incident response. First, INC-0001 consolidated four correlated alerts targeting prod-web-01—spanning 18 failed SSH logins (EVT-1001), successful brute-force compromise of svc_deploy (EVT-1002), curl-to-bash staging paired with Mimikatz credential dumping (EVT-1003), and Cobalt Strike C2 beaconing over port 8443 (EVT-1004)—into a single Critical report (score 1.00). Baseline-marginal XAI highlighted status_risk (+0.2141), payload_keyword_risk (+0.1265), and auth_keyword_risk (+0.1172) as top drivers; SecureBERT 2.0 + pattern extraction surfaced 185.220.101.42, 198.51.100.77, http://198.51.100.77/payload.sh, Mimikatz, and Cobalt Strike; and two-stage RAG mapped the incident to MITRE T1110, T1059.004, T1003, and T1071.001 with 100% verified citations. PolicyEngine automatically executed low-risk ticket creation while gating IP blocking (185.220.101.42), account disablement (admin, svc_deploy), and host isolation (prod-web-01) under PENDING_APPROVAL."
    )
    add_para(
        doc,
        "Second, INC-0002 consolidated two WAF alerts targeting api-gateway-02—an initially blocked Log4j JNDI payload (EVT-1005) followed by an obfuscated ${${lower:j}ndi:rmi://45.155.205.91:1099/a} exploit returning HTTP 200 (EVT-1006)—into a second Critical report (score 1.00). Top XAI drivers identified status_risk (+0.3812), payload_keyword_risk (+0.2563), and is_external_src (+0.1812); IOC extraction captured CVE-2021-44228, 45.155.205.91, LDAP/RMI URLs, and Log4j/Log4j2; and RAG retrieved CISA KEV CVE-2021-44228, MITRE T1190, and Sigma WAF rules with 100% citation faithfulness. Simultaneously, on the 12-flow unsw_sample_flows.csv validation batch, CyberFluxAI cleared both normal flows, detected all 10 real attack flows, and generated 7 correlated Incident Reports."
    )
    add_styled_table(
        doc,
        "Table 5.1B: End-to-End Multi-Stage Incident Verification Summary (sample_logs.json & unsw_sample_flows.csv)",
        ["Validation Scenario", "Events / Flows", "Malicious Flagged", "Correlated Incidents", "Top XAI Drivers & Verified MITRE Mapping"],
        [
            ["INC-0001 (prod-web-01)", "4 events (EVT-1001..1004)", "4 / 4 (100%)", "Critical (1.00)", "status_risk (+0.2141), payload_kw (+0.1265); T1110, T1059.004, T1003, T1071.001"],
            ["INC-0002 (api-gateway-02)", "2 events (EVT-1005..1006)", "2 / 2 (100%)", "Critical (1.00)", "status_risk (+0.3812), payload_kw (+0.2563); T1190, CVE-2021-44228, SIGMA-WAF-JNDI"],
            ["Benign Baseline (EVT-1007..1008)", "2 normal events", "0 / 2 (0% FP)", "0 incidents", "Cleared normal corporate SSO & PostgreSQL query cleanly"],
            ["UNSW-NB15 Sample Flows", "12 flows (2 Normal, 10 Attack)", "10 / 10 Attacks", "7 incidents", "Cleared both normal flows; detected Exploits, DoS, Recon, Backdoor, Generic"],
        ],
    )
    add_styled_table(
        doc,
        "Table 5.1C: Automated Pytest Regression Verification Suite (10/10 Passed in 10.82s)",
        ["Test Module", "Test Function", "Verified Behavior", "Status"],
        [
            ["tests/test_api.py", "test_health_metrics_and_sample_flow", "FastAPI routes, /metrics macro-F1, /analyze/sample, /audit chain", "PASSED"],
            ["tests/test_ingestion_detection.py", "test_normalizer_parses_sample_and_raw_lines", "JSON & raw syslog normalization into SecurityEvent", "PASSED"],
            ["tests/test_ingestion_detection.py", "test_ml_detector_and_xai_contributions", "Malicious vs. benign discrimination & 10 XAI feature drivers", "PASSED"],
            ["tests/test_ingestion_detection.py", "test_ioc_extraction_and_correlation", "CVE/IOC extraction & 2-host multi-stage bundling", "PASSED"],
            ["tests/test_ingestion_detection.py", "test_unsw_nb15_real_flow_detection_and_xai", "12-row UNSW CSV ingestion, F1 >= 0.90, & flow XAI drivers", "PASSED"],
            ["tests/test_policy_audit.py", "test_policy_blocks_internal_ip_and_forbidden_actions", "Blocks 10.0.12.15 & wipe_host; gates external IP under HITL", "PASSED"],
            ["tests/test_policy_audit.py", "test_hitl_approval_and_audit_tamper_detection", "HITL approval execution & SQLite SHA-256 tamper detection", "PASSED"],
            ["tests/test_rag_reasoning.py", "test_rag_retrieves_relevant_playbooks", "Retrieves CVE-2021-44228 for Log4j JNDI query", "PASSED"],
            ["tests/test_rag_reasoning.py", "test_pipeline_end_to_end_citation_faithfulness", "1.00 citation faithfulness across full end-to-end reports", "PASSED"],
            ["tests/test_rag_reasoning.py", "test_verify_citations_flags_hallucinated_ids", "Flags fabricated EVT-9999 citation (faithfulness = 0.50)", "PASSED"],
        ],
    )

    add_h2(doc, "5.2.4 Robustness Stress-Testing Under Telemetry Degradation")
    add_para(
        doc,
        "In production SOC infrastructure, NetFlow exporters frequently suffer partial packet capture drops, measurement noise, and coarse metric quantization. To measure operational resilience, CyberFluxAI's UNSW-NB15 detector was evaluated across four quantitative degradation stress tests on the 35,069 unseen flows and compared directly against a Logistic Regression baseline: (A) random feature dropout across {0%, 10%, 20%, 30%, 40%}; (B) additive Gaussian noise scaled by per-feature standard deviation across {0.0, 0.10, 0.25, 0.50, 0.75}; (C) discrete byte/rate quantization rounding across step sizes {1, 10, 100, 1000}; and (D) decision threshold sweep across tau in {0.25, 0.35, 0.45, 0.55, 0.65, 0.75}. These results are presented in Fig. 5.2."
    )

    add_figure_with_prompt(
        doc,
        paper_assets_dir / "fig5_robustness.png",
        "Fig. 5.2: Robustness Stress-Testing Under Telemetry Degradation: (A) Missing/Dropped Flow Features, (B) Gaussian Sensor Noise, (C) Coarse Byte/Rate Quantization, and (D) Threshold Calibration Trade-Off.",
        "Create a crisp 2x2 multi-panel IEEE robustness chart on a pure white background: (A) 'Resilience to Missing Telemetry (%)' comparing Proposed CyberFluxAI (blue line dropping gently from 0.9936 to 0.9107 at 40% dropped features) vs Logistic Regression (red dashed line dropping sharply to 0.8040); (B) 'Resilience to Telemetry Sensor Noise' across Gaussian sigma 0.0 to 0.75; (C) 'Resilience to Byte/Rate Quantization' showing CyberFluxAI retaining 0.9871 ROC-AUC up to bin step 1000; (D) 'Threshold Calibration Trade-Off (tau)' plotting F1-Score (peaking at 0.9691 at tau=0.65), Recall, and Precision across tau=0.25 to 0.75.",
    )

    add_para(
        doc,
        f"As illustrated in Fig. 5.2(A), the Random Forest ensemble exhibits remarkable resilience to missing telemetry columns: at 10%, 20%, 30%, and 40% randomly zeroed features, CyberFluxAI achieves ROC-AUCs of {st_data['drop_auc_prop'][1]:.4f}, {st_data['drop_auc_prop'][2]:.4f}, {st_data['drop_auc_prop'][3]:.4f}, and {st_data['drop_auc_prop'][4]:.4f} respectively—preserving 91.7% of its clean 0.9936 AUC even when two-fifths of flow attributes vanish—whereas Logistic Regression collapses from 0.9761 down to {st_data['drop_auc_lr'][4]:.4f} (+0.1067 AUC advantage). Under coarse byte and rate quantization at bin step 1,000 in Fig. 5.2(C), CyberFluxAI retains {st_data['quant_auc_prop'][3]:.4f} ROC-AUC (99.3% retention). Under extreme Gaussian sensor noise (sigma = 0.75) in Fig. 5.2(B), both classifiers show graceful degradation (0.7994 vs. 0.8090 AUC), while Fig. 5.2(D) confirms smooth threshold calibration peaking at F1 = 96.91% (Precision 95.64%, Recall 98.22%) at tau = 0.65."
    )
    add_para(
        doc,
        "Examining the structural mechanisms behind these four degradation curves clarifies why CyberFluxAI outperforms linear baselines under incomplete telemetry. In Logistic Regression, prediction relies on a single linear hyperplane dot product w^T x + b; when 40% of standardized features collapse to zero, the missing covariates remove large additive terms uniformly across all samples, compressing decision margins and collapsing ROC-AUC from 0.9761 to 0.8040. By contrast, CyberFluxAI's Random Forest averages 120 decorrelated decision trees trained on random feature subspaces: when individual flow metrics such as sload or tcprtt are missing, complementary trees anchored on sbytes, smean, sttl, ct_dst_src_ltm, and ct_srv_dst continue routing attack flows accurately, preserving 0.9107 ROC-AUC. Similarly, because decision-tree thresholds split on order-preserving intervals rather than raw metric magnitudes, coarse quantization of byte and rate fields up to bin step 1,000 leaves nearly every decision path unchanged (0.9871 vs. 0.9936 AUC)."
    )
    add_para(
        doc,
        "Conversely, under uniform high-variance additive Gaussian noise scaled up to sigma = 0.75 * feature_std (Fig. 5.2(B)), random jitter pushes samples across sharp axis-aligned tree thresholds near class boundaries, yielding 0.7994 ROC-AUC compared to Logistic Regression's 0.8090 (where zero-mean symmetric noise partially averages out across linear sums). Even under this extreme noise injection—corresponding to corrupting telemetry counters by three-quarters of their population standard deviation—CyberFluxAI sustains nearly 0.80 ROC-AUC. Finally, the calibration curves in Fig. 5.2(D) provide SOC operators with an explicit tuning lever: lowering tau to 0.25–0.35 delivers 99.92%–99.97% recall for zero-tolerance perimeter monitoring, whereas selecting tau* = 0.55–0.65 maximizes F1-score up to 96.91% while holding false positives low."
    )

    add_h1(doc, "5.3 Comparative Discussion")

    add_h2(doc, "5.3.1 In-Depth Comparative Evaluation Against Baseline Classifiers")
    add_para(
        doc,
        "To benchmark detection performance on strictly identical data splits, CyberFluxAI's Random Forest detector was evaluated head-to-head against three classical machine learning baselines—Decision Tree (max_depth=16), Logistic Regression (StandardScaler, max_iter=300), and Gaussian Naive Bayes—trained on the exact 140,272 UNSW-NB15 training flows and tested on the 35,069 unseen flows. The comparative findings are presented in Table 5.2."
    )

    comp_rows = [
        [r["model"], f"{r['accuracy']:.2f}", f"{r['precision']:.2f}", f"{r['recall']:.2f}", f"{r['f1']:.2f}", f"{r['roc_auc']:.4f}"]
        for r in metrics["comparison"]
    ]
    add_styled_table(
        doc,
        "Table 5.2: Comparative Analysis on Identical Held-Out UNSW-NB15 Test Split (N = 35,069)",
        ["Model", "Accuracy (%)", "Precision (%)", "Recall (%)", "F1-Score (%)", "ROC-AUC"],
        comp_rows,
    )

    add_para(
        doc,
        "As demonstrated in Table 5.2, CyberFluxAI achieves the highest Recall (99.50%) and highest ROC-AUC (0.9936) among all benchmarked classifiers. Compared with Logistic Regression, CyberFluxAI delivers +1.51 percentage points higher accuracy (95.01% vs. 93.50%), +1.57 percentage points higher precision, and +1.05 percentage points higher F1-score. Compared with Gaussian Naive Bayes, CyberFluxAI improves accuracy by +10.41 percentage points and F1-score by +6.90 percentage points. Although an unregularized single Decision Tree attains slightly higher raw precision at tau = 0.50 (96.25%), it suffers a 6.7x higher false-negative miss rate (3.35% FN rate vs. CyberFluxAI's 0.50% FN rate) and significantly lower ranking discrimination (0.9816 vs. 0.9936 ROC-AUC). Moreover, operating CyberFluxAI at calibrated threshold tau = 0.65 raises F1-score to 96.91%, outperforming every evaluated baseline."
    )

    add_h2(doc, "5.3.2 Theoretical Analysis of Multi-Modal Synergy")
    add_para(
        doc,
        "The operational advantage of CyberFluxAI extends well beyond raw flow classification percentages. Whereas standalone Decision Trees, Logistic Regression models, and Gaussian Naive Bayes classifiers terminate after emitting numeric labels, CyberFluxAI propagates every flagged detection through batched baseline-marginal XAI attributions, 30-minute multi-stage temporal bundling, SecureBERT 2.0 NER IOC extraction, two-stage bi-encoder/cross-encoder RAG over MITRE ATT&CK and NIST SP 800-61 playbooks, Foundation-Sec-8B reasoning, programmatic citation verification, and SHA-256 hash-chained HITL governance. This architectural synergy converts raw telemetry into verified, human-auditable incident response packages."
    )
    add_para(
        doc,
        "Equally significant, examining the XAI feature-attribution outputs across the 12-flow UNSW-NB15 sample batch (unsw_sample_flows.csv) illustrates how marginal explanations bridge quantitative ML predictions and semantic playbook grounding. On Exploits, DoS, Backdoor, and Reconnaissance sample flows, the top attribution drivers consistently surfaced sttl (source Time-to-Live anomalies), ct_state_ttl (state-to-TTL frequency patterns), sbytes, smean, and ct_srv_dst (service-destination repetition counters). Feeding these driving flow features alongside predicted categories into CyberRAGRetriever's composite query automatically surfaced MITRE T1498 (Network Denial of Service), MITRE T1595 (Active Scanning), MITRE T1190 (Exploit Public-Facing Application), and NIST SP 800-61 containment guidance—demonstrating seamless continuity from low-level NetFlow telemetry to actionable SOC recommendations."
    )
    add_styled_table(
        doc,
        "Table 5.2A: Top-10 Discriminative UNSW-NB15 NetFlow Features by Random Forest Gini Importance",
        ["Rank", "Feature Name", "Category", "Forensic & Operational Security Interpretation"],
        [
            ["1", "sbytes", "Byte Volume", "Source-to-destination byte count; flags volumetric DoS & exfiltration bursts"],
            ["2", "smean", "Payload Size", "Mean packet size transmitted by source; distinguishes shellcode/exploits from normal HTTP"],
            ["3", "sttl", "Header / Routing", "Source Time-to-Live hop signature; strongly separates synthetic/spoofed attack generators"],
            ["4", "ct_dst_src_ltm", "Connection Tracking", "Repeated connections between same dst & src in last 100 flows; signals scanning/brute-force"],
            ["5", "ct_srv_dst", "Connection Tracking", "Same service & destination flow count; captures targeted service exploitation"],
            ["6", "service", "Protocol Context", "Application service (http, dns, ssh, ftp); differentiates generic floods from web exploits"],
            ["7", "ct_srv_src", "Connection Tracking", "Same service & source count; identifies automated bot/scanner source hosts"],
            ["8", "sload", "Throughput Rate", "Source bits per second; exposes rapid automated fuzzing and DoS traffic"],
            ["9", "dbytes", "Byte Volume", "Destination-to-source bytes; captures asymmetric C2 responses & failed probes"],
            ["10", "ct_dst_sport_ltm", "Connection Tracking", "Distinct destination & source-port count; highlights port sweeps and reconnaissance"],
        ],
    )
    add_para(
        doc,
        "Analyzing Table 5.2A confirms why CyberFluxAI's UNSW-NB15 model achieves both 0.9936 ROC-AUC and strong resilience to partial telemetry loss. Rather than depending exclusively on fragile port identifiers or isolated IP headers, the 120-tree ensemble spreads discriminative weight across complementary behavioral dimensions: payload volume (sbytes, dbytes, smean), network routing kinematics (sttl), transmission rate (sload), application protocol (service), and multi-flow temporal connection-tracking counters (ct_dst_src_ltm, ct_srv_dst, ct_srv_src, ct_dst_sport_ltm). Consequently, even when up to 40% of attributes are dropped in stress tests, surviving indicators across these orthogonal groups sustain 91.7% ROC-AUC retention."
    )

    add_h2(doc, "5.3.3 Workstation Efficiency, Cache-First Execution, and Governance Outcomes")
    add_para(
        doc,
        "Operational testing on an Intel Core Ultra 5 workstation with 24 GB RAM confirmed that CyberFluxAI executes full end-to-end training, evaluation, and interactive triage without requiring discrete NVIDIA CUDA GPUs. Training the 120-tree UNSW-NB15 Random Forest across 140,272 flows completed in 7.21 seconds, while running the full 10-test pytest regression suite finished in 10.82 seconds. Crucially, engineering optimizations—setting n_jobs=1 during single-row inference, batching baseline XAI perturbations into one matrix call, skipping redundant transformer NER passes on numeric NetFlow telemetry, and prioritizing local_files_only=True cache checks before contacting Hugging Face Hub—reduced cached SecureBERT 2.0 initialization (three models: NER, bi-encoder, and cross-encoder) to under two seconds with zero redundant downloads."
    )
    add_para(
        doc,
        "Governance verification confirmed deterministic safety enforcement across all policy tiers. In automated tests, attempting to block internal corporate IP 10.0.12.15 or execute wipe_host transitioned immediately to BLOCKED_BY_POLICY, low-risk ticket creation (create_ticket) executed automatically with audit logging, and medium/high/critical containment actions (block_ip on external attacker IPs, disable_user, isolate_host, patch_or_waf_rule) remained strictly in PENDING_APPROVAL until an authenticated analyst submitted an approval review. Simulating unauthorized tampering inside SQLite (UPDATE audit_entries SET actor = 'attacker' WHERE seq_id = 1) caused verify_chain() to return False immediately, proving cryptographic tamper sensitivity."
    )

    add_h2(doc, "5.3.4 Component Stream Ablation and Grounding Verification Analysis")
    add_para(
        doc,
        "Evaluating the progressive ablation stages defined in Section 4.4.6 clarifies the incremental value contributed by each architectural layer. In Stage A (Standalone Tabular ML), the 120-tree UNSW-NB15 classifier achieves 95.01% accuracy and 0.9936 ROC-AUC on raw flows yet offers zero semantic explanations or MITRE mappings. Introducing Stage B (Baseline-Marginal XAI + Temporal Correlation) preserves full classification fidelity while compressing 6 isolated multi-stage alerts on prod-web-01 and api-gateway-02 into 2 prioritized Critical Incident Bundles anchored by explicit feature attributions (status_risk +0.2141/+0.3812, payload_keyword_risk +0.1265/+0.2563). Adding Stage C (SecureBERT 2.0 NER + Two-Stage RAG) elevates retrieval precision to Recall@3 = 1.00 and MRR@5 = 1.00 across both cached SecureBERT 2.0 neural encoders and TF-IDF offline mode, while accurately capturing CVE-2021-44228, malicious URLs, and offensive tools."
    )
    add_para(
        doc,
        "Finally, Stage D (Full CyberFluxAI with Citation Verification + HITL Policy + SHA-256 Audit) ensures operational safety: in controlled negative ablation testing inside test_verify_citations_flags_hallucinated_ids, injecting a single fabricated log citation (EVT-9999) alongside one valid log citation (EVT-1001) immediately dropped citation_faithfulness from 1.00 to 0.50 and flagged the fabricated reference as verified=False. Thus, every architectural layer contributes measurable diagnostic, semantic, or governance assurance."
    )

    add_h2(doc, "5.3.5 Operational Investigation Complexity and Qualitative Explainability Assessment")
    add_para(
        doc,
        "Beyond numeric detection scores, evaluating CyberFluxAI from an operational SOC workflow perspective highlights substantial reductions in investigative friction. In conventional Tier-1 triage, analyzing a four-stage attack spanning 18 failed SSH logins, a successful service-account compromise, a curl-to-bash Mimikatz download, and a Cobalt Strike C2 beacon requires querying three separate log indices, manually extracting six distinct IOCs, cross-referencing four MITRE ATT&CK technique pages, drafting escalation notes, and verifying firewall block rules against internal subnets. CyberFluxAI automates this entire investigative synthesis in seconds while presenting an auditable four-step reasoning trace, directional XAI feature bars, exact log-ID citations, and pre-validated rollback commands."
    )
    add_para(
        doc,
        "Equally important, qualitative inspection of the generated IncidentReport structures confirms strict adherence to NIST SP 800-61 containment principles. Rather than recommending destructive actions (such as host wiping) or blocking RFC 1918 internal addresses, PolicyEngine restricts automatic execution exclusively to low-risk case ticketing while holding IP blocking, account disablement, WAF virtual patching, and endpoint quarantine cleanly for Human-in-the-Loop analyst authorization. Thus, high triage velocity is achieved without surrendering human operational control."
    )

    add_h1(doc, "5.4 Summary of Results")
    add_para(
        doc,
        "Chapter 5 presented the comprehensive empirical evaluation of CyberFluxAI across large-scale NetFlow intrusion detection, diagnostic confusion matrix auditing, multi-stage enterprise correlation, RAG retrieval quality, citation faithfulness, telemetry degradation stress testing, and baseline model comparison. On 35,069 unseen UNSW-NB15 test flows, CyberFluxAI achieved 95.01% accuracy, 93.58% precision, 99.50% recall, 96.45% F1-score, 0.9936 ROC-AUC, 0.9969 Average Precision, and 0.0469 Equal Error Rate, missing only 119 out of 23,869 real attack flows."
    )
    add_para(
        doc,
        "Threshold calibration confirmed smooth controllability peaking at 96.91% F1-score (tau = 0.65), while stress-testing demonstrated 91.7% ROC-AUC retention even under 40% dropped telemetry columns (+0.1067 AUC over Logistic Regression) and 99.3% retention under coarse byte/rate quantization. Simultaneously, two-stage SecureBERT 2.0 RAG achieved 1.00 Recall@3 and 1.00 MRR@5, multi-stage enterprise triage produced 100% programmatic citation faithfulness across correlated Critical incidents, and all 10 automated pytest regression tests verified policy blocking, HITL approval execution, and SHA-256 tamper detection. Collectively, these results validate CyberFluxAI as an accurate, transparent, and trustworthy framework for modern SOC incident response."
    )
