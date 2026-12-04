"""Generate the IEEE-structured CyberFluxAI research paper (.docx) matching the reference structure and word count."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

ROOT_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT_DIR / "paper_assets"
OUT_DOCX = ROOT_DIR / "CyberFluxAI_Research_Paper.docx"


def _set_cell_shading(cell, fill_hex: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill_hex)
    tc_pr.append(shd)


def _set_table_borders(table) -> None:
    tbl_pr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    for edge in ("top", "bottom", "insideH"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "6")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "333333")
        borders.append(el)
    for edge in ("left", "right", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "none")
        borders.append(el)
    tbl_pr.append(borders)


def _add_body(doc: Document, text: str, bold_prefix: str = "", space_after: float = 6) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = 1.15
    if bold_prefix:
        r_pre = p.add_run(bold_prefix)
        r_pre.bold = True
        r_pre.italic = True
        r_pre.font.name = "Times New Roman"
        r_pre.font.size = Pt(10)
    r = p.add_run(text)
    r.font.name = "Times New Roman"
    r.font.size = Pt(10)


def _add_section_heading(doc: Document, title: str) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.space_before = Pt(10)
    p.paragraph_format.space_after = Pt(4)
    r = p.add_run(title)
    r.bold = True
    r.font.name = "Times New Roman"
    r.font.size = Pt(11.5)
    r.font.color.rgb = RGBColor(0x0B, 0x3C, 0x6D)


def _add_subheading(doc: Document, title: str) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.space_before = Pt(7)
    p.paragraph_format.space_after = Pt(3)
    r = p.add_run(title)
    r.bold = True
    r.italic = True
    r.font.name = "Times New Roman"
    r.font.size = Pt(10.5)


def _add_figure(doc: Document, img_path: Path, caption: str, width_in: float = 6.2) -> None:
    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.paragraph_format.space_before = Pt(6)
    p_img.paragraph_format.space_after = Pt(2)
    run = p_img.add_run()
    run.add_picture(str(img_path), width=Inches(width_in))

    p_cap = doc.add_paragraph()
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cap.paragraph_format.space_before = Pt(0)
    p_cap.paragraph_format.space_after = Pt(6)
    rc = p_cap.add_run(caption)
    rc.italic = True
    rc.font.name = "Times New Roman"
    rc.font.size = Pt(9)


def _add_table(doc: Document, title: str, headers: List[str], rows: List[List[str]]) -> None:
    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_title.paragraph_format.space_before = Pt(6)
    p_title.paragraph_format.space_after = Pt(3)
    rt = p_title.add_run(title)
    rt.bold = True
    rt.font.name = "Times New Roman"
    rt.font.size = Pt(9.5)

    table = doc.add_table(rows=len(rows) + 1, cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(table)

    for col_idx, h in enumerate(headers):
        cell = table.rows[0].cells[col_idx]
        _set_cell_shading(cell, "E9EFF6")
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(2)
        p.paragraph_format.space_after = Pt(2)
        r = p.add_run(h)
        r.bold = True
        r.font.name = "Times New Roman"
        r.font.size = Pt(9)

    for r_idx, row_vals in enumerate(rows, start=1):
        for c_idx, val in enumerate(row_vals):
            cell = table.rows[r_idx].cells[c_idx]
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT if c_idx == 0 else WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_before = Pt(2)
            p.paragraph_format.space_after = Pt(2)
            r = p.add_run(val)
            if r_idx == 1 and "Proposed" in row_vals[0]:
                r.bold = True
            r.font.name = "Times New Roman"
            r.font.size = Pt(9)

    sp = doc.add_paragraph()
    sp.paragraph_format.space_before = Pt(0)
    sp.paragraph_format.space_after = Pt(4)


def main() -> None:
    metrics = json.loads((ASSETS_DIR / "paper_metrics.json").read_text(encoding="utf-8"))
    cm = metrics["confusion_matrix"]

    doc = Document()
    for section in doc.sections:
        section.top_margin = Inches(0.75)
        section.bottom_margin = Inches(0.75)
        section.left_margin = Inches(0.8)
        section.right_margin = Inches(0.8)

    # Title
    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_title.paragraph_format.space_after = Pt(8)
    rt = p_title.add_run(
        "CyberFluxAI: A GenAI-Powered System for Rapid and Explainable Cybersecurity Incident Response"
    )
    rt.bold = True
    rt.font.name = "Times New Roman"
    rt.font.size = Pt(16)

    # Author block matching reference IEEE multi-author layout
    author_table = doc.add_table(rows=1, cols=3)
    author_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    author_lines = [
        "1st Given Name Surname\ndept. name of organization (of Affiliation)\nname of organization (of Affiliation)\nCity, Country\nemail address or ORCID",
        "2nd Given Name Surname\ndept. name of organization (of Affiliation)\nname of organization (of Affiliation)\nCity, Country\nemail address or ORCID",
        "3rd Given Name Surname\ndept. name of organization (of Affiliation)\nname of organization (of Affiliation)\nCity, Country\nemail address or ORCID",
    ]
    for idx, block in enumerate(author_lines):
        cell = author_table.rows[0].cells[idx]
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(6)
        r = p.add_run(block)
        r.font.name = "Times New Roman"
        r.font.size = Pt(8.5)

    # Abstract
    _add_body(
        doc,
        "The rapid evolution of cyber threats, coupled with the increasing volume and complexity of security events, has made timely and effective cybersecurity incident response a critical challenge for modern organizations. Conventional incident response approaches often depend on manual log analysis, fragmented security tools, and the domain expertise of security analysts, leading to delayed investigations, increased operational workload, and difficulties in interpreting multi-stage attack scenarios. To address these limitations, this paper presents CyberFluxAI, an integrated Generative Artificial Intelligence (GenAI)-powered incident response system designed for rapid, explainable, and accountable security operations. CyberFluxAI combines dual-mode machine learning flow and telemetry classification using Random Forests, domain-specific cybersecurity Named Entity Recognition via SecureBERT 2.0, two-stage Retrieval-Augmented Generation (RAG) over MITRE ATT&CK, NIST SP 800-61, CVE, and Sigma playbooks, and Large Language Model (LLM)-assisted reasoning via Foundation-Sec-8B. Furthermore, a multi-level explainability mechanism couples baseline-marginal feature attributions with programmatic citation verification, while policy-based guardrails, Human-in-the-Loop (HITL) validation, and SHA-256 hash-chained audit logs prevent unauthorized automated remediation. Experimental evaluation on 175,341 UNSW-NB15 network flows demonstrates 95.01% accuracy, 99.50% recall, 96.45% F1-score, and 0.9936 ROC-AUC alongside 100% citation faithfulness.",
        bold_prefix="Abstract—",
    )

    # Keywords
    _add_body(
        doc,
        "Cybersecurity Incident Response, Explainable AI (XAI), Generative Artificial Intelligence, Retrieval-Augmented Generation (RAG), SecureBERT 2.0, Foundation-Sec-8B, UNSW-NB15, Human-in-the-Loop (HITL), Threat Correlation, Policy-Based Governance.",
        bold_prefix="Keywords—",
    )

    # I. Introduction
    _add_section_heading(doc, "I. Introduction")
    _add_body(
        doc,
        "Modern enterprise networks generate immense volumes of heterogeneous security telemetry across firewalls, Intrusion Detection Systems (IDS), Endpoint Detection and Response (EDR) agents, Web Application Firewalls (WAF), and authentication servers. As adversaries adopt automated exploitation chains, credential stuffing, living-off-the-land payload execution, and encrypted Command-and-Control (C2) channels, Security Operations Centers (SOCs) face severe alert fatigue. Conventional Security Information and Event Management (SIEM) and Security Orchestration, Automation, and Response (SOAR) pipelines rely heavily on static correlation rules and manual triage by experienced analysts. While rule-based signatures detect known indicators reliably, they struggle to synthesize multi-stage attack narratives across disparate sensors or provide transparent justifications for containment decisions, resulting in elevated Mean Time to Detect (MTTD) and Mean Time to Respond (MTTR)."
    )
    _add_body(
        doc,
        "Existing machine learning and artificial intelligence approaches to intrusion detection and automated triage have focused primarily on isolated classification tasks, such as binary anomaly scoring on tabular flow features or standalone text summarization using general-purpose Large Language Models (LLMs). Earlier intrusion detection pipelines centered on shallow statistical thresholds or single-model classifiers without contextual threat intelligence [1], [2]. Conversely, naive LLM deployments without retrieval grounding risk generating plausible yet unverified remediation commands or misattributing adversarial techniques [3]. Three fundamental challenges continue to limit the adoption of AI-driven incident response in operational SOCs:"
    )
    _add_body(
        doc,
        "1. Alert Fatigue and Fragmented Correlation: High false-positive rates and isolated single-event alerts force analysts to manually correlate authentication failures, post-exploitation shell commands, and outbound network flows across separate logs.",
        space_after=3,
    )
    _add_body(
        doc,
        "2. Opaque Black-Box Decisions and LLM Hallucinations: Purely discriminative models output risk scores without human-interpretable feature attributions, whereas ungrounded LLMs can fabricate Indicators of Compromise (IOCs), CVEs, or unsafe containment actions.",
        space_after=3,
    )
    _add_body(
        doc,
        "3. Lack of Governance and Auditability: Fully autonomous remediation risks disrupting critical internal infrastructure (such as domain controllers or production databases) unless constrained by explicit policy guardrails, Human-in-the-Loop (HITL) approval, and tamper-evident audit logs.",
    )
    _add_body(
        doc,
        "Numerous benchmark datasets and standardized frameworks have been established to advance intrusion detection and structured incident handling. Moustafa and Slay introduced the UNSW-NB15 dataset [1], providing a comprehensive corpus of modern normal and synthetic attack traffic spanning nine distinct attack categories. Similarly, Sharafaldin et al. [4] developed CIC-IDS2017 to evaluate flow-based intrusion classifiers under realistic traffic profiles. For standardized threat taxonomy and response procedures, Strom et al. [5] formalized the MITRE ATT&CK knowledge base of adversarial tactics and techniques, while NIST Special Publication 800-61 [6] established lifecycle guidelines covering detection, analysis, containment, eradication, and recovery."
    )
    _add_body(
        doc,
        "In parallel, domain-adapted transformer architectures and Retrieval-Augmented Generation (RAG) have transformed technical text analysis. Vaswani et al. [7] introduced the self-attention Transformer architecture, enabling bidirectional encoders such as BERT [8] and long-context ModernBERT [9]. Within cybersecurity, Aghaei et al. introduced SecureBERT [10] and subsequently SecureBERT 2.0 [11], pretraining ModernBERT encoders across large-scale vulnerability advisories, threat reports, and source code for high-precision Named Entity Recognition (NER) and semantic retrieval. Lewis et al. [12] demonstrated that RAG significantly improves factual grounding by conditioning generative models on retrieved external documents, while Xiao et al. [13] advanced dense text embeddings via BGE. More recently, Kassianik et al. [14] released Foundation-Sec-8B, an 8-billion-parameter Llama-3.1-based [15] cybersecurity LLM evaluated on CTI-Bench [16] for threat intelligence reasoning and root-cause mapping."
    )
    _add_body(
        doc,
        "To ensure trustworthy deployment, Explainable AI (XAI) frameworks such as SHAP by Lundberg and Lee [17] and LIME by Ribeiro et al. [18] quantify individual feature contributions behind model predictions, while Random Forests introduced by Breiman [2] provide robust ensemble baselines for tabular network flows. Integrating these advances, this paper proposes CyberFluxAI, an end-to-end GenAI-powered incident response framework that unifies machine learning flow and log detection, SecureBERT 2.0 IOC extraction, two-stage bi-encoder and cross-encoder RAG retrieval, Foundation-Sec-8B reasoning, citation verification, policy-controlled HITL execution, and cryptographic SHA-256 audit logging."
    )

    # II. Numerical Method
    _add_section_heading(doc, "II. Numerical Method")
    _add_body(
        doc,
        "The proposed CyberFluxAI framework integrates quantitative threat detection with contextual Retrieval-Augmented Generation and policy-gated reasoning through two parallel analytical streams: the Telemetry and ML Detection Stream and the NLP/RAG Knowledge Grounding Stream. Given a stream of normalized security events E = {e_1, e_2, ..., e_n}, each event is transformed into a numerical feature vector x_i and evaluated by a Random Forest ensemble to compute a calibrated threat probability score S_ML(x_i). Simultaneously, correlated suspicious events grouped by host, IP address, and temporal window form an incident bundle B, from which SecureBERT 2.0 NER extracts structured IOCs while a two-stage bi-encoder and cross-encoder retriever selects the top-k relevant knowledge chunks C_RAG from MITRE ATT&CK, NIST SP 800-61, CVE, and Sigma documentation."
    )
    _add_body(
        doc,
        "Let us denote the ML threat score vector and retrieved RAG evidence context for incident bundle B as S_ML(B) and C_RAG(B), respectively. The unified incident decision, explainable report synthesis, and policy-gated action formulation can be expressed mathematically as:"
    )

    p_eq = doc.add_paragraph()
    p_eq.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_eq.paragraph_format.space_before = Pt(4)
    p_eq.paragraph_format.space_after = Pt(4)
    req = p_eq.add_run(
        "y = I( S_agg(B) >= tau* ),   R = Psi( G_theta(B, C_RAG(B), Phi_XAI(B)) ),   A_exec = Pi_policy(R, H_HITL)      (1)"
    )
    req.bold = True
    req.italic = True
    req.font.name = "Times New Roman"
    req.font.size = Pt(9.5)

    _add_body(
        doc,
        "Where: S_agg(B) = 0.65 * max_i S_ML(x_i) + 0.35 * mean_i S_ML(x_i) + delta_stage is the multi-stage correlated threat score; tau* is the calibrated detection threshold; I(.) is the binary incident trigger indicator; G_theta is the generative LLM reasoning engine conditioned on retrieved context C_RAG(B) and baseline-marginal XAI attributions Phi_XAI(B); Psi(.) is the programmatic citation verifier ensuring faithfulness against raw log IDs and retrieved chunk IDs; R is the structured incident report; and Pi_policy enforces risk-tiered rules and Human-in-the-Loop approval H_HITL prior to executing containment actions A_exec. For each top feature j, marginal attribution is computed as phi_j(x) = S_ML(x) - S_ML(x_[j <- b_j]), where b_j represents the normal-traffic baseline median."
    )

    # III. Proposed Methodology
    _add_section_heading(doc, "III. Proposed Methodology")
    _add_subheading(doc, "Dataset and Preprocessing")
    _add_body(
        doc,
        "To validate network intrusion detection under realistic telemetry distributions alongside application-layer attacks, CyberFluxAI is evaluated on two complementary corpora: (1) the real-world UNSW-NB15 benchmark dataset [1] (Mouwiya/UNSW-NB15 training split comprising 175,341 labeled network flow records across 40 flow attributes and 10 classes: 56,000 Normal flows and 119,341 attacks spanning Generic, Exploits, Fuzzers, DoS, Reconnaissance, Analysis, Backdoor, Shellcode, and Worms), and (2) a multi-stage enterprise security telemetry suite covering SSH brute-force bursts, remote curl-to-bash payload execution, Mimikatz credential dumping, Cobalt Strike C2 beaconing, and obfuscated Apache Log4j2 JNDI (CVE-2021-44228) exploitation alongside benign corporate VPN and database traffic."
    )
    _add_body(
        doc,
        "For the UNSW-NB15 dataset, strict stratified partitioning divides the 175,341 flow records into 80% training (140,272 flows) and 20% independent held-out testing (35,069 flows), preserving class proportions across all ten categories without data leakage. Representative class distributions and the top discriminative NetFlow attributes learned from the dataset are illustrated in Fig. 1."
    )

    _add_figure(
        doc,
        ASSETS_DIR / "fig1_dataset_samples.png",
        "Fig. 1. Representative UNSW-NB15 class distribution (175,341 flows) and top-10 discriminative NetFlow features used by CyberFluxAI.",
    )

    _add_body(
        doc,
        "Data preprocessing is performed uniformly across heterogeneous ingestion formats (JSON, CSV, and unstructured syslog lines) via the LogNormalizer module. Categorical network protocol, service, and connection-state fields (proto, service, state) are transformed using an OrdinalEncoder configured with unknown-category handling, while 37 continuous and discrete flow counters (dur, spkts, dpkts, sbytes, dbytes, rate, sttl, dttl, sload, dload, tcprtt, ct_state_ttl, and related connection-tracking metrics) are coerced to float32 precision with zero imputation for missing entries. For unstructured authentication, EDR, and WAF logs, the normalizer extracts source/destination IPv4 addresses, ports, usernames, HTTP/shell status codes, and derived behavioral indicators including failed-attempt counts, log-scaled outbound bytes, outbound-to-inbound byte ratios, and off-hours activity flags. Standardized ingestion ensures consistent downstream correlation and explainable scoring across both NetFlow sensors and host-based logs."
    )

    _add_subheading(doc, "Proposed CyberFluxAI Model Architecture")
    _add_body(
        doc,
        "The proposed architecture orchestrates six modular stages in a unified pipeline, balancing low-latency tabular and encoder inference with retrieval-grounded LLM reasoning and deterministic governance, as depicted in Fig. 2."
    )

    _add_figure(
        doc,
        ASSETS_DIR / "fig2_architecture.png",
        "Fig. 2. Overall system architecture of the proposed CyberFluxAI framework integrating ML detection, SecureBERT 2.0 NER/RAG, Foundation-Sec-8B reasoning, HITL policy controls, and SHA-256 audit logging.",
    )

    _add_body(
        doc,
        "In the detection tier, MLThreatDetector operates in dual mode: NetFlow records containing UNSW-NB15 attributes are routed to a 120-tree Random Forest classifier trained on 140,272 flows, whereas host and application logs are scored by a calibrated 160-tree behavioral classifier. Correlated alerts within a 30-minute temporal window are consolidated by EventCorrelator into multi-event IncidentBundle objects with a multi-stage escalation bonus when distinct attack tactics co-occur. For unstructured malicious logs, HFSecurityExtractor runs cisco-ai/SecureBERT2.0-NER (ModernBERT-based, ~0.1B parameters) combined with structural regex extractors to capture CVEs, IPv4 addresses, malicious URLs, and malware signatures. Subsequently, CyberRAGRetriever performs two-stage retrieval over a curated knowledge base of MITRE ATT&CK techniques, NIST SP 800-61 playbooks, CISA KEV advisories, and Sigma rules using cisco-ai/SecureBERT2.0-biencoder followed by cisco-ai/SecureBERT2.0-cross_encoder reranking. Finally, IncidentReasoningEngine synthesizes a structured IncidentReport (via Foundation-Sec-8B-Instruct or a deterministic Grounded Evidence Synthesizer fallback), verifies every citation programmatically, enforces YAML policy guardrails, and logs all decisions to an append-only SHA-256 hash-chained SQLite ledger."
    )

    _add_subheading(doc, "Training, Calibration, and Optimization")
    _add_body(
        doc,
        "The UNSW-NB15 Random Forest classifier is trained using 120 decision estimators, maximum depth 22, minimum samples per leaf 2, and balanced subsample class weighting to ensure high sensitivity on rare attack classes such as Backdoor, Shellcode, and Worms. Model training completes in 7.21 seconds on multi-core CPU hardware without requiring discrete GPU acceleration. To avoid single-row threadpool contention during live triage, inference executes with n_jobs=1 and batches each target flow alongside 12 normal-baseline perturbations into a single vectorized predict_proba call."
    )
    _add_body(
        doc,
        "In operational cybersecurity triage, minimizing false negatives (missed attacks) is critical because undetected intrusions enable lateral movement and data exfiltration. Consequently, decision threshold calibration is analyzed across tau in [0.25, 0.75]. While tau = 0.50 achieves 99.50% recall and 96.45% F1-score on UNSW-NB15, setting the pipeline anomaly threshold to tau* = 0.55 balances 99.18% recall with improved precision (94.19%, F1 = 96.62%), and tau = 0.65 reaches peak F1 = 96.91%. For RAG retrieval, top-15 dense candidates are reranked to the top-5 snippets prior to report synthesis."
    )

    _add_subheading(doc, "Practical Applications and Deployment Considerations")
    _add_body(
        doc,
        "To translate the proposed architecture into an operational analyst tool, an interactive SOC console is implemented in Streamlit (ui/app.py) alongside a FastAPI REST service (api/main.py). The prototype supports one-click sample attack scenarios, UNSW-NB15 NetFlow CSV ingestion, custom JSON/CSV log uploads, and raw syslog pasting. As shown in Fig. 3, the interface presents severity metrics, citation faithfulness badges, interactive Altair feature-attribution charts, extracted IOC tables, and policy-gated HITL approval buttons."
    )

    _add_figure(
        doc,
        ASSETS_DIR / "fig3_streamlit_ui.png",
        "Fig. 3. Streamlit-based implementation of CyberFluxAI showing severity assessment, ML feature attribution (XAI), extracted IOCs, verified RAG citations, and HITL policy controls.",
    )

    _add_body(
        doc,
        "Special engineering care addresses workstation deployment constraints such as an Intel Core Ultra 5 CPU with 24 GB RAM and Windows Application Control policies. First, CyberFluxAI employs cache-first local loading (local_files_only=True) after an upfront PyTorch availability check, eliminating redundant network downloads on startup. Second, when HF_TOKEN is configured, pure-Python HuggingFace InferenceClient endpoints power NER, dense embeddings, and Foundation-Sec-8B reasoning with minimal local RAM overhead; offline TF-IDF and grounded synthesis fallbacks guarantee uninterrupted operation in air-gapped environments. Policy rules in policies.yaml automatically execute low-risk ticket creation, block unsafe internal CIDR or host-wipe actions, and mandate analyst sign-off for IP blocking, account disablement, and host isolation."
    )

    # IV. Results and Discussions
    _add_section_heading(doc, "IV. Results and Discussions")
    _add_body(
        doc,
        "CyberFluxAI was evaluated across three complementary dimensions: (1) flow-based threat detection on the 35,069 unseen UNSW-NB15 test flows, (2) end-to-end multi-stage attack correlation, RAG retrieval, and citation faithfulness on enterprise telemetry, and (3) automated unit and API integration tests verifying policy guardrails and audit-log tamper detection."
    )

    _add_subheading(doc, "Model Performance Metrics")
    _add_body(
        doc,
        "On the held-out UNSW-NB15 test split (35,069 flows; 11,200 Normal and 23,869 Attack flows), the trained CyberFluxAI Random Forest detector achieved the following empirical metrics at operating threshold tau = 0.50: Test Accuracy: 95.01%, Precision: 93.58%, Recall: 99.50% (detecting 23,750 of 23,869 attack flows), F1-Score: 96.45%, Area Under ROC Curve (ROC-AUC): 0.9936, Average Precision (AP): 0.9969, and Equal Error Rate (EER): 0.0469. Across 10-class attack-category classification, the model achieved 77.75% accuracy and 80.45% weighted F1. On the cybersecurity RAG benchmark using SecureBERT 2.0 bi-encoder and cross-encoder reranking, the system attained Recall@3 = 1.00 and MRR@5 = 1.00, while end-to-end citation verification yielded 100% citation faithfulness across all correlated incidents and 10/10 passing pytest checks."
    )

    _add_subheading(doc, "Confusion Matrix Analysis")
    _add_body(
        doc,
        "To evaluate operational false-alarm versus missed-attack trade-offs, the binary confusion matrix was computed over all 35,069 independent UNSW-NB15 test flows, as summarized in TABLE I and Fig. 4(B)."
    )

    _add_table(
        doc,
        "Table 1. Confusion matrix analysis (UNSW-NB15 Test Split, N = 35,069)",
        ["Actual \\ Predicted", "Predicted Normal", "Predicted Attack"],
        [
            ["Actual Normal", f"{cm['tn']:,} (True Negatives)", f"{cm['fp']:,} (False Positives)"],
            ["Actual Attack", f"{cm['fn']:,} (False Negatives)", f"{cm['tp']:,} (True Positives)"],
        ],
    )

    _add_body(
        doc,
        f"The detector correctly identified {cm['tn']:,} normal flows and {cm['tp']:,} attack flows while producing only {cm['fn']:,} false negatives (a 0.50% miss rate across 23,869 attacks). False positives ({cm['fp']:,} normal flows, 14.55% of normal traffic) arose primarily from benign flows sharing short connection lifetimes and transient port patterns with fuzzing or reconnaissance probes. In SOC triage, pairing near-zero missed attacks with baseline-marginal XAI attributions allows analysts to dismiss low-risk false positives rapidly while ensuring critical intrusions are never silently dropped."
    )

    _add_subheading(doc, "Explainability, RAG Grounding, and Operating Trajectory")
    _add_body(
        doc,
        "Fig. 4 illustrates the empirical discriminative performance of CyberFluxAI on the 35,069 unseen UNSW-NB15 test flows: (A) the ROC trajectory yielding an AUC of 0.9936, (B) the test confusion matrix demonstrating 99.50% attack sensitivity, and (C) the Precision-Recall curve sustaining precision above 0.93 across high-recall operating points (AP = 0.9969). Furthermore, on the multi-stage enterprise telemetry scenario (8 events spanning SSH brute-force, curl payload staging, Mimikatz dumping, Cobalt Strike C2, and CVE-2021-44228 Log4Shell), EventCorrelator consolidated 6 malicious alerts into 2 Critical incidents while leaving benign SSO and PostgreSQL events unflagged. Programmatic verification confirmed 100% grounded citations across raw log IDs, MITRE/NIST chunk IDs, and ML feature attributions, with SHA-256 hash-chain integrity verified before and after HITL approvals."
    )

    _add_figure(
        doc,
        ASSETS_DIR / "fig4_roc_cm_pr.png",
        "Fig. 4. Empirical evaluation results on the held-out UNSW-NB15 test set (N = 35,069): (A) ROC Curve (AUC = 0.9936), (B) Confusion Matrix, and (C) Precision-Recall Trajectory (AP = 0.9969).",
    )

    _add_subheading(doc, "Robustness Stress-Testing Under Telemetry Degradation")
    _add_body(
        doc,
        "Real-world SOC pipelines frequently encounter incomplete sensor exports, noisy packet counters, and coarse flow aggregation. To assess operational resilience, the UNSW-NB15 detector was benchmarked against a Logistic Regression baseline across four stress scenarios on the 35,069 test flows: (1) randomly dropped telemetry features from 0% to 40%, (2) additive Gaussian sensor noise scaled by per-feature standard deviation (sigma from 0.0 to 0.75), (3) coarse quantization rounding of byte and rate fields (step size 1 to 1,000), and (4) decision threshold calibration across tau in [0.25, 0.75]."
    )

    _add_figure(
        doc,
        ASSETS_DIR / "fig5_robustness.png",
        "Fig. 5. Robustness benchmarks under telemetry degradation: (A) Missing/dropped flow features, (B) Additive Gaussian sensor noise, (C) Coarse byte/rate quantization, and (D) Decision threshold calibration trade-off.",
    )

    _add_body(
        doc,
        "As shown in Fig. 5, the proposed Random Forest detector demonstrates substantial resilience to missing telemetry and quantization. When 40% of flow features are randomly zeroed out, CyberFluxAI preserves an ROC-AUC of 0.9107 (91.7% retention of its 0.9936 clean baseline), whereas Logistic Regression degrades sharply to 0.8040. Under coarse byte/rate quantization (step = 1,000), CyberFluxAI retains an ROC-AUC of 0.9871. Under severe additive Gaussian noise (sigma = 0.75), both models exhibit expected gradual attenuation (0.7994 vs. 0.8090 AUC), while threshold calibration in Fig. 5(D) confirms smooth precision-recall controllability peaking at F1 = 96.91% (tau = 0.65)."
    )

    _add_subheading(doc, "Comparative Analysis with Existing Methods")
    _add_body(
        doc,
        "To benchmark detection efficacy, CyberFluxAI was compared against three classical machine learning baselines—Decision Tree, Logistic Regression, and Gaussian Naive Bayes—trained and evaluated on the identical 140,272/35,069 UNSW-NB15 stratified split. The comparative results are presented in TABLE II."
    )

    comp_rows = [
        [
            r["model"],
            f"{r['accuracy']:.2f}",
            f"{r['precision']:.2f}",
            f"{r['recall']:.2f}",
            f"{r['f1']:.2f}",
            f"{r['roc_auc']:.4f}",
        ]
        for r in metrics["comparison"]
    ]
    _add_table(
        doc,
        "Table 2. Comparison Analysis on Held-Out UNSW-NB15 Test Split",
        ["Model", "Accuracy (%)", "Precision (%)", "Recall (%)", "F1-Score (%)", "ROC-AUC"],
        comp_rows,
    )

    _add_body(
        doc,
        "As shown in TABLE II, the proposed CyberFluxAI detector achieves the highest Recall (99.50%) and highest ROC-AUC (0.9936) among all evaluated models, outperforming Logistic Regression by +1.51% in accuracy and +1.05% in F1-score, and outperforming Gaussian Naive Bayes by +10.41% in accuracy and +6.90% in F1-score. While an unconstrained single Decision Tree achieves marginally higher raw precision at tau = 0.50, it suffers a substantially higher false-negative miss rate (3.35% vs. 0.50%) and lower ranking AUC (0.9816 vs. 0.9936). Moreover, calibrating CyberFluxAI's threshold to tau = 0.65 yields 96.91% F1-score, surpassing all baselines while preserving explainable feature attributions, RAG playbook citations, and HITL governance."
    )

    # V. Conclusion
    _add_section_heading(doc, "V. Conclusion")
    _add_body(
        doc,
        "The growing scale and sophistication of multi-stage cyberattacks require incident response systems that combine rapid automated triage with transparent, accountable decision support. This paper presented CyberFluxAI, an integrated GenAI-powered incident response framework uniting Random Forest flow and telemetry detection, SecureBERT 2.0 NER and two-stage RAG retrieval, Foundation-Sec-8B reasoning, baseline-marginal XAI, citation verification, policy-based HITL controls, and SHA-256 hash-chained audit logging. Empirical evaluation on 35,069 unseen UNSW-NB15 network flows achieved 95.01% accuracy, 93.58% precision, 99.50% recall, 96.45% F1-score, and 0.9936 ROC-AUC, alongside 100% RAG Recall@3, 100% citation faithfulness, and verified audit-chain integrity. Remaining prototype boundaries include simulated rather than live firewall/EDR execution, reliance on external HF_TOKEN credentials when running 8B LLM inference without local GPU memory, and static local threat-intelligence feeds. Future work will incorporate live STIX/TAXII threat feeds, larger CIC-IDS2017 cross-dataset generalization, and quantized local GGUF reasoning acceleration."
    )

    # References
    _add_section_heading(doc, "References")
    refs = [
        '[1] N. Moustafa and J. Slay, "UNSW-NB15: A comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)," in Proc. IEEE Military Communications and Information Systems Conf. (MilCIS), 2015, pp. 1–6.',
        '[2] L. Breiman, "Random forests," Machine Learning, vol. 45, no. 1, pp. 5–32, Oct. 2001.',
        '[3] Y. Bang et al., "A multitask, multilingual, multimodal evaluation of ChatGPT on reasoning, hallucination, and interactivity," in Proc. IJCNLP-AACL, 2023, pp. 675–718.',
        '[4] I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward generating a new intrusion detection dataset and intrusion traffic characterization," in Proc. ICISSP, 2018, pp. 108–116.',
        '[5] B. E. Strom, A. Applebaum, D. P. Miller, K. C. Nickels, A. G. Pennington, and C. B. Thomas, "MITRE ATT&CK: Design and philosophy," The MITRE Corporation, Tech. Rep., 2018.',
        '[6] P. Cichonski, T. Millar, T. Grance, and K. Scarfone, "Computer security incident handling guide," NIST Special Publication 800-61 Rev. 2, Aug. 2012.',
        '[7] A. Vaswani et al., "Attention is all you need," in Advances in Neural Information Processing Systems (NeurIPS), vol. 30, 2017, pp. 5998–6008.',
        '[8] J. Devlin, M.-W. Chang, K. Lee, and K. Toutanova, "BERT: Pre-training of deep bidirectional transformers for language understanding," in Proc. NAACL-HLT, 2019, pp. 4171–4186.',
        '[9] B. Warner et al., "Smarter, better, faster, longer: A modern bidirectional encoder for fast, memory efficient, and long context finetuning and inference," arXiv:2412.13663, 2024.',
        '[10] E. Aghaei, X. Niu, W. Shadid, and E. Al-Shaer, "SecureBERT: A domain-specific language model for cybersecurity," in Security and Privacy in Communication Networks (SecureComm), Springer, 2022.',
        '[11] E. Aghaei et al., "SecureBERT 2.0: Advanced domain-specific cybersecurity language model," Cisco AI Technical Release, 2025.',
        '[12] P. Lewis et al., "Retrieval-augmented generation for knowledge-intensive NLP tasks," in Advances in Neural Information Processing Systems (NeurIPS), vol. 33, 2020, pp. 9459–9474.',
        '[13] S. Xiao, Z. Liu, P. Zhang, N. Muennighoff, D. Lian, and J.-Y. Nie, "C-Pack: Packed resources for general Chinese embeddings," in Proc. 47th Int. ACM SIGIR Conf., 2024.',
        '[14] P. Kassianik et al., "Llama-3.1-FoundationAI-SecurityLLM-Base-8B technical report," arXiv:2504.21039, 2025.',
        '[15] A. Grattafiori et al., "The Llama 3 herd of models," arXiv:2407.21783, 2024.',
        '[16] M. T. Alam et al., "CTI-Bench: A benchmark for evaluating LLMs in cyber threat intelligence," arXiv:2406.07599, 2024.',
        '[17] S. M. Lundberg and S.-I. Lee, "A unified approach to interpreting model predictions," in Advances in Neural Information Processing Systems (NeurIPS), vol. 30, 2017, pp. 4765–4774.',
        '[18] M. T. Ribeiro, S. Singh, and C. Guestrin, ""Why should I trust you?": Explaining the predictions of any classifier," in Proc. 22nd ACM SIGKDD Int. Conf., 2016, pp. 1135–1144.',
    ]
    for ref in refs:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.left_indent = Inches(0.25)
        p.paragraph_format.first_line_indent = Inches(-0.25)
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(2.5)
        r = p.add_run(ref)
        r.font.name = "Times New Roman"
        r.font.size = Pt(8.5)

    doc.save(str(OUT_DOCX))

    # Count words across all paragraphs + table cells
    all_words: List[str] = []
    for p in doc.paragraphs:
        all_words.extend(p.text.split())
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                all_words.extend(cell.text.split())

    print(f"Generated: {OUT_DOCX}")
    print(f"Total word count (including tables/references): {len(all_words)}")


if __name__ == "__main__":
    main()
