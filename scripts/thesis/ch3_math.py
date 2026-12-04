"""Chapter 3: Mathematical Model of the System for the CyberFluxAI Thesis."""

from __future__ import annotations

from pathlib import Path

from docx import Document

from scripts.thesis.doc_helpers import (
    add_chapter_title,
    add_equation,
    add_figure_with_prompt,
    add_h1,
    add_h2,
    add_para,
)


def build_chapter_3(doc: Document, assets_dir: Path, paper_assets_dir: Path) -> None:
    add_chapter_title(doc, "CHAPTER 3", "MATHEMATICAL MODEL OF THE SYSTEM", page_break=True)

    add_h1(doc, "3.1 Introduction")
    add_para(
        doc,
        "The mathematical foundations of explainable cybersecurity incident response address a composite problem spanning statistical hypothesis testing in high-dimensional telemetry spaces, metric-space semantic retrieval over domain knowledge graphs, conditional sequence synthesis under factual grounding constraints, and constrained policy optimization. In modern enterprise networks, the joint probability distribution of benign operational traffic and adversarial intrusion telemetry is highly non-linear, multi-modal, and non-stationary. Malicious actors continuously modify payload syntax, randomize port bindings, throttle packet transmission rates, and interleave benign requests to blend into normal traffic distributions. Early intrusion detection tools relied on heuristic thresholds or rigid signature matching without mathematical guarantees regarding precision-recall calibration, feature attribution faithfulness, or error propagation bounds."
    )
    add_para(
        doc,
        "Unimodal mathematical models exhibit well-documented failure modes when deployed independently in Security Operations Centers. Purely tabular discriminative classifiers operating on flow feature vectors x in R^d learn non-linear decision boundaries separating benign sessions from attack classes, yet they provide no structural mapping to adversarial tactics or human-readable remediation playbooks. Conversely, dense bi-encoder retrieval models project incident text into normalized hyperspherical embeddings to locate relevant MITRE ATT&CK and NIST SP 800-61 documents, but cannot process 40-dimensional floating-point NetFlow distributions directly. Furthermore, unconstrained generative language models estimate conditional token probabilities p_theta(w_t | w_<t, prompt) without deterministic verification against source evidence, creating nonzero probability mass for hallucinated log IDs, fabricated CVEs, or unsafe remediation targets."
    )
    add_para(
        doc,
        "To resolve these mathematical limitations, Chapter 3 formulates the complete Mathematical Model of the CyberFluxAI Incident Response System. Rather than treating threat detection, explainability, knowledge retrieval, and response governance as disconnected heuristics, CyberFluxAI defines an integrated pipeline of formal mathematical operators: (1) a Dual-Mode Telemetry Normalization and Feature Projection Operator transforming raw logs and UNSW-NB15 flows into typed numerical vectors; (2) an Ensemble Random Forest Probability Estimator paired with a Baseline-Marginal Shapley-style Feature Attribution Operator; (3) a Temporal Entity-Window Correlation Operator aggregating multi-stage alerts into Incident Bundles; (4) a Two-Stage Cosine Bi-Encoder and Cross-Encoder Semantic Reranking Operator; (5) a Conditioned Generative Reasoning and Programmatic Citation Verification Operator; and (6) a Deterministic Policy Guardrail and SHA-256 Cryptographic Hash-Chaining Operator. This rigorous mathematical formulation establishes bounded error behavior, deterministic auditability, and verifiable explainability across the entire incident response lifecycle."
    )
    add_para(
        doc,
        "Beyond functional modularity, formalizing CyberFluxAI mathematically provides explicit asymptotic complexity guarantees and numerical stability bounds required for real-time workstation operation. Specifically, feature extraction operates in O(d) time per event where d <= 40; Random Forest scoring and batched baseline-marginal XAI execute in O((K_xai + 1) * M * depth_max) operations in a single vectorized array traversal; temporal correlation scales linearly as O(n log n) in sorted event timestamps; Stage-1 bi-encoder cosine search executes in O(K_kb * d_emb) inner products while Stage-2 cross-encoder attention is bounded strictly to the top k_1 = 15 candidate chunks; and SHA-256 hash-chain verification runs in O(T) linear time over ledger entries. Thus, none of the mathematical stages exhibit quadratic blowup with incoming alert volume."
    )

    add_h1(doc, "3.2 Proposed System")
    add_para(
        doc,
        "The proposed CyberFluxAI system is architected as a hierarchical, six-stage computational pipeline engineered to ingest raw multi-sensor security telemetry, detect anomalous and malicious behaviors with calibrated confidence, explain every prediction quantitatively and textually, ground incident analyses in authoritative cybersecurity knowledge, and enforce policy-controlled Human-in-the-Loop containment. The end-to-end architectural schematic of the proposed CyberFluxAI framework, illustrating the flow from raw telemetry ingestion through parallel ML and NLP/RAG streams to governed response execution and audit logging, is shown in Fig. 3.1 below."
    )

    add_figure_with_prompt(
        doc,
        paper_assets_dir / "fig2_architecture.png",
        "Fig. 3.1: End-to-End Architectural Schematic of the Proposed CyberFluxAI Framework.",
        "Create a clean, publication-grade IEEE architectural schematic on a pure white background in 16:9 landscape orientation. Top navy banner: 'Overall System Architecture of the Proposed CyberFluxAI Framework'. Arrange six connected functional blocks from left to right with parallel center streams: Left Blue block 'Security Telemetry (Syslog, WAF, EDR, UNSW-NB15 Flows)' splits into Top Green block 'ML Threat Stream (RandomForest + Marginal Feature XAI Attribution)' and Bottom Purple block 'NLP & RAG Stream (SecureBERT 2.0 NER + Bi/Cross-Encoder RAG)'. Both streams merge into Amber block 'Reasoning & XAI (Foundation-Sec-8B LLM + Citation Verifier)', leading into Red block 'Policy & HITL (Risk Guardrails + Analyst Sign-Off)', and finally Dark Gray block 'Audit Log (SHA-256 Hash Chain)'. Crisp sans-serif fonts, clean directional arrows.",
    )

    add_para(
        doc,
        "In the first functional stage, heterogeneous telemetry streams—including UNSW-NB15 NetFlow CSV rows, JSON SIEM logs, authentication records, EDR process alerts, WAF HTTP logs, and unstructured syslog lines—enter the LogNormalizer module. Each incoming record is parsed into a validated SecurityEvent structure. Categorical flow attributes (proto, service, state) undergo ordinal encoding with unknown-token fallback, while continuous counters are coerced to 32-bit floating-point arrays. Unstructured textual logs simultaneously preserve raw message strings alongside regex-extracted IPv4 addresses, usernames, port identifiers, and failure counters."
    )
    add_para(
        doc,
        "In the second stage, events flow into the dual-mode MLThreatDetector. When an event contains UNSW-NB15 flow metadata, a 120-tree Random Forest classifier trained on 140,272 real network flows computes class probabilities across ten traffic categories and derives an attack score S_ML(x). Otherwise, a 160-tree behavioral classifier evaluates engineered log features across five security classes (Benign, Brute_Force_Auth, Remote_Execution_CredDump, C2_Exfiltration, Exploit_CVE_Injection). In parallel, vectorized leave-to-baseline perturbations compute exact per-feature XAI contributions. Events crossing the calibrated decision threshold tau* trigger the HFSecurityExtractor, which invokes cisco-ai/SecureBERT2.0-NER alongside deterministic structural regex patterns to extract CVEs, IPv4s, malicious URLs, hashes, and malware names."
    )
    add_para(
        doc,
        "In the third stage, EventCorrelator groups malicious detections sharing a primary host or IP entity within a 30-minute sliding window into an IncidentBundle B, computing an aggregated multi-stage severity score. In the fourth stage, CyberRAGRetriever constructs a composite query from the bundle's attack stage, categories, IOCs, and event logs, retrieving top-15 dense candidates via cisco-ai/SecureBERT2.0-biencoder and reranking them to the top-5 highest-relevance chunks via cisco-ai/SecureBERT2.0-cross_encoder. In the fifth stage, IncidentReasoningEngine synthesizes a structured IncidentReport via Foundation-Sec-8B-Instruct (or the deterministic Grounded Evidence Synthesizer), and verify_citations checks every claim against valid event IDs, chunk IDs, IOCs, and ML features. Finally, PolicyEngine evaluates recommended actions against YAML rules, SafeResponseExecutor executes approved actions, and AuditLogger records every event in a SHA-256 hash-chained SQLite ledger."
    )

    add_h1(doc, "3.3 Description of the Mathematical System")
    add_para(
        doc,
        "From an information-theoretic perspective, raw enterprise telemetry carries high entropy and low signal-to-noise ratio: benign routine sessions vastly outnumber malicious events, and critical attack indicators are scattered sparsely across heterogeneous numeric packet counters and free-text log payloads. The mathematical role of CyberFluxAI's multi-stage pipeline is therefore to perform progressive dimensionality compression and evidence alignment—distilling thousands of raw attribute values and unstructured tokens into a compact, human-verifiable IncidentReport whose every severity rating and recommended action rests upon traceable mathematical and textual evidence."
    )
    add_para(
        doc,
        "Mathematically, CyberFluxAI defines a deterministic-probabilistic hybrid mapping from a sequence of raw security events E = {e_1, e_2, ..., e_n} to a set of correlated incident reports R = {R_1, ..., R_m}, verified evidence citations, policy-classified response actions A_exec, and an immutable cryptographic state chain H_t. Every event e_i is represented either as a 40-dimensional NetFlow tensor x_i in R^40 (for UNSW-NB15 traffic) or a 10-dimensional behavioral telemetry vector x_i in R^10 (for host/application logs). The complete mathematical transformation, evidence verification, and policy-gated decision workflow across these representations is depicted in Fig. 3.2."
    )

    add_figure_with_prompt(
        doc,
        assets_dir / "fig3_2_math_flow.png",
        "Fig. 3.2: Formal Mathematical Transformation, Evidence Verification, and Policy-Gated Decision Flow.",
        "Create an IEEE technical workflow diagram on a pure white background in 16:9 landscape layout. Top navy banner: 'CyberFluxAI Mathematical Transformation, Grounding, and Governance Workflow'. Display 5 sequential vertical color-coded boxes connected left-to-right with arrows: (1) Blue '1. Input Vector' (Event E_i -> x in R^40 UNSW or R^10 Syslog); (2) Green '2. Threat & XAI' (S_ML(x) via RF, phi_j = S(x)-S(x_b), S_agg(B) >= tau*); (3) Purple '3. Two-Stage RAG' (q = Enc_bi(B), Top-15 Cosine -> Top-5 CrossEnc); (4) Amber '4. GenAI & Verify' (R = G_theta(B,C,Phi), Psi(R) checks 100% Citations); (5) Red '5. Policy & Audit' (Pi_policy(R, HITL), H_t = SHA256(payload || H_t-1)). Beneath all 5 boxes, place a wide clean footer bar: 'Evaluation Targets: Accuracy 95.01% | Recall 99.50% | F1 96.45% | ROC-AUC 0.9936 | RAG Recall@3 1.00 | Faithfulness 100%'.",
    )

    add_para(
        doc,
        "Within this mathematical pipeline, four heterogeneous representation spaces interact without interfering with one another's domain assumptions. First, the Ensemble Telemetry Space computes non-linear decision-tree probabilities over tabular flow and behavioral vectors, providing high-speed quantitative anomaly separation. Second, the Marginal Attribution Space computes discrete sensitivity vectors Phi_XAI in R^k by substituting each feature with its normal-traffic median baseline, directly explaining why an alert crossed the risk threshold. Third, the Semantic Retrieval Metric Space embeds both incident summaries and cybersecurity playbooks onto the unit hypersphere S^(d-1) in R^d via L2-normalized bi-encoder representations, refining candidate ordering through pairwise cross-encoder logits. Fourth, the Governed Action and Ledger Space enforces discrete policy constraints Pi_policy and maps every system transition into a collision-resistant SHA-256 Merkle-like hash chain."
    )
    add_para(
        doc,
        "From a systems-engineering standpoint, each intermediate representation space acts as a strict mathematical contract enforced at runtime via Pydantic v2 validation schemas. Input events cannot enter ML scoring with malformed types; feature attributions must sum cleanly to discrete directional impact descriptors sorted by absolute magnitude |phi_j|; RAG candidate scores retain both Stage-1 dense cosine similarity and Stage-2 cross-encoder rerank scores for transparent diagnostic auditing; and every EvidenceCitation generated downstream carries an explicit Boolean verification flag computed by verify_citations(). This contract-driven design prevents silent numerical NaN propagation, malformed JSON crashes, or unverified LLM prose from reaching SOC decision-makers."
    )
    add_para(
        doc,
        "Crucially, separating numerical classification from semantic generation solves the classic fragility of end-to-end neural text pipelines. Because Random Forest inference and baseline-marginal XAI execute purely in continuous/categorical feature spaces, telemetry scoring remains invariant to natural language prompt variations and executes in milliseconds. Simultaneously, programmatic citation verification Psi(R) acts as a formal mathematical filter over the generative LLM output, assigning a binary validity flag to each evidence link and computing a bounded Citation Faithfulness score F_cit in [0, 1]. Any action proposed by the reasoning engine is constrained by deterministic set-membership checks against protected internal IPv4 CIDR blocks, critical hostnames, and forbidden destructive commands prior to Human-in-the-Loop authorization."
    )
    add_para(
        doc,
        "Furthermore, the mathematical architecture accommodates graceful fallback transformations across every neural stage without breaking downstream invariants. When local PyTorch shared libraries are unavailable or blocked by endpoint Application Control policies, or when operating in air-gapped networks without HF_TOKEN credentials, Stage-1 semantic retrieval maps smoothly onto L2-normalized TF-IDF n-gram vectors while Stage-2 reranking blends cosine similarity with normalized lexical Jaccard overlap; IOC extraction preserves high-precision regex and signature capture; and IncidentReasoningEngine invokes deterministic Grounded Evidence Synthesis obeying the exact same citation-verification and policy-gating operators defined in Equations (7) through (10)."
    )

    add_h1(doc, "3.4 Mathematical Formulations of the CyberFluxAI System")

    add_h2(doc, "3.4.1 Behavioral and NetFlow Feature Mapping Operator")
    add_para(
        doc,
        "Raw security logs and NetFlow telemetry exhibit heterogeneous scales, missing fields, and mixed categorical-numerical types. To ensure bounded numerical conditioning, CyberFluxAI defines a deterministic feature extraction operator f_feat(e_i) mapping an event e_i into either a 40-dimensional UNSW-NB15 vector or a 10-dimensional behavioral log vector:"
    )
    add_equation(
        doc,
        "x_i = [ Ord(c_1), ..., Ord(c_3), log10(max(1, sbytes)), r_exfil, I_ext(ip_src), ..., v_k ]^T      (1)"
    )
    add_para(
        doc,
        "Where: Ord(c_m) denotes the ordinal-encoded categorical value for protocol, service, and connection state (mapping unseen categories to -1); sbytes and dbytes represent outbound and inbound byte volumes; r_exfil = min(1000, bytes_out / max(1, bytes_in)) bounds the asymmetric exfiltration ratio; I_ext(ip_src) in {0, 1} evaluates whether the IPv4 address lies outside RFC 1918 private and loopback ranges; and v_k captures failed authentication counts, high-risk port indicators, off-hours timestamps (hour < 6 or hour >= 22), and attack keyword counts. For UNSW-NB15 flows, all 3 categorical and 37 numerical attributes are standardized to float32 vectors in R^40. Applying logarithmic compression log10(max(1, bytes_out)) and upper clipping (failed_attempts <= 100, r_exfil <= 1000) prevents extreme volumetric outliers from distorting behavioral tree splits or attribution deltas, while OrdinalEncoder ensures unseen transport protocols or services encountered in live telemetry degrade gracefully without raising runtime KeyErrors."
    )

    add_h2(doc, "3.4.2 Random Forest Ensemble Probability Scoring")
    add_para(
        doc,
        "Given feature vector x_i, the dual-mode Random Forest classifier comprising M decision trees {T_1, T_2, ..., T_M} estimates the posterior probability distribution over C traffic classes (10 classes for UNSW-NB15; 5 classes for behavioral logs) by averaging leaf class frequencies across all trees, following Breiman [2]. Defining c_0 as the Benign/Normal class index, the continuous threat score S_ML(x_i) is formulated as:"
    )
    add_equation(
        doc,
        "S_ML(x_i) = 1 - (1 / M) * sum_{m=1}^{M} P(y = c_0 | T_m(x_i))      (2)"
    )
    add_para(
        doc,
        "Where: M = 120 estimators (max_depth = 22, min_samples_leaf = 2) for the UNSW-NB15 NetFlow model and M = 160 estimators (max_depth = 10) for the behavioral telemetry model; T_m(x_i) denotes the terminal leaf reached by vector x_i in the m-th decision tree; and P(y = c_0 | T_m(x_i)) is the class-balanced empirical proportion of Normal samples in that leaf. An individual event is flagged malicious whenever S_ML(x_i) >= tau* and the argmax attack class differs from c_0. Furthermore, if the aggregate attack probability S_ML(x_i) crosses tau* while individual attack probability mass is split across multiple related categories (for instance, Exploits vs. Fuzzers) such that c_0 marginally leads argmax_c P(y = c | x_i), the tie-breaking rule selects argmax_{c != c_0} P(y = c | x_i) so multi-modal attack ambiguity never silently drops a high-risk intrusion."
    )

    add_h2(doc, "3.4.3 Baseline-Marginal Feature Attribution (XAI)")
    add_para(
        doc,
        "To render every Random Forest threat score transparent to SOC analysts without incurring prohibitive exponential Shapley sampling latency during live triage, CyberFluxAI computes exact first-order baseline-marginal feature attributions against a reference Normal baseline vector b in R^d (defined as the median of Normal training flows for UNSW-NB15 and the mean of Benign logs for behavioral telemetry). For each candidate feature index j:"
    )
    add_equation(
        doc,
        "phi_j(x_i) = S_ML(x_i) - S_ML(x_i^[j <- b_j])      (3)"
    )
    add_para(
        doc,
        "Where: x_i^[j <- b_j] denotes vector x_i with its j-th coordinate replaced by the baseline value b_j. A positive attribution phi_j(x_i) > 0 indicates that the observed feature value increases predicted intrusion risk relative to normal traffic, whereas phi_j(x_i) < 0 indicates a risk-reducing factor. For UNSW-NB15 flows, evaluating the top-12 Gini-important features alongside the unperturbed vector in a single batched predict_proba call reduces attribution overhead by 13x. Across multi-event Incident Bundles, aggregate_ml_drivers() computes the mean marginal contribution per feature across all correlated events while retaining peak observed feature values, surfacing the dominant behavioral and NetFlow drivers across the entire attack chain."
    )

    add_h2(doc, "3.4.4 Temporal Multi-Stage Incident Correlation and Aggregation")
    add_para(
        doc,
        "Isolated event scoring fails to capture sequential attack campaigns spanning multiple minutes. EventCorrelator partitions flagged detections sharing a primary entity key k_entity (target hostname, destination IP, or source IP) into temporally contiguous Incident Bundles B whenever consecutive alerts occur within sliding window Delta_t <= 30 minutes (capped at N_max = 25 events). Letting K_cat(B) denote the set of distinct predicted attack categories in bundle B, the aggregated threat score S_agg(B) is defined as:"
    )
    add_equation(
        doc,
        "S_agg(B) = min(1.0, 0.65 * max_{e in B} S_ML(x_e) + 0.35 * (1/|B|) * sum_{e in B} S_ML(x_e) + min(0.15, 0.05 * (|K_cat(B)| - 1)))      (4)"
    )
    add_para(
        doc,
        "Where: the leading 0.65 weight anchors bundle severity in the highest-risk observed event (preventing high-severity post-exploitation alerts from being diluted by earlier low-score probes), the 0.35 mean term rewards sustained malicious activity, and the third term applies a bounded multi-stage escalation bonus (+0.05 per additional distinct attack category up to +0.15) when multi-tactic kill chains co-occur. Mathematically, since max S_ML <= 1.0, mean S_ML <= 1.0, and 0.65 + 0.35 = 1.0, the base weighted combination lies strictly inside [0, 1], while min(1.0, ...) guarantees exact closure on the unit risk interval even under maximum multi-stage escalation."
    )

    add_h2(doc, "3.4.5 Transformer Token Classification for Cybersecurity IOC Extraction")
    add_para(
        doc,
        "For unstructured textual logs e_i, the SecureBERT 2.0 NER encoder (cisco-ai/SecureBERT2.0-NER, built on ModernBERT [9], [11]) tokenizes the raw log message into subword sequence W = (w_1, ..., w_L) and computes contextual hidden states H = Encoder_NER(W) in R^(L x d_h). A linear token-classification head predicts BIO tag probabilities over cybersecurity entity types (Malware, Indicator, Vulnerability, Organization, System):"
    )
    add_equation(
        doc,
        "P(t_l = c | W) = exp(w_c^T h_l + b_c) / sum_{c'} exp(w_{c'}^T h_l + b_{c'}),   conf(span) >= 0.45      (5)"
    )
    add_para(
        doc,
        "Where: h_l is the final-layer contextual embedding of token l; w_c and b_c denote learned class projection weights; and contiguous BIO tokens are merged via simple entity aggregation with a minimum confidence filter of 0.45. Transformer predictions are unioned with high-precision deterministic regex patterns for CVEs, IPv4 addresses, LDAP/RMI/HTTP URLs, and MD5/SHA-256 hashes. Deduplicating merged entities over the canonical key (lowercase(text), entity_type) preserves exact structural IOCs while avoiding duplicate clutter inside downstream RAG queries and analyst tables."
    )

    add_h2(doc, "3.4.6 Two-Stage Bi-Encoder Retrieval and Cross-Encoder Reranking")
    add_para(
        doc,
        "To ground incident responses in verified MITRE ATT&CK, NIST SP 800-61, CISA KEV, and Sigma knowledge chunks D = {d_1, ..., d_K}, CyberRAGRetriever constructs a structured incident query q(B) and applies two-stage neural ranking. In Stage 1, the bi-encoder (cisco-ai/SecureBERT2.0-biencoder) maps q and each chunk d_j onto L2-normalized dense embeddings u_q, v_j in R^d_emb, ranking the top-15 candidates via inner-product cosine similarity. In Stage 2, the cross-encoder (cisco-ai/SecureBERT2.0-cross_encoder) jointly encodes concatenated pairs [CLS] q [SEP] d_j [SEP] to compute fine-grained relevance logits:"
    )
    add_equation(
        doc,
        "Score_1(q, d_j) = u_q^T v_j / (||u_q||_2 ||v_j||_2),   Score_2(q, d_j) = w_ce^T Transformer_CE([q ; d_j])      (6)"
    )
    add_para(
        doc,
        "Where: Stage 1 filters the full corpus in O(K) vector dot-product operations to k_1 = 15 candidates, and Stage 2 applies full cross-attention interaction across query and document tokens to select the top k_2 = 5 most contextually aligned playbooks. In air-gapped fallback mode without neural encoders, Stage 1 uses n-gram TF-IDF cosine similarity and Stage 2 blends normalized token-overlap boosts (0.75 * Score_1 + 0.25 * Jaccard_overlap). Notably, constructing the composite query q(B) directly from correlated attack stage labels, predicted threat categories, deduplicated SecureBERT 2.0 IOCs, and raw log snippets bridges both structured NetFlow alerts (such as UNSW_DoS mapping to MITRE T1498) and unstructured CVE logs (mapping ${jndi:...} to CVE-2021-44228 and MITRE T1190)."
    )

    add_h2(doc, "3.4.7 Conditioned GenAI Synthesis and Programmatic Citation Faithfulness")
    add_para(
        doc,
        "Conditioned on correlated bundle B, top-5 retrieved chunks C_RAG(B), and XAI drivers Phi_XAI(B), the generative reasoning model G_theta (fdtn-ai/Foundation-Sec-8B-Instruct) generates a structured JSON IncidentReport R containing threat description, MITRE technique mappings, step-by-step reasoning traces, and explicit EvidenceCitation objects. To prevent unverified claims from reaching SOC analysts, the programmatic citation verifier Psi(R) checks set membership of each cited source_id against the exact runtime artifacts:"
    )
    add_equation(
        doc,
        "F_cit(R) = (1 / |C_ev(R)|) * sum_{c in C_ev(R)} I( c.id in V_log(B) union V_rag(B) union V_ioc(B) union V_feat(B) )      (7)"
    )
    add_para(
        doc,
        "Where: C_ev(R) is the set of evidence citations emitted in report R; V_log(B) is the set of observed event_ids; V_rag(B) is the set of retrieved chunk_ids; V_ioc(B) is the set of extracted IOC strings; and V_feat(B) is the set of ML telemetry feature names. A citation faithfulness score F_cit(R) = 1.0 guarantees zero fabricated source identifiers. In addition, IncidentReasoningEngine enforces deterministic severity escalation rules alongside numeric threshold scoring: any incident exhibiting active post-exploitation categories (C2_Exfiltration or Remote_Execution_CredDump) or an allowed (HTTP 200) CVE exploitation event elevates automatically to Critical severity, preventing severe application compromises from being under-prioritized due to low packet volume."
    )

    add_h2(doc, "3.4.8 Decision Threshold Calibration Under Asymmetric Cost")
    add_para(
        doc,
        "Standard binary classifiers apply a neutral probability cutoff tau = 0.50, implicitly equating the operational penalty of a false positive with that of a false negative. In cybersecurity incident response, missed intrusions (FN) incur vastly higher organizational damage than false alerts (FP). Therefore, CyberFluxAI evaluates precision, recall, F1-score, and Equal Error Rate (EER) across calibrated thresholds tau in [0.25, 0.75]:"
    )
    add_equation(
        doc,
        "tau* = argmax_{tau in [0.25, 0.75]} F1(tau)   subject to   Recall(tau) >= R_min      (8)"
    )
    add_para(
        doc,
        "Where: R_min denotes the minimum acceptable attack sensitivity target (R_min = 0.98 on UNSW-NB15). Empirical evaluation shows tau = 0.50 yields 99.50% recall (F1 = 96.45%), tau* = 0.55 balances 99.18% recall with 94.19% precision (F1 = 96.62%), and tau = 0.65 maximizes F1 at 96.91% while retaining 98.22% recall. Additionally, computing the Equal Error Rate (EER)—defined as the operating point where False Positive Rate equals False Negative Rate (FPR(tau_EER) = FNR(tau_EER))—yields 0.0469 on the 35,069 UNSW-NB15 test flows, confirming balanced intrinsic separability prior to cost-sensitive threshold shifting."
    )

    add_h2(doc, "3.4.9 Policy-Based Guardrail Constraint Operator")
    add_para(
        doc,
        "Every recommended containment action a = (type, target, risk) generated by IncidentReasoningEngine must pass through the deterministic policy engine Pi_policy before execution is permitted. Defining N_int as the union of protected RFC 1918 internal CIDR blocks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and loopback ranges, U_prot as protected accounts (root, system), and A_forbid as forbidden actions (wipe_host), action status is assigned via:"
    )
    add_equation(
        doc,
        "Pi_policy(a) = BLOCKED if (a.type in A_forbid) or (a.target in N_int union U_prot); AUTO_APPROVED if !req_hitl(a); else PENDING_HITL      (9)"
    )
    add_para(
        doc,
        "Where: low-risk informational actions (create_ticket, enrich_ioc) transition automatically to AUTO_APPROVED and execute immediately, whereas medium-, high-, and critical-risk containment actions (block_ip, disable_user, isolate_host, patch_or_waf_rule) remain strictly gated in PENDING_APPROVAL until an authenticated analyst submits an explicit approval decision. Crucially, evaluate_action() enforces strict precedence: forbidden action checks and protected-asset boundary validations execute prior to auto-approval evaluation, guaranteeing that even a misconfigured or prompt-injected recommendation targeting 10.0.0.0/8 or root cannot bypass policy blocking."
    )

    add_h2(doc, "3.4.10 Cryptographic Hash-Chained Audit Ledger")
    add_para(
        doc,
        "To guarantee post-incident accountability and detect unauthorized tampering of AI recommendations or analyst approvals in SQLite storage, AuditLogger records every pipeline event, policy check, and HITL review using a sequential SHA-256 hash chain anchored at genesis string H_0 = 'GENESIS':"
    )
    add_equation(
        doc,
        "H_t = SHA256( ts_t || inc_t || actor_t || type_t || act_t || json(details_t) || H_{t-1} )      (10)"
    )
    add_para(
        doc,
        "Where: || denotes pipe-delimited string concatenation; json(details_t) is canonically key-sorted JSON metadata; and H_{t-1} links entry t cryptographically to all preceding entries. Calling verify_chain() recomputes every hash from t = 1 to T, returning False immediately if any field, timestamp, actor identity, or decision in any historical row is altered. Because each SQLite record stores both the previous chain digest prev_hash and its own deterministic digest entry_hash, even a single-character retroactive edit to an analyst comment or actor identifier invalidates all subsequent digests down the chain, providing non-repudiable forensic auditability for compliance and post-incident reviews."
    )

    add_h1(doc, "3.5 Summary")
    add_para(
        doc,
        "In this chapter, a unified, mathematically rigorous formulation of the CyberFluxAI Incident Response System was established across ten interconnected equations. By modeling intrusion detection and response as a sequential composition of feature projection (1), Random Forest ensemble scoring (2), baseline-marginal feature attribution (3), temporal multi-stage correlation (4), SecureBERT 2.0 token classification (5), two-stage bi-encoder/cross-encoder semantic ranking (6), citation-verified generative synthesis (7), cost-sensitive threshold calibration (8), deterministic policy gating (9), and SHA-256 cryptographic hash chaining (10), CyberFluxAI eliminates the opacity and hallucination risks of standalone black-box AI models."
    )
    add_para(
        doc,
        "From an architectural verification standpoint, each mathematical operator enforces explicit invariants on its inputs and outputs before passing intermediate artifacts downstream. Equation (1) guarantees finite float32 representations and bounded exfiltration ratios so extreme packet bursts cannot trigger numerical overflow inside tree splits or matrix operations. Equation (2) and Equation (3) together ensure that every predicted threat probability S_ML(x_i) is accompanied by an exact local sensitivity vector relative to normal baseline traffic b, allowing analysts to verify whether high risk stems from anomalous source TTL headers, excessive failed authentication attempts, or asymmetric outbound byte transfers. Equation (4) prevents alert fragmentation by consolidating temporally proximate alerts targeting a shared host or IP while applying a bounded multi-stage escalation bonus that elevates active kill chains without saturating benign single-event noise."
    )
    add_para(
        doc,
        "Similarly, Equations (5), (6), and (7) formalize the neuro-symbolic bridge between raw event telemetry and generative language reasoning. Token classification over ModernBERT contextual states extracts structured indicators alongside deterministic pattern rules, dense cosine similarity plus cross-encoder reranking isolates the most authoritative MITRE ATT&CK and NIST SP 800-61 guidance, and programmatic citation verification computes an exact faithfulness ratio over every emitted evidence link. Finally, Equations (8), (9), and (10) anchor CyberFluxAI in operational safety: asymmetric threshold calibration prioritizes minimal missed intrusions, policy constraints enforce deterministic blocking of forbidden or internal-CIDR targets while gating high-risk containment behind Human-in-the-Loop approval, and SHA-256 hash chaining guarantees immutable post-incident accountability."
    )
    add_para(
        doc,
        "Collectively, these ten equations demonstrate that Generative AI does not need to operate as an opaque or probabilistic black box in high-assurance cybersecurity operations. By separating calibrated statistical anomaly detection (Equations 1–4) from retrieval-grounded semantic synthesis (Equations 5–7) and deterministic governance enforcement (Equations 8–10), CyberFluxAI achieves bounded latency, mathematical explainability, and verifiable forensic chain-of-custody simultaneously. Chapter 4 details the concrete software implementation, parameter configurations, and systematic parametric analysis of this mathematical architecture."
    )
