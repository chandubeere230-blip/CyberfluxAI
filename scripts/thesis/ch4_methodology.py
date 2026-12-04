"""Chapter 4: Proposed Methodology and Implementation for the CyberFluxAI Thesis."""

from __future__ import annotations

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


def build_chapter_4(doc: Document, assets_dir: Path, paper_assets_dir: Path) -> None:
    add_chapter_title(doc, "CHAPTER 4", "PROPOSED METHODOLOGY AND IMPLEMENTATION", page_break=True)

    add_h1(doc, "4.1 Introduction")
    add_para(
        doc,
        "The exponential growth of cloud-native infrastructure, distributed microservices, hybrid remote connectivity, and automated adversarial exploitation toolkits has created an acute operational bottleneck for enterprise Security Operations Centers (SOCs). Contemporary threat actors routinely orchestrate multi-stage campaigns combining automated subnet scanning, credential brute-forcing, obfuscated application vulnerability exploitation (such as Log4Shell JNDI injection), remote shell payload staging, memory-resident credential dumping, and encrypted Command-and-Control (C2) channels. Conventional SIEM platforms depend heavily on static signature matching and manual correlation across fragmented alert consoles, leaving Tier-1 and Tier-2 analysts overwhelmed by high false-positive alert storms while still risking undetected multi-stage intrusions."
    )
    add_para(
        doc,
        "Although standalone machine learning intrusion detectors and generative Large Language Models (LLMs) have each been investigated to alleviate analyst workload, unimodal architectures exhibit severe operational deficiencies in production SOC workflows. Purely tabular flow classifiers achieve strong statistical discrimination on NetFlow traffic yet emit opaque probability scores devoid of feature explanations, CVE context, MITRE ATT&CK mappings, or remediation steps. Conversely, passing unfiltered raw security logs directly to ungrounded LLMs induces context-window dilution, stochastic hallucinations of non-existent log IDs or CVEs, and unsafe remediation proposals capable of disrupting critical internal infrastructure."
    )
    add_para(
        doc,
        "To overcome these structural shortcomings, Chapter 4 presents the Proposed Methodology and Implementation of CyberFluxAI: a dual-stream, retrieval-grounded, explainable, and policy-governed incident response architecture engineered for practical workstation and enterprise SOC deployment. This chapter elaborates the Multi-Domain Telemetry and Knowledge Orthogonality Hypothesis, justifies each architectural component from ingestion through audit logging, documents exact system parameters and their cross-module couplings, defines a systematic One-Factor-at-a-Time (OFAT) parametric sensitivity and stress-testing methodology, contrasts conventional unimodal SOC pipelines with CyberFluxAI, and specifies empirical verification protocols."
    )

    add_h1(doc, "4.2 Selection and Justification of the Proposed Research Methodology")

    add_h2(doc, "4.2.1 The Multi-Domain Telemetry and Knowledge Orthogonality Hypothesis")
    add_para(
        doc,
        "The foundational design premise of CyberFluxAI is the Multi-Domain Telemetry and Knowledge Orthogonality Hypothesis. In real-world cyber operations, malicious campaigns leave distinct observability signatures across four orthogonal analytical planes: (1) quantitative transport-layer flow statistics (duration, packet rates, byte asymmetries, TTL values, and sliding-window connection counters); (2) unstructured textual indicators embedded inside host, authentication, EDR, and WAF logs (CVE identifiers, LDAP/RMI/HTTP URLs, shell execution pipes, and malware signatures); (3) temporal and entity-centric correlation grouping multi-tactic events targeting shared hosts or originating from shared external IPs; and (4) semantic alignment with authoritative defensive documentation across MITRE ATT&CK, NIST SP 800-61, CISA KEV, and Sigma rules."
    )
    add_para(
        doc,
        "Relying exclusively on any single plane creates an exploitable blind spot. Obfuscated application payloads such as ${${lower:j}ndi:rmi://45.155.205.91:1099/a} may exhibit normal TCP packet sizes at the network transport layer, whereas encrypted volumetric DoS floods or port scans contain zero natural-language CVE strings. Moreover, static signature rules collapse against zero-day variants, while ungrounded LLMs hallucinate when deprived of verified retrieval context. By unifying ensemble Random Forest flow/log classification, baseline-marginal XAI, SecureBERT 2.0 NER, two-stage RAG retrieval, citation-verified GenAI reasoning, and deterministic policy governance, CyberFluxAI guarantees defense-in-depth across orthogonal analytical spaces."
    )

    add_h2(doc, "4.2.2 Justification of Dual-Mode Random Forest Detection")
    add_para(
        doc,
        "For quantitative intrusion scoring, CyberFluxAI adopts a dual-mode Random Forest architecture rather than deep dense neural networks or single linear classifiers. Network flow corpora such as UNSW-NB15 exhibit strongly non-Gaussian feature distributions, mixed ordinal protocol/service/state attributes, heavy-tailed byte counts spanning six orders of magnitude, and discrete TTL thresholds. Decision-tree ensembles naturally partition non-linear multi-threshold boundaries without requiring brittle feature scaling or extensive gradient tuning. In addition, balanced subsample class weighting counteracts severe imbalance across rare attack families (Worms, Shellcode, Backdoor, Analysis). Critically, setting n_jobs=1 during single-row live inference eliminates joblib worker-pool spawning overhead and avoids thread contention alongside PyTorch Transformer encoders on CPU workstations."
    )
    add_para(
        doc,
        "Because enterprise SOCs monitor both transport-layer NetFlow sensors and application/host telemetry, MLThreatDetector implements automatic schema routing: events containing UNSW-NB15 attributes (sbytes, dbytes, sttl, proto) are classified by the 120-tree UNSW-NB15 model trained on 140,272 real flows, whereas host, auth, EDR, and WAF logs are scored by a calibrated 160-tree behavioral model over 10 engineered security features. This dual-mode architecture provides unified incident orchestration across heterogeneous sensors without forcing lossy feature conversions."
    )

    add_h2(doc, "4.2.3 Justification of Baseline-Marginal XAI Feature Attribution")
    add_para(
        doc,
        "High-assurance security analysts rarely trust or act upon unexplained numeric anomaly scores. Although cooperative game-theoretic Shapley values provide rigorous attributions, exact TreeExplainer or KernelSHAP computation across 40 UNSW-NB15 features and 120 trees can introduce latency spikes or C++ build dependencies on Windows workstations. CyberFluxAI resolves this trade-off through vectorized first-order baseline-marginal attribution: each flagged vector is batched alongside 12 normal-traffic median perturbations (across the top-12 Gini-important features) into a single predict_proba call. Subtracting each perturbed threat probability from the unperturbed threat probability yields exact directional risk contributions (+increases_risk / -reduces_risk) in milliseconds with zero external native dependencies."
    )

    add_h2(doc, "4.2.4 Justification of SecureBERT 2.0 NER for IOC Extraction")
    add_para(
        doc,
        "General-purpose Named Entity Recognition models pretrained on news or Wikipedia corpora struggle on security logs, routinely splitting hyphenated CVE strings, mislabeling IP addresses as numbers, and failing to recognize offensive tools such as Mimikatz or Cobalt Strike. CyberFluxAI selects cisco-ai/SecureBERT2.0-NER, a compact 0.1B-parameter ModernBERT encoder pretrained on over 13 billion cybersecurity text tokens and 53 million code tokens, reporting 0.945 F1-score (0.927 precision, 0.965 recall) on domain NER. Combining transformer token classification with high-precision regex extractors for CVEs, IPv4 addresses, LDAP/RMI/HTTP URLs, and MD5/SHA-256 hashes guarantees reliable IOC capture across both online and offline deployments."
    )

    add_h2(doc, "4.2.5 Justification of Two-Stage Bi-Encoder and Cross-Encoder RAG")
    add_para(
        doc,
        "Lexical keyword search alone frequently misses semantic equivalence between raw incident logs and formal incident response playbooks—for example, linking 'Periodic encrypted C2 beacon ... using Cobalt Strike profile' to MITRE ATT&CK T1071.001 ('Application Layer Protocol'). Conversely, scoring every knowledge-base document with a pairwise cross-encoder scales poorly as corpora grow. CyberFluxAI implements a two-stage neural retrieval architecture: Stage 1 embeds the incident query and all knowledge chunks via cisco-ai/SecureBERT2.0-biencoder to shortlist top-15 candidates via normalized dot-product similarity, while Stage 2 reranks those 15 pairs with cisco-ai/SecureBERT2.0-cross_encoder to surface the top-5 most relevant playbooks. An automatic TF-IDF bigram plus token-overlap fallback ensures uninterrupted offline retrieval."
    )

    add_h2(doc, "4.2.6 Justification of Foundation-Sec-8B Reasoning and Citation Verification")
    add_para(
        doc,
        "General-purpose LLMs often lack deep cybersecurity domain grounding, misclassify CVSS severity drivers, or invent unverified identifiers. CyberFluxAI integrates fdtn-ai/Foundation-Sec-8B-Instruct—a Llama-3.1-8B model domain-pretrained for security triage and evaluated on CTI-Bench and IF-Eval (~0.811 instruction adherence)—via Hugging Face InferenceClient (HF_TOKEN) or local quantized Ollama endpoints, backed by a deterministic Grounded Evidence Synthesizer for zero-credential air-gapped operation. Every generated IncidentReport undergoes programmatic validation in verify_citations(), flagging any citation whose source_id does not appear in observed event_ids, retrieved chunk_ids, extracted IOCs, or ML feature names."
    )

    add_h2(doc, "4.2.7 Justification of YAML Policy Guardrails, HITL, and SHA-256 Auditing")
    add_para(
        doc,
        "Allowing an AI system to execute containment commands autonomously without organizational policy boundaries poses unacceptable availability risk. CyberFluxAI separates recommendation from execution via declarative YAML policy rules (data/policies.yaml), blocking forbidden actions (wipe_host) and internal-CIDR targets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), auto-executing only low-risk actions (create_ticket, enrich_ioc), and requiring explicit Human-in-the-Loop approval in Streamlit or FastAPI before simulating medium/high/critical containment actions (block_ip, disable_user, isolate_host, patch_or_waf_rule). Every pipeline and analyst decision is persisted in SQLite with SHA-256 hash chaining."
    )

    add_h1(doc, "4.3 System Parameters and Their Relationship with the Proposed Method")

    add_h2(doc, "4.3.1 Holistic Parameter Interaction and Architectural Coupling")
    add_para(
        doc,
        "CyberFluxAI operates as a tightly coupled multi-stage pipeline in which upstream configuration choices propagate systematically across downstream modules. Adjusting the ML anomaly threshold tau* directly alters the volume of events passed to SecureBERT 2.0 NER and EventCorrelator; changing the 30-minute correlation window alters incident bundle granularity and multi-stage escalation bonuses; and modifying RAG retrieval depth k_1 and rerank cutoff k_2 controls the breadth of MITRE/NIST context supplied to Foundation-Sec-8B and verify_citations(). Understanding these interactions ensures predictable precision-recall balance and bounded workstation latency."
    )

    add_h2(doc, "4.3.2 Log Normalization and UNSW-NB15 Schema Parameters")
    add_para(
        doc,
        "LogNormalizer standardizes JSON arrays, CSV tables, UNSW-NB15 NetFlow exports, and raw syslog strings into typed Pydantic SecurityEvent records. When UNSW-NB15 flow keys (sbytes, dbytes, sttl, proto) are detected, 3 categorical features (proto, service, state) pass through OrdinalEncoder(handle_unknown='use_encoded_value', unknown_value=-1), and 37 continuous/discrete flow metrics are cast to float32 with zero imputation. For unstructured host/application logs, 10 engineered features capture failed_attempts (capped at 100), RFC 1918 external IP indicators, high-risk port membership {22, 23, 3389, 445, 1389, 1099, 8080, 8443, 4444}, log10(max(1, bytes_out)), capped exfiltration ratio (<=1000), off-hours indicator (hour < 6 or >= 22), status risk, and attack/auth keyword counts."
    )

    add_h2(doc, "4.3.3 Dual-Mode Random Forest and XAI Parameters")
    add_para(
        doc,
        "The UNSW-NB15 model trains 120 Random Forest estimators (max_depth=22, min_samples_leaf=2, random_state=42, class_weight='balanced_subsample') across 140,272 flows in 7.21 seconds, storing the trained model, OrdinalEncoder, feature list, normal-traffic median baseline vector, and evaluation metrics in data/models/unsw_rf_model.joblib. The behavioral telemetry model trains 160 estimators (max_depth=10, class_weight='balanced') across 1,750 balanced samples (350 per class across 5 classes). Batched XAI evaluates top-12 Gini features for UNSW-NB15 flows (returning top-10 drivers) and all 10 features for behavioral logs."
    )

    add_h2(doc, "4.3.4 Event Correlation and Multi-Stage Escalation Parameters")
    add_para(
        doc,
        "EventCorrelator enforces correlation_window_minutes=30 and max_events_per_incident=25, grouping malicious detections by primary entity key (hostname, dst_ip, or src_ip). Bundle threat score blends 0.65 * max_score + 0.35 * mean_score + min(0.15, 0.05 * (|categories| - 1)), ensuring multi-tactic kill chains (such as brute-force + payload execution + C2 beaconing) escalate cleanly to Critical severity while deduplicating extracted IOCs by (lowercase_text, entity_type) keeping maximum confidence."
    )

    add_h2(doc, "4.3.5 SecureBERT 2.0 NER and Structural Pattern Parameters")
    add_para(
        doc,
        "HFSecurityExtractor initializes cisco-ai/SecureBERT2.0-NER on CPU (device=-1) with aggregation_strategy='simple', minimum token length 2, and minimum confidence 0.45. Importantly, Pipeline skips transformer NER execution on structured NetFlow events (source_type == 'unsw_nb15_netflow') to eliminate redundant CPU passes on numeric flow summaries while retaining full NER plus regex extraction (CVE: 0.99, IPv4: 0.96, Malware: 0.95, URL: 0.94, Hash: 0.92) on unstructured logs."
    )

    add_h2(doc, "4.3.6 Two-Stage RAG Retrieval and Reranking Parameters")
    add_para(
        doc,
        "CyberRAGRetriever loads curated chunks from data/knowledge_base.json covering MITRE ATT&CK (T1110, T1078, T1059.004, T1003, T1071.001, T1190, T1498, T1595), NIST SP 800-61 (Containment and Triage playbooks), CISA KEV/NVD (CVE-2021-44228), and Sigma rules. Stage 1 retrieves top_k_retrieve=15 candidates via L2-normalized bi-encoder cosine similarity (or TF-IDF n-grams offline), and Stage 2 reranks candidates down to top_k_rerank=5 via SecureBERT2.0-cross_encoder (or 0.75 * cosine + 0.25 * Jaccard token overlap offline)."
    )

    add_h2(doc, "4.3.7 GenAI Reasoning and Citation Verification Parameters")
    add_para(
        doc,
        "IncidentReasoningEngine invokes fdtn-ai/Foundation-Sec-8B-Instruct with temperature=0.1 and max_tokens=900 via InferenceClient (HF_TOKEN) or local Ollama (CYBERFLUX_OLLAMA_MODEL, 60s timeout), falling back seamlessly to the deterministic Grounded Evidence Synthesizer. verify_citations() checks every claim against active event_ids, chunk_ids, IOCs, and ML feature names, computing citation_faithfulness in [0.0, 1.0]."
    )

    add_h2(doc, "4.3.8 Workstation Optimization and Cache-First Loading Parameters")
    add_para(
        doc,
        "Designed for Intel Core Ultra 5 / 24 GB RAM Windows workstations (including environments enforcing Windows Application Control policies), config.yaml sets enable_local_hf_encoders=false and enable_hf_api=true by default. Both HFSecurityExtractor and CyberRAGRetriever perform an upfront import torch check and attempt local_files_only=True cache loading first, preventing repeated Hugging Face downloads on startup while loading cached SecureBERT 2.0 weights in under two seconds when enabled."
    )

    add_h2(doc, "4.3.9 Policy Guardrails and Audit Chain Parameters")
    add_para(
        doc,
        "data/policies.yaml specifies protected internal CIDRs (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), critical infrastructure hosts (dc-01, db-primary-01), protected accounts (root, system), forbidden destructive actions (wipe_host), auto-approved low-risk actions (create_ticket, enrich_ioc), and HITL-required actions (block_ip, disable_user, isolate_host, patch_or_waf_rule). AuditLogger persists tamper-evident SHA-256 hash-chained records in SQLite."
    )

    add_h2(doc, "4.3.10 Software Architecture, REST API Endpoints, and Streamlit Prototype")
    add_para(
        doc,
        "To support both interactive Tier-1/Tier-2 analyst workflows and automated SIEM webhook integration, CyberFluxAI exposes identical pipeline logic through a Streamlit web console (ui/app.py) and a FastAPI service (api/main.py). The Streamlit application caches the pipeline instance via @st.cache_resource, maintains zero-download startup defaults, renders Altair horizontal bar charts distinguishing risk-increasing (+red) and risk-reducing (-blue) XAI feature drivers, displays extracted IOC tables and verified evidence badges, provides one-click Approve & Execute and Reject controls for pending actions, and renders an immutable Audit Log tab with live hash-chain verification status. Concurrently, Table 4.0 summarizes the Pydantic data contracts and REST endpoints implemented in cyberflux/schemas.py and api/main.py."
    )
    add_styled_table(
        doc,
        "Table 4.0: FastAPI REST Endpoints and Core Data Schemas in CyberFluxAI",
        ["Endpoint / Schema", "HTTP Method / Module", "Primary Input / Output Contract", "Governance / Verification Role"],
        [
            ["/health", "GET (api/main.py)", "Returns service readiness JSON", "Liveness probe for SOC container orchestration"],
            ["/metrics", "GET (api/main.py)", "Returns ML macro-F1, UNSW metrics, NER/RAG backends", "Exposes model health & audit_chain_valid status"],
            ["/analyze & /analyze/sample", "POST (api/main.py)", "Accepts JSON/raw event list; returns IncidentReports", "Executes full normalize -> detect -> correlate -> RAG -> policy pipeline"],
            ["/incidents & /incidents/{id}", "GET (api/main.py)", "Lists or retrieves structured IncidentReport JSON", "Surfaces XAI drivers, IOCs, citations, & pending actions"],
            ["/incidents/{id}/actions/{aid}/review", "POST (api/main.py)", "Accepts analyst decision ('approve'/'reject') & comment", "Enforces policy checks, executes HITL actions, logs to SQLite"],
            ["/audit", "GET (api/main.py)", "Returns chain_valid boolean & ordered AuditEntry list", "Provides tamper-evident SHA-256 audit inspection"],
            ["SecurityEvent / IncidentReport", "cyberflux/schemas.py", "Pydantic v2 validated telemetry & report contracts", "Guarantees strict typing across ML, RAG, API, and UI layers"],
        ],
    )

    add_h2(doc, "4.3.11 End-to-End Execution Walkthrough and Resilience Engineering")
    add_para(
        doc,
        "Tracing a batch of mixed telemetry events through CyberFluxPipeline.process_logs() illustrates how every module interacts deterministically at runtime. First, LogNormalizer.normalize_many() ingests heterogeneous dictionaries, CSV rows, or raw syslog strings, assigning sequential fallback event identifiers (EVT-0001, ...) or NetFlow identifiers (FLOW-<id>), normalizing ISO-8601 UTC timestamps, and extracting structural metadata. Next, each SecurityEvent enters MLThreatDetector.predict(). If UNSW-NB15 flow keys are present in event.metadata and unsw_rf_model.joblib is loaded, _predict_unsw() transforms categoricals via the saved OrdinalEncoder, constructs the 40-element float32 vector, batches the vector alongside 12 normal-median baseline perturbations into one RandomForest.predict_proba() call, computes binary attack probability 1 - P(Normal), selects the dominant attack class, and returns the top-10 baseline-marginal FeatureContribution drivers."
    )
    add_para(
        doc,
        "For non-NetFlow events (such as auth_log, edr_process, ids_zeek, or waf_http), extract_features() constructs the 10-element behavioral vector, executes the 160-tree behavioral Random Forest, computes all 10 baseline-marginal attributions, and triggers HFSecurityExtractor.extract_iocs() whenever is_malicious is True. Notice that skipping SecureBERT 2.0 NER on numeric unsw_nb15_netflow events avoids spurious subword splits on formatted metric strings like 'sbytes=1540' while accelerating NetFlow batch throughput substantially. On unstructured security logs, HFSecurityExtractor runs SecureBERT2.0-NER (via local cache or HF Inference API) and merges results with structural regex matches for CVEs, IPv4s, malicious URLs, file hashes, and malware tool signatures using case-insensitive (text, entity_type) deduplication."
    )
    add_para(
        doc,
        "All events and DetectionResult objects then pass to EventCorrelator.correlate(), which filters malicious events, sorts chronologically, buckets by primary entity key (hostname, dst_ip, or src_ip), splits buckets exceeding the 30-minute window or 25-event cap, computes the multi-stage escalated aggregated_score, infers human-readable attack stages, and sorts resulting IncidentBundle instances by descending risk. For each bundle, CyberRAGRetriever.build_query() synthesizes a dense query combining predicted attack stage, distinct categories, extracted IOCs, and up to five raw event messages; Stage 1 retrieves top-15 chunks via SecureBERT2.0-biencoder (or TF-IDF offline); and Stage 2 reranks to top-5 chunks via SecureBERT2.0-cross_encoder."
    )
    add_para(
        doc,
        "Subsequently, IncidentReasoningEngine.analyze() builds a structured JSON prompt containing serialized event summaries, IOCs, and retrieved playbooks, querying fdtn-ai/Foundation-Sec-8B-Instruct (via HF Inference API or local Ollama) or falling back seamlessly to _synthesize_grounded_report(). Programmatic verification via verify_citations() checks every EvidenceCitation against observed event_ids, chunk_ids, IOCs, and ML feature names, computing exact citation_faithfulness. Finally, PolicyEngine.evaluate_actions() classifies each RecommendedAction against data/policies.yaml, SafeResponseExecutor executes AUTO_APPROVED low-risk actions (such as create_ticket), HITL-gated containment actions await analyst sign-off via review_action(), and AuditLogger records every state transition in SQLite with SHA-256 hash chaining."
    )

    add_h2(doc, "4.3.12 Policy Engine Rule Precedence and Protected Asset Guardrails")
    add_para(
        doc,
        "Because generative AI reasoning can propose aggressive containment commands when confronted with severe alerts, PolicyEngine enforces a strict deterministic evaluation hierarchy defined in data/policies.yaml. Regardless of incident severity score, forbidden actions (wipe_host) are immediately transitioned to BLOCKED_BY_POLICY. Next, any block_ip recommendation targeting an IPv4 address within protected RFC 1918 internal subnets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) or loopback ranges is blocked automatically to prevent internal service outages. Similarly, disable_user actions targeting protected system principals (root, system) are blocked outright, while isolate_host requests targeting critical infrastructure hosts (dc-01, db-primary-01) carry an explicit senior-analyst escalation notice. Only reversible low-risk actions (create_ticket, enrich_ioc) qualify for AUTO_APPROVED execution, as summarized in Table 4.0A."
    )
    add_styled_table(
        doc,
        "Table 4.0A: Declarative Policy Rules and Guardrail Controls (data/policies.yaml)",
        ["Action Type", "Risk Tier", "HITL Approval", "Guardrail Constraint", "Default Policy Outcome"],
        [
            ["create_ticket", "Low", "Not required", "Always permitted", "AUTO_APPROVED -> EXECUTED"],
            ["enrich_ioc", "Low", "Not required", "Read-only threat lookup", "AUTO_APPROVED -> EXECUTED"],
            ["block_ip", "Medium", "Required", "Blocks RFC 1918 internal CIDRs", "PENDING_APPROVAL (external) / BLOCKED (internal)"],
            ["disable_user", "High", "Required", "Blocks protected root/system accounts", "PENDING_APPROVAL / BLOCKED (protected)"],
            ["patch_or_waf_rule", "High", "Required", "Requires virtual patch review", "PENDING_APPROVAL"],
            ["isolate_host", "Critical", "Required", "Senior review on critical_hosts", "PENDING_APPROVAL"],
            ["wipe_host", "Critical", "Forbidden", "Hard-blocked in SOAR pipeline", "BLOCKED_BY_POLICY"],
        ],
    )

    add_h2(doc, "4.3.13 Curated Cybersecurity RAG Knowledge Base Corpus")
    add_para(
        doc,
        "To ground incident analyses in authoritative industry standards rather than unverified pretraining weights, CyberRAGRetriever indexes data/knowledge_base.json across four standardized cybersecurity knowledge categories: MITRE ATT&CK Enterprise v15 technique descriptions, NIST Special Publication 800-61 incident handling playbooks, NVD / CISA KEV vulnerability advisories, and SigmaHQ behavioral detection rules. Each chunk carries structured metadata fields (chunk_id, title, source, category, technique_id, tactic, content) enabling traceable inline citations, as cataloged in Table 4.0B."
    )
    add_styled_table(
        doc,
        "Table 4.0B: Curated Cybersecurity Knowledge Base Chunks Indexed in CyberFluxAI RAG",
        ["Chunk ID", "Category", "MITRE Technique / CVE", "Primary Operational Guidance"],
        [
            ["MITRE-T1110", "MITRE_ATTACK", "T1110 (Credential Access)", "SSH/RDP brute-force containment, IP block, & MFA rotation"],
            ["MITRE-T1078", "MITRE_ATTACK", "T1078 (Initial Access)", "Compromised service account disablement & secret rotation"],
            ["MITRE-T1059", "MITRE_ATTACK", "T1059.004 (Execution)", "Curl/wget pipe-to-bash quarantine & memory preservation"],
            ["MITRE-T1003", "MITRE_ATTACK", "T1003 (Credential Access)", "Mimikatz/LSASS memory dump isolation & credential reset"],
            ["MITRE-T1071", "MITRE_ATTACK", "T1071.001 (C2)", "Encrypted non-standard port C2 beaconing block & quarantine"],
            ["MITRE-T1190", "MITRE_ATTACK", "T1190 (Initial Access)", "Public-facing application exploit WAF patching & egress block"],
            ["MITRE-T1498", "MITRE_ATTACK", "T1498 (Impact / DoS)", "Network DoS rate limiting, SYN cookies, & traffic scrubbing"],
            ["MITRE-T1595", "MITRE_ATTACK", "T1595 (Reconnaissance)", "Active port/service scanning IPS signatures & source blocking"],
            ["CVE-2021-44228", "CVE_KEV", "CVE-2021-44228 (CVSS 10.0)", "Log4j 2.17.1+ upgrade & outbound LDAP(389/1389)/RMI(1099) block"],
            ["NIST-800-61-CONTAINMENT", "NIST_800_61", "Incident Response", "Short-term quarantine balancing continuity & forensics"],
            ["NIST-800-61-TRIAGE", "NIST_800_61", "Detection & Analysis", "Cross-sensor correlation & impact prioritization standards"],
            ["SIGMA-LNX-CURL-BASH", "SIGMA", "T1059.004 (Execution)", "Process tree capture & parent SSH session inspection"],
            ["SIGMA-WAF-JNDI", "SIGMA", "T1190 (Initial Access)", "HTTP 200 vs. 403 escalation on obfuscated ${jndi:...} strings"],
        ],
    )

    add_h1(doc, "4.4 Parametric Analysis Methodology")

    add_h2(doc, "4.4.1 Systematic Sensitivity Framework: OFAT and Degradation Stress Testing")
    add_para(
        doc,
        "Rather than evaluating CyberFluxAI solely under static default configurations, a systematic One-Factor-at-a-Time (OFAT) parametric sensitivity and degradation stress-testing framework is executed on the 35,069 held-out UNSW-NB15 test flows alongside multi-query RAG and end-to-end pipeline evaluations. In each experimental trial, one sensitivity parameter or telemetry corruption factor is swept across its operational range while holding all remaining system hyperparameters fixed at baseline values, isolating exact causal impacts on Accuracy, Precision, Recall, F1-Score, and ROC-AUC."
    )

    add_h2(doc, "4.4.2 Decision Threshold Calibration Sensitivity (tau*)")
    add_para(
        doc,
        "Decision threshold tau is swept across {0.25, 0.35, 0.45, 0.55, 0.65, 0.75} to map the precision-recall-F1 frontier. In SOC triage, failing to flag an intrusion carries severe downstream compromise risk, whereas moderately elevated false alarms can be rapidly triaged via XAI attributions. Sweeping tau demonstrates continuous controllability: tau=0.25 maximizes recall at 99.97% (precision 92.01%), tau*=0.55 achieves 99.18% recall and 96.62% F1, and tau=0.65 peaks at 96.91% F1 while sustaining 98.22% recall. Because threshold calibration operates purely over predicted probability arrays without retraining tree weights, SOC administrators can adjust config.yaml anomaly thresholds dynamically in response to changing operational risk postures."
    )

    add_h2(doc, "4.4.3 Missing Telemetry Feature Dropout Sensitivity")
    add_para(
        doc,
        "Enterprise NetFlow exporters frequently suffer partial packet capture drops or schema mismatches across firewall vendors, causing subsets of flow metrics to arrive as zeros or nulls. To evaluate structural fault tolerance, random feature dropout masks zero out p_drop in {0%, 10%, 20%, 30%, 40%} of test matrix entries across all 35,069 unseen UNSW-NB15 flows, measuring ROC-AUC retention for CyberFluxAI relative to a StandardScaler Logistic Regression baseline under identical random seeds."
    )

    add_h2(doc, "4.4.4 Additive Sensor Noise and Byte/Rate Quantization Sensitivity")
    add_para(
        doc,
        "To simulate telemetry measurement jitter and coarse flow aggregation intervals, two numerical degradation tests are applied independently to the 35,069 unseen test flows: (1) zero-mean additive Gaussian noise scaled by per-feature standard deviation across sigma_noise in {0.0, 0.10, 0.25, 0.50, 0.75}, and (2) uniform quantization rounding across byte and rate features (sbytes, dbytes, rate, sload, dload) using bin step sizes q_step in {1, 10, 100, 1000}. Evaluating both degradation modes isolates whether decision-tree splits collapse under high-variance sensor jitter or coarse traffic-summarization intervals."
    )

    add_h2(doc, "4.4.5 RAG Candidate Pool, Reranking Depth, and Fallback Sensitivity")
    add_para(
        doc,
        "Retrieval sensitivity is evaluated across five curated cybersecurity incident queries spanning SSH brute force (MITRE-T1110), remote curl/Mimikatz execution (MITRE-T1059), Cobalt Strike C2 beaconing (MITRE-T1071), Log4Shell JNDI injection (CVE-2021-44228), and NIST containment procedures (NIST-800-61-CONTAINMENT), measuring Recall@3 and MRR@5 under both neural SecureBERT 2.0 encoders and TF-IDF offline retrieval. In addition, citation verification sensitivity is audited against synthetic hallucinated identifiers (such as fabricated EVT-9999 log references) to verify exact detection of unsupported claims."
    )

    add_h2(doc, "4.4.6 Parametric Operating Ranges and Multi-Factorial Ablation Design")
    add_para(
        doc,
        "In addition to single-parameter sensitivity sweeps, CyberFluxAI evaluates four progressive architectural ablation stages to isolate the exact contribution of each computational stream: (1) Stage A: Standalone Tabular ML Classifier (emitting binary threat scores on UNSW-NB15 flows without feature explanations or playbook retrieval); (2) Stage B: Dual-Mode ML + Batched Baseline-Marginal XAI + 30-Minute Event Correlation (consolidating multi-stage alerts with directional telemetry risk drivers); (3) Stage C: Adding SecureBERT 2.0 NER + Two-Stage Bi-Encoder/Cross-Encoder RAG (extracting structured IOCs and retrieving MITRE/NIST/CVE/Sigma playbooks); and (4) Stage D: Complete CyberFluxAI Framework adding Foundation-Sec-8B Reasoning, Programmatic Citation Verification, YAML Policy Guardrails, HITL Sign-Off, and SHA-256 Hash-Chained Auditing."
    )
    add_para(
        doc,
        "Table 4.1 consolidates the complete set of CyberFluxAI parametric sensitivity variables, mathematical symbols, baseline configuration values, and experimental evaluation ranges investigated in this thesis."
    )

    add_styled_table(
        doc,
        "Table 4.1: Parametric Sensitivity Variables and Operating Ranges",
        ["Parametric Variable", "Symbol", "Baseline Value", "Evaluation Range"],
        [
            ["Decision anomaly threshold", "tau*", "0.55 (0.50 eval)", "0.25 - 0.75"],
            ["UNSW-NB15 RF estimators", "M_unsw", "120 trees", "60 - 200 trees"],
            ["UNSW-NB15 RF max depth", "d_max", "22", "10 - 30"],
            ["XAI perturbed feature count", "K_xai", "12 top Gini", "5 - 40 features"],
            ["Correlation sliding window", "Delta_t", "30 minutes", "5 - 60 minutes"],
            ["Max events per incident bundle", "N_max", "25 events", "10 - 50 events"],
            ["NER minimum entity confidence", "c_ner", "0.45", "0.30 - 0.80"],
            ["RAG Stage-1 retrieval count", "k_1", "15 chunks", "5 - 25 chunks"],
            ["RAG Stage-2 reranked count", "k_2", "5 chunks", "3 - 10 chunks"],
            ["Missing feature dropout rate", "p_drop", "0.0", "0.0 - 0.40"],
            ["Additive telemetry noise std", "sigma_noise", "0.0", "0.0 - 0.75"],
            ["Byte/rate quantization step", "q_step", "1", "1 - 1,000"],
        ],
    )

    add_h2(doc, "4.4.7 Experimental Setup, Reproducibility Controls, and Evaluation Scripts")
    add_para(
        doc,
        "To guarantee strict experimental reproducibility across workstations, all stochastic operations in CyberFluxAI—including synthetic behavioral dataset generation, UNSW-NB15 80/20 stratified train-test splitting, Random Forest bootstrap sampling, and telemetry dropout/noise stress-test masks—are seeded deterministically (random_state=42 / seed=42). Three dedicated CLI scripts orchestrate reproducible validation: (1) scripts/train_unsw.py trains the 120-tree UNSW-NB15 detector across 140,272 flows, evaluates 35,069 held-out flows, persists data/models/unsw_rf_model.joblib and unsw_metrics.json, and exports the 12-flow test sample data/unsw_sample_flows.csv; (2) scripts/evaluate.py executes end-to-end ML, UNSW-NB15, two-stage RAG (Recall@3, MRR@5), citation faithfulness, and audit-chain verification benchmarks in both offline and --hf cached SecureBERT 2.0 modes; and (3) scripts/generate_paper_assets.py runs comparative Decision Tree, Logistic Regression, and Gaussian Naive Bayes baselines alongside all four degradation stress tests."
    )

    add_h2(doc, "4.4.8 Interactive Streamlit SOC Console Workflow and UX Design")
    add_para(
        doc,
        "The Streamlit analyst dashboard (ui/app.py) operationalizes CyberFluxAI's backend into an intuitive human-centered triage workflow structured across three interactive tabs. In the left sidebar, analysts inspect live backend telemetry (Telemetry Macro-F1, UNSW-NB15 Real Flow F1 and ROC-AUC, active NER/RAG backends, and LLM mode), optionally toggle local cached SecureBERT 2.0 encoders, enter their Analyst ID, and ingest data via four modes: Sample Attack Scenario, UNSW-NB15 Real Network Flows, Upload JSON/CSV, or Paste Raw Syslog Lines. Upon execution, four top-level KPI metrics display Total Events Processed, Malicious Events, Correlated Incidents, and live SHA-256 Audit Chain Integrity."
    )
    add_para(
        doc,
        "Inside the primary Incident Reports & HITL tab, selecting an incident reveals its severity badge, aggregated risk score, citation faithfulness percentage, threat description, and MITRE ATT&CK technique pills. Below the summary, a two-column XAI workspace displays the step-by-step Reasoning Trace and an interactive Altair horizontal bar chart of ML Feature Contributions alongside the Extracted IOCs table and Grounded Evidence & RAG Citations (annotated with ✅ verified or ⚠️ unverified badges). Directly beneath the evidence panel, Policy-Controlled Response Actions render command previews, policy rationales, rollback instructions, and one-click Approve & Execute or Reject buttons for PENDING_APPROVAL actions. Supporting tabs expose granular per-event detection tables and the complete tamper-evident SHA-256 audit log."
    )

    add_h1(doc, "4.5 Existing Methodology, Proposed Methodology and Methodological Contribution")

    add_h2(doc, "4.5.1 Critical Evaluation of Existing Incident Response Pipelines")
    add_para(
        doc,
        "Conventional cybersecurity incident response architectures rely on fragmented, unimodal pipelines spanning static SIEM regex rules, opaque ML anomaly classifiers, manual threat-intelligence lookups, and brittle SOAR scripts. As contrasted structurally in Fig. 4.1, legacy approaches fail to correlate multi-stage alerts across diverse host and network sensors, provide zero mathematical feature attributions explaining why an alert triggered, force analysts to manually consult external MITRE ATT&CK and NIST SP 800-61 documents, and risk either crippling manual MTTR delays or dangerous unverified autonomous actions when LLMs operate without citation verification and policy guardrails."
    )

    add_figure_with_prompt(
        doc,
        assets_dir / "fig4_1_comparison_arch.png",
        "Fig. 4.1: Structural Comparison Contrasting Conventional Unimodal SOC/SIEM Pipelines with the Proposed CyberFluxAI Methodology.",
        "Create a side-by-side comparison diagram on a pure white background in 16:9 landscape layout. Top navy banner: 'Conventional Unimodal SOC Pipelines vs. Proposed CyberFluxAI Methodology'. Left Red-bordered card titled 'Conventional Existing Methodology': list bullets 'Isolated SIEM rules or black-box ML', 'High false-positive alert fatigue', 'Zero feature-level XAI explanations', 'No automated MITRE/NIST RAG grounding', 'Ungoverned scripts or slow manual triage', and footer 'Limitations: Opaque decisions | Hallucination risk | Slow MTTR'. Right Green-bordered card titled 'Proposed CyberFluxAI Methodology': list bullets 'Dual-mode Random Forest (UNSW-NB15 + Syslog)', 'Baseline-marginal XAI feature attributions', 'SecureBERT 2.0 NER + Two-Stage RAG', 'Foundation-Sec-8B + Citation Faithfulness Verifier', 'YAML Policy Guardrails + HITL + SHA-256 Audit', and footer 'Strengths: 99.50% Recall | 0.9936 AUC | 100% Grounded Citations'.",
    )

    add_h2(doc, "4.5.2 Methodological Contributions of CyberFluxAI")
    add_para(
        doc,
        "To resolve these systemic deficiencies, CyberFluxAI contributes five tightly integrated methodological innovations: (1) Dual-mode Random Forest detection unifying 40-feature UNSW-NB15 NetFlow classification with behavioral host telemetry scoring; (2) Batched vectorized baseline-marginal XAI attribution exposing human-interpretable risk drivers without Shapley sampling bottlenecks; (3) Domain-specialized SecureBERT 2.0 NER paired with two-stage bi-encoder and cross-encoder RAG over MITRE ATT&CK, NIST SP 800-61, CISA KEV, and Sigma playbooks; (4) Programmatic citation verification bounding generative LLM narratives strictly to real observed artifacts; and (5) Declarative YAML policy guardrails with HITL analyst approval and SHA-256 hash-chained SQLite audit trails."
    )
    add_para(
        doc,
        "Crucially, these five contributions reinforce one another operationally across the entire SOC triage lifecycle. High-recall Random Forest filtering ensures raw noise never floods the reasoning engine; baseline-marginal XAI turns opaque flow scores into human-verifiable feature drivers; two-stage SecureBERT 2.0 RAG grounds generative recommendations in standardized ATT&CK and NIST procedures; citation verification eliminates ungrounded hallucinations; and policy-gated HITL plus SHA-256 hash chaining establish non-repudiable governance. Together, they transform disconnected security logs into rapid, explainable, and accountable incident response."
    )

    add_h1(doc, "4.6 Scope, Verification of the Proposed Methodology")

    add_h2(doc, "4.6.1 Operational Boundaries and Attack Modality Coverage")
    add_para(
        doc,
        "CyberFluxAI validates intrusion detection and explainable incident response across all nine UNSW-NB15 network attack categories (Generic, Exploits, Fuzzers, DoS, Reconnaissance, Analysis, Backdoor, Shellcode, Worms) alongside multi-stage enterprise host/application attacks covering SSH brute-forcing, curl-to-bash staging, Mimikatz credential dumping, Cobalt Strike C2 beaconing, and CVE-2021-44228 Log4Shell exploitation. Supported ingestion interfaces span interactive Streamlit file uploads and raw log pasting, FastAPI JSON/REST endpoints, and standalone Python CLI evaluation scripts."
    )
    add_para(
        doc,
        "From an environmental compatibility standpoint, the architecture explicitly handles heterogeneous deployment tiers: (1) Air-Gapped / Offline Workstations (utilizing trained UNSW-NB15 Random Forests, TF-IDF RAG retrieval, deterministic regex/signature IOC extraction, and the Grounded Evidence Synthesizer); (2) Local Cached SecureBERT 2.0 Workstations (loading cisco-ai/SecureBERT2.0-NER, biencoder, and cross_encoder straight from disk in under two seconds); and (3) Cloud-Assisted GenAI Workstations (leveraging HF_TOKEN InferenceClient APIs for Foundation-Sec-8B-Instruct reasoning without exceeding 24 GB unified workstation RAM)."
    )

    add_h2(doc, "4.6.2 Verification Protocol and Automated Regression Testing")
    add_para(
        doc,
        "Empirical validity is enforced through strict stratified 80/20 isolation on UNSW-NB15 (140,272 training flows vs. 35,069 unseen test flows), Hanley-McNeil confidence interval estimation, and a 10-test automated pytest suite verifying log normalization, behavioral ML/XAI, UNSW-NB15 flow inference, IOC extraction, two-stage RAG retrieval, hallucinated citation rejection, YAML policy blocking of internal CIDRs and wipe_host, HITL action execution, SQLite SHA-256 tamper detection, and FastAPI route handlers. Every automated test executes deterministically offline using temporary SQLite audit paths via pytest tmp_path fixtures so production state remains isolated."
    )

    add_h1(doc, "4.7 Summary")
    add_para(
        doc,
        "This chapter detailed the engineering methodology, architectural justifications, parameter interactions, OFAT parametric sensitivity protocol, progressive architectural ablation design, comparative advantages over unimodal SOC pipelines, and verification scope of CyberFluxAI. Starting from the Multi-Domain Telemetry and Knowledge Orthogonality Hypothesis, the methodology demonstrated why pairing ensemble Random Forest flow and behavioral classifiers with batched baseline-marginal XAI, SecureBERT 2.0 NER, two-stage RAG retrieval, Foundation-Sec-8B reasoning, citation verification, and YAML policy-gated HITL governance eliminates the blind spots of legacy SIEM and ungrounded LLM tools."
    )
    add_para(
        doc,
        "Equally important, careful systems engineering—spanning single-threaded inference routing, vectorized XAI batching, cache-first Hugging Face loading, and deterministic Pydantic data contracts—ensures that CyberFluxAI runs reliably on standard Intel Core Ultra 5 / 24 GB RAM workstations without requiring discrete server GPUs. Chapter 5 presents the comprehensive empirical evaluation results, confusion matrix diagnostics, stress-test curves, and baseline comparisons validating this methodology."
    )
