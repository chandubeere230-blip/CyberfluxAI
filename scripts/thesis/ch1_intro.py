"""Chapter 1: Introduction for the CyberFluxAI Thesis."""

from __future__ import annotations

from pathlib import Path

from docx import Document

from scripts.thesis.doc_helpers import (
    add_bullet,
    add_chapter_title,
    add_equation,
    add_figure_with_prompt,
    add_h1,
    add_h2,
    add_para,
)


def build_chapter_1(doc: Document, assets_dir: Path, paper_assets_dir: Path) -> None:
    add_chapter_title(doc, "CHAPTER 1", "INTRODUCTION", page_break=False)

    add_h1(doc, "1.1 Introduction")
    add_para(
        doc,
        "The rapid expansion of cloud-native infrastructure, distributed enterprise networks, microservices architectures, and remote hybrid workplaces has fundamentally transformed modern digital operations. Alongside this digital transformation, the frequency, velocity, and technical sophistication of cyberattacks have escalated dramatically. Contemporary threat actors no longer rely exclusively on isolated, single-vector malware infections; instead, adversaries orchestrate multi-stage intrusion campaigns combining automated vulnerability scanning, credential stuffing, living-off-the-land binary execution, credential dumping, lateral movement, and encrypted Command-and-Control (C2) beaconing. Consequently, timely, accurate, and transparent cybersecurity incident response has emerged as one of the most pressing operational challenges for enterprise Security Operations Centers (SOCs), critical infrastructure operators, and defense cyber units. Whereas historical perimeter defenses assumed a sharp distinction between trusted internal networks and untrusted external hosts, modern hybrid cloud deployments expose APIs, remote SSH bastions, identity providers, and container orchestrators across continuous attack surfaces that must be monitored in real time."
    )
    add_para(
        doc,
        "Historically, enterprise network defense during the late 1990s and early 2000s relied predominantly on perimeter packet-filtering firewalls, static signature matching engines such as Snort, and manual inspection of host system logs. During that period, network perimeters were relatively well-defined, traffic volumes were modest, and security analysts could inspect individual alerts using shell utilities, regular-expression grep queries, and manual spreadsheet timelines. Even with the widespread adoption of Security Information and Event Management (SIEM) platforms in the 2010s, incident triage remained heavily dependent on human domain expertise. Tier-1 and Tier-2 analysts had to manually query disparate log repositories, extract Indicators of Compromise (IOCs) such as suspicious IPv4 addresses, Common Vulnerabilities and Exposures (CVEs), malicious URLs, and cryptographic file hashes, cross-reference external threat intelligence portals, consult PDF incident response playbooks, and execute containment commands across disconnected firewall and Endpoint Detection and Response (EDR) consoles. Each manual handoff between tools introduced investigative latency while elevating the risk of analyst oversight during high-volume alert storms."
    )
    add_para(
        doc,
        "Over the past several years, the dynamics of both cyber offense and cyber defense have shifted decisively toward automation and machine intelligence. Modern adversaries employ automated exploitation frameworks capable of scanning entire IPv4 subnets within minutes of a zero-day disclosure, chaining obfuscated Java Naming and Directory Interface (JNDI) payloads such as Log4Shell (CVE-2021-44228) with automated shell staging and memory-resident credential harvesting. At the same time, enterprise telemetry pipelines generate tens of thousands of alerts per day across NetFlow sensors, authentication daemons, web application firewalls (WAFs), cloud audit logs, and endpoint telemetry. Empirical studies of operational SOCs consistently reveal severe alert fatigue, wherein high false-positive volumes overwhelm Tier-1 and Tier-2 analysts, causing critical true-positive alerts to be delayed or overlooked entirely."
    )
    add_para(
        doc,
        "Recent breakthroughs in Artificial Intelligence (AI)—specifically ensemble machine learning for high-dimensional flow classification, domain-adapted bidirectional Transformer encoders such as SecureBERT 2.0, and autoregressive Large Language Models (LLMs) enhanced with Retrieval-Augmented Generation (RAG)—offer unprecedented potential to accelerate incident investigation. When properly engineered, machine learning detectors can classify hundreds of thousands of network flow records in seconds, while cybersecurity-tuned language models can parse unstructured log strings, map observed behaviors to standardized adversary taxonomies such as MITRE ATT&CK, and draft structured remediation plans grounded in NIST Special Publication 800-61 playbooks."
    )
    add_para(
        doc,
        "However, deploying Artificial Intelligence into high-stakes security operations introduces profound trustworthiness and governance risks if treated as an opaque black box. A purely discriminative machine learning classifier outputs a numeric anomaly score without explaining which telemetry attributes drove its decision. Conversely, an ungrounded general-purpose LLM prompted directly with raw security logs can suffer from stochastic hallucinations—inventing non-existent log identifiers, misstating CVE remediation steps, or recommending destructive containment actions such as blocking internal corporate subnets or wiping production database servers. In mission-critical SOC environments, automated incident response without explainability, citation verification, and policy-enforced Human-in-the-Loop (HITL) oversight is operationally unacceptable."
    )
    add_para(
        doc,
        "To bridge the gap between rapid AI-assisted automation and accountable, transparent security operations, this thesis designs, mathematically formulates, implements, and empirically evaluates CyberFluxAI: A GenAI-Powered System for Rapid and Explainable Cybersecurity Incident Response. CyberFluxAI unifies dual-mode Random Forest flow and telemetry classification, baseline-marginal Explainable AI (XAI) feature attributions, SecureBERT 2.0 Named Entity Recognition (NER), two-stage bi-encoder and cross-encoder RAG retrieval, Foundation-Sec-8B reasoning, programmatic citation verification, YAML policy guardrails, HITL approval workflows, and tamper-evident SHA-256 hash-chained audit logging."
    )

    add_h1(doc, "1.2 Cyber Threat & Security Operations Landscape")
    add_para(
        doc,
        "Contemporary enterprise environments operate across deeply interconnected cloud workloads, containerized microservices, identity providers, and hybrid campus networks. Within this landscape, operational resilience depends on continuous visibility across telemetry planes and rapid containment whenever anomalous behavior occurs. Yet the operational burden on SOC teams has grown disproportionately relative to staffing availability. Analysts must navigate fragmented consoles—correlating authentication logs, WAF HTTP inspection records, EDR process creation events, and NetFlow packet statistics—under intense time pressure where minutes of delay can mean the difference between containing an initial probe and suffering full domain-wide ransomware encryption or data exfiltration."
    )
    add_para(
        doc,
        "Modern cyber incidents observed across enterprise telemetry and benchmark intrusion corpora can be organized into four primary operational threat vectors: (1) Credential Access and Brute-Force Attacks, wherein adversaries conduct automated SSH/RDP password spraying and abuse compromised valid service accounts (MITRE ATT&CK T1110, T1078); (2) Application and CVE Exploitation, wherein attackers deliver malformed or obfuscated HTTP payloads targeting public-facing services such as Apache Log4j2 JNDI lookups (MITRE ATT&CK T1190, CVE-2021-44228) as well as SQL injection and web fuzzing probes; (3) Post-Exploitation, Credential Dumping, and C2 Beaconing, wherein initial footholds escalate through remote script staging (curl piped to bash, T1059.004), OS credential dumping (Mimikatz, T1003), and periodic encrypted C2 exfiltration channels (T1071.001); and (4) Network Denial of Service (DoS), Reconnaissance, and Backdoor/Shellcode Intrusions, encompassing volumetric floods (T1498), automated port/service scanning (T1595), and persistent backdoors or worms. The structured taxonomy of these four primary cyber attack and incident response categories is illustrated in Fig. 1.1 below."
    )

    add_figure_with_prompt(
        doc,
        assets_dir / "fig1_1_taxonomy.png",
        "Fig. 1.1: Detailed Taxonomy and Categorical Spectrum of Modern Cyber Attack and Incident Vectors.",
        "Create a clean, publication-grade IEEE academic taxonomy diagram on a pure white background in 16:9 landscape layout. Top dark navy rounded header banner: 'Taxonomy of Modern Cyber Attack & Incident Vectors'. Branch arrows downward into four vertical color-coded rounded columns: (1) Blue column 'Credential Access & Brute Force' showing SSH/RDP password spray, valid account abuse, MITRE T1110 | T1078 with lock/key icons; (2) Green column 'Application & CVE Exploitation' showing Log4Shell JNDI RCE, web fuzzing, MITRE T1190 | CVE-2021-44228 with shield/bug icons; (3) Purple column 'Post-Exploitation & C2 Beaconing' showing curl|bash staging, Mimikatz dump, encrypted C2 exfiltration, MITRE T1059 | T1003 | T1071 with terminal/network icons; (4) Amber column 'Network DoS & Reconnaissance' showing volumetric floods, port scanning, backdoors, MITRE T1498 | T1595 with radar/traffic icons. Flat modern vector style, crisp sans-serif text, no clutter.",
    )

    add_para(
        doc,
        "Each category imposes distinct detection and investigative requirements on an automated SOC platform. Credential access campaigns manifest as high-frequency authentication failures followed by anomalous successful logins outside normal business hours, requiring correlation across consecutive auth_log records. Application exploitation campaigns often evade naive static WAF regular expressions through nested string obfuscation, necessitating contextual CVE knowledge retrieval and HTTP status inspection (distinguishing blocked HTTP 403 attempts from successful HTTP 200 exposures). Post-exploitation chains span multiple hosts and telemetry sources, demanding temporal event bundling and process-to-network correlation. Meanwhile, volumetric DoS, fuzzing, and reconnaissance flows appear predominantly as statistical anomalies across packet rates, byte ratios, Time-to-Live (TTL) headers, and connection-state counters in NetFlow sensors. The empirical volume distribution of real network attack categories observed across the UNSW-NB15 corpus highlights the prominence of Generic, Exploits, Fuzzers, DoS, Reconnaissance, and Backdoor traffic in operational network defense, as shown in Fig. 1.2."
    )

    add_figure_with_prompt(
        doc,
        assets_dir / "fig1_2_severity.png",
        "Fig. 1.2: UNSW-NB15 Attack Volume Spectrum Across Operational Categories (N = 119,341 Attack Flows).",
        "Create a crisp, publication-quality horizontal bar chart on a pure white background titled 'UNSW-NB15 Attack Volume Spectrum Across Operational Categories (N = 119,341 Attack Flows)'. Plot horizontal bars in descending order with exact data labels: Generic (40,000 flows) in dark crimson, Exploits (33,393 flows) in red, Fuzzers (18,184 flows) in orange, DoS (12,264 flows) in amber, Reconnaissance (10,491 flows) in royal blue, and Analysis (2,000 flows) in purple. Use clean gridlines, bold axis titles ('Observed Attack Flow Count'), crisp typography, and IEEE publication aesthetics.",
    )

    add_h1(doc, "1.3 Cyber Attack & Incident Response Mechanisms")
    add_para(
        doc,
        "Designing an effective AI-assisted defense framework requires a precise understanding of both how multi-stage cyber intrusions unfold across network and host telemetry and how standardized incident response lifecycles transform raw alerts into verified containment. Following NIST Special Publication 800-61 Revision 2, structured incident handling proceeds across four continuous phases: Preparation; Detection and Analysis; Containment, Eradication, and Recovery; and Post-Incident Activity. Within the Detection and Analysis phase, raw telemetry originating from diverse sensors must first be normalized into a common schema capturing timestamps, source and destination IP addresses, transport ports, protocols, user principals, hostnames, action outcomes, and raw log payloads."
    )
    add_para(
        doc,
        "Once normalized, telemetry exhibits two fundamentally different structural representations. First, flow-level network sensors such as NetFlow, Zeek, and Argus emit high-volume structured tabular vectors encoding statistical properties of transport sessions—including flow duration (dur), source and destination packet counts (spkts, dpkts), byte counts (sbytes, dbytes), packet rate (rate), source and destination Time-to-Live (sttl, dttl), TCP round-trip time (tcprtt), and sliding-window connection tracking counts (ct_state_ttl, ct_srv_src, ct_dst_sport_ltm). Second, host-based EDR agents, authentication daemons, and WAF proxies emit semi-structured or free-text event messages containing embedded Indicators of Compromise such as CVE identifiers, malicious URLs, shell commands, and malware family names."
    )
    add_para(
        doc,
        "In a multi-stage intrusion, individual low-severity or medium-severity alerts frequently reflect successive steps along a unified cyber kill chain. For instance, an adversary may initiate 18 failed SSH login attempts against a web server from a Tor exit node, succeed on the nineteenth attempt using a poorly protected service account, execute a remote shell staging command via curl piped into bash, harvest local memory credentials using Mimikatz, and establish an outbound encrypted C2 beacon on port 8443. If a SIEM treats each log line as an isolated ticket, analysts waste valuable time triaging four disconnected events. Conversely, temporal and entity-centric event correlation groups related detections targeting the same primary host or originating from the same external IP within a bounded sliding window (e.g., 30 minutes), elevating correlated multi-tactic activity into a prioritized Incident Bundle."
    )
    add_para(
        doc,
        "Following detection and correlation, mathematical risk aggregation and severity assessment prioritize which incidents require immediate containment. Let S_ML(x_i) denote the calibrated threat probability assigned to event i within incident bundle B. CyberFluxAI computes an aggregated incident risk score combining peak severity, mean event risk, and a multi-stage escalation bonus delta_stage proportional to the number of distinct attack tactics observed:"
    )
    add_equation(
        doc,
        "S_agg(B) = min(1.0, 0.65 * max_i S_ML(x_i) + 0.35 * mean_i S_ML(x_i) + delta_stage)"
    )
    add_para(
        doc,
        "Subsequently, effective incident response requires mapping the correlated evidence to authoritative defensive playbooks and executing containment actions safely. Blocking a malicious external IP at the perimeter firewall, revoking active sessions for a compromised service account, deploying a virtual WAF patch for an active CVE exploit, or isolating an infected host onto a quarantine VLAN all carry substantial operational risk. If executed blindly without policy verification or human review, automated containment can trigger self-inflicted denial of service—for instance, severing access to an internal domain controller, primary database, or corporate identity gateway. Conversely, delaying containment while analysts manually search MITRE ATT&CK matrices and NIST SP 800-61 PDFs grants adversaries critical dwell time to escalate privileges, dump credentials, and exfiltrate sensitive intellectual property. Therefore, modern incident response mechanisms must pair high-speed automated intelligence synthesis with programmatic evidence verification, deterministic policy enforcement, Human-in-the-Loop authorization, and tamper-evident audit logging."
    )
    add_para(
        doc,
        "Equally important, practical enterprise deployment must accommodate heterogeneous hardware budgets and strict endpoint security policies. Many SOC analyst workstations and academic research machines operate on multi-core CPUs with unified memory (such as an Intel Core Ultra 5 processor with 24 GB RAM) rather than dedicated high-VRAM NVIDIA CUDA server clusters, and corporate Windows endpoints frequently enforce Application Control restrictions over native dynamic-link libraries. Consequently, an operational incident response framework must execute compact transformer encoders and tree ensembles efficiently on CPU, support cache-first local loading to eliminate redundant network transfers, and integrate pure-Python cloud inference APIs alongside offline-capable fallbacks."
    )

    add_h1(doc, "1.4 The CyberFluxAI Defense Paradigm")
    add_para(
        doc,
        "As cybersecurity threats have grown in complexity, defensive tooling has evolved across four distinct methodological paradigms, each grounded in different analytical assumptions and computational models. To establish a rigorous conceptual foundation for CyberFluxAI, existing and emerging incident detection and response methodologies can be grouped into four paradigms:"
    )
    add_h2(doc, "Signature-Based and Static SIEM Rule Engines")
    add_para(
        doc,
        "Pioneered by Snort, Suricata, and early SIEM correlation rules, as well as vendor-neutral YAML detection formats such as Sigma, signature-based systems evaluate incoming packets and log strings against deterministic regular expressions, IP blocklists, and static threshold rules. While signature engines deliver near-zero false positives for known threat patterns and sub-millisecond evaluation speed, they suffer from a fundamental blind spot: minor payload obfuscation (such as ${${lower:j}ndi:rmi://...}), novel zero-day exploits, or slight behavioral variations readily bypass rigid rules, and rule maintenance imposes heavy engineering overhead on SOC teams."
    )
    add_h2(doc, "Machine Learning Flow and Behavioral Anomaly Detectors")
    add_para(
        doc,
        "Grounded in ensemble decision trees (Random Forests, XGBoost, LightGBM) and unsupervised outlier methods (Isolation Forest, autoencoders), tabular ML detectors analyze numeric flow statistics and engineered behavioral features to generalize beyond fixed signatures. Evaluated on benchmark corpora such as UNSW-NB15 and CIC-IDS2017, tree ensembles achieve strong discrimination on volumetric floods, fuzzing, and scanning behaviors. Nevertheless, traditional ML classifiers operate as numerical black boxes unless augmented with feature-attribution explainability, and they cannot interpret unstructured natural language threat reports or select NIST-compliant containment playbooks."
    )
    add_h2(doc, "Domain-Adapted Cybersecurity NLP and RAG Pipelines")
    add_para(
        doc,
        "Building on bidirectional Transformer encoders (BERT, RoBERTa, ModernBERT) and domain-specific pretraining (CyBERT, SecureBERT, SecureBERT 2.0), NLP security models extract structured threat entities (malware families, CVEs, affected systems, IOCs) from unstructured logs and CTI advisories. Paired with dense bi-encoder retrieval and cross-encoder reranking over MITRE ATT&CK, NIST SP 800-61, and Sigma corpora, RAG pipelines surface exact remediation guidance tailored to the observed attack context, eliminating manual search delays."
    )
    add_h2(doc, "GenAI Reasoning with Policy-Gated HITL Governance")
    add_para(
        doc,
        "The newest paradigm integrates cybersecurity-specialized Large Language Models (such as Foundation-Sec-8B) with programmatic citation verification, deterministic policy rules, and Human-in-the-Loop approval controls. Rather than allowing an LLM to issue unchecked shell commands, the reasoning engine synthesizes evidence-linked incident briefs whose claims are verified against raw log identifiers and retrieved playbook IDs before policy engines authorize or escalate execution. The four paradigms and their unification within the proposed CyberFluxAI framework are categorized conceptually in Fig. 1.3."
    )

    add_figure_with_prompt(
        doc,
        assets_dir / "fig1_3_paradigms.png",
        "Fig. 1.3: Conceptual Classification of Cybersecurity Incident Detection and Response Methodological Paradigms.",
        "Create an IEEE conceptual classification diagram on a pure white background in 16:9 landscape layout. Top dark navy banner: 'Cybersecurity Incident Detection & Response Paradigms'. Below it, arrange four equal color-coded rounded boxes side-by-side: (1) Blue box '1. Static Signatures' (SIEM Rules | Sigma | Snort | Regex IOCs); (2) Green box '2. ML Flow Anomaly' (Random Forest | XGBoost | 95.01% UNSW-NB15 Accuracy | Feature XAI); (3) Amber box '3. Cyber NLP & RAG' (SecureBERT 2.0 NER | Bi/Cross-Encoder RAG | MITRE & NIST 800-61 Grounding); (4) Purple box '4. GenAI + HITL Governance' (Foundation-Sec-8B LLM | Citation Verifier | Policy & SHA-256 Audit). Draw converging arrows from all four boxes downward into a wide bottom container labeled 'Proposed CyberFluxAI Framework: Unified ML + SecureBERT 2.0 RAG + GenAI + HITL Architecture'. Clean flat vector icons and crisp sans-serif labels.",
    )

    add_para(
        doc,
        "Historically, SOC architectures deployed these paradigms in isolated silos. Signature engines ran on perimeter appliances, ML anomaly models operated inside experimental data-science notebooks, threat intelligence analysts searched MITRE ATT&CK portals manually in web browsers, and ticketing systems tracked remediation outside the detection loop. Consequently, analysts acted as human middleware copying IOCs between four disconnected interfaces. By unifying ML flow detection, domain-specific Transformer NER, two-stage RAG, GenAI reasoning, and governed HITL response into a single cohesive pipeline, CyberFluxAI transforms fragmented point solutions into an explainable, end-to-end decision-support architecture."
    )

    add_h1(doc, "1.5 Multi-Modal Telemetry vs. Generative Reasoning Analysis")
    add_para(
        doc,
        "Despite the individual strengths of quantitative ML classifiers and generative LLMs, relying exclusively on either modality creates severe operational vulnerabilities. Purely numerical classifiers trained on NetFlow statistics excel at flagging high-rate DoS floods, port scans, and anomalous packet-byte distributions at scale, yet they lack semantic understanding of attack narratives, CVE severity, or organizational remediation procedures. Conversely, sending raw, unfiltered streams of thousands of NetFlow packets directly into an autoregressive LLM is both computationally prohibitive and statistically unreliable: LLMs struggle with dense floating-point arithmetic across 40 flow attributes, suffer from context-window dilution, and risk hallucinating threat assessments when presented with noisy telemetry."
    )
    add_para(
        doc,
        "The architectural solution to this dichotomy lies in coupling quantitative multi-modal telemetry detection with retrieval-grounded generative reasoning in a complementary dual-stream pipeline. In CyberFluxAI, the ML and Behavioral Detection Stream acts as a high-throughput, high-recall quantitative filter and feature-attribution engine. Every incoming NetFlow record or host log event is scored deterministically by the dual-mode Random Forest detector, yielding an exact threat probability, predicted attack class, and baseline-marginal XAI feature attribution vector. Only correlated malicious events consolidated into Incident Bundles—accompanied by their top XAI drivers and SecureBERT 2.0 extracted IOCs—are passed onward to the RAG and LLM Reasoning Stream."
    )
    add_para(
        doc,
        "Importantly, the two streams reinforce one another across heterogeneous attack surfaces. When an attack manifests as subtle numeric flow anomalies without descriptive text (such as UNSW-NB15 Exploits, Fuzzers, or DoS records), the Random Forest flow classifier detects the intrusion with 99.50% recall and surfaces the exact driving NetFlow metrics (such as sbytes, smean, sttl, and ct_dst_src_ltm), which then guide RAG retrieval toward MITRE T1498 and T1595 playbooks. Conversely, when an attack appears inside verbose application or EDR logs (such as obfuscated JNDI lookups or piped curl-to-bash commands), SecureBERT 2.0 NER and structural pattern extractors pinpoint the exact CVEs, URLs, and malware tools, enabling cross-encoder RAG reranking to pull exact remediation guidance for Foundation-Sec-8B synthesis. The master dual-stream architecture combining quantitative ML detection, SecureBERT 2.0 NLP/RAG, Foundation-Sec-8B reasoning, and governed HITL execution is illustrated in Fig. 1.4."
    )

    add_figure_with_prompt(
        doc,
        assets_dir / "fig1_4_master_arch.png",
        "Fig. 1.4: Master System Architecture of the Proposed Dual-Stream CyberFluxAI Framework.",
        "Create a clean, high-resolution master system architecture diagram on a pure white background in 16:9 landscape layout. Top light-blue input banner: 'Ingested Telemetry (JSON / CSV / Syslog / NetFlow)'. Split arrows downward into two parallel side-by-side containers: Left Green container 'ML & Behavioral Detection Stream' showing LogNormalizer -> 40 UNSW-NB15 / 10 Telemetry Features, Dual-Mode Random Forest (120 / 160 trees), Baseline-Marginal XAI Attributions, and 30-Min Temporal EventCorrelator; Right Purple container 'NLP & Cybersecurity RAG Stream' showing SecureBERT 2.0 NER (IOCs, CVEs, Malware), SecureBERT 2.0 Bi-Encoder Retrieval (Top-15), Cross-Encoder Reranker (Top-5), and MITRE ATT&CK / NIST 800-61 / KEV / Sigma KB. Arrows converge downward into an Amber bar 'Foundation-Sec-8B Reasoning + Programmatic Citation Verifier', and finally into a Red/Dark-Gray bottom bar 'YAML Policy Engine -> HITL Analyst Approval -> Safe Executor & SHA-256 Audit Log'. Clean IEEE vector diagram style.",
    )

    add_h1(doc, "1.6 Python, Scikit-Learn & Hugging Face Computational Framework")
    add_para(
        doc,
        "The CyberFluxAI framework is engineered entirely in Python 3.10+ using a modular, workstation-friendly open-source software stack optimized for reproducibility, strict schema validation, and flexible hardware deployment. Core data models—spanning SecurityEvent, IOCEntity, FeatureContribution, DetectionResult, IncidentBundle, RAGChunk, RecommendedAction, EvidenceCitation, IncidentReport, and AuditEntry—are enforced using Pydantic v2 schemas, ensuring type-safe serialization across the pipeline, FastAPI REST endpoints, and interactive Streamlit interface. Using immutable Pydantic model_copy updates across policy evaluation and analyst review guarantees that upstream detection attributes cannot be silently mutated during governance checks."
    )
    add_para(
        doc,
        "For tabular intrusion detection and numerical feature attribution, the framework utilizes scikit-learn, NumPy, pandas, and joblib. The UNSW-NB15 Random Forest classifier trains 120 decision estimators across 140,272 real network flows in 7.21 seconds on multi-core CPU hardware and serializes into a compact compressed artifact for sub-second startup. During live single-row or small-batch triage, setting single-threaded tree execution (n_jobs=1) prevents joblib process-pool overhead and avoids OpenMP thread contention with PyTorch tensors on Windows workstations. For cybersecurity natural language processing and semantic RAG retrieval, CyberFluxAI integrates Hugging Face Transformers, Sentence-Transformers, and huggingface_hub, loading cisco-ai/SecureBERT2.0-NER, cisco-ai/SecureBERT2.0-biencoder, and cisco-ai/SecureBERT2.0-cross_encoder via cache-first local execution (checking torch availability and local_files_only=True prior to any remote Hub calls) with pure-Python InferenceClient API fallback when HF_TOKEN is configured. Generative incident reasoning interfaces with fdtn-ai/Foundation-Sec-8B-Instruct via Hugging Face Inference API or local quantized Ollama endpoints, alongside a deterministic Grounded Evidence Synthesizer fallback for air-gapped environments. Finally, FastAPI, Uvicorn, Streamlit, Altair, PyYAML, and SQLite power the interactive analyst console, policy engine, and SHA-256 hash-chained audit ledger."
    )
    add_para(
        doc,
        "Equally important for practical engineering, the codebase separates ingestion, detection, RAG retrieval, generative reasoning, governance, and presentation into cleanly testable Python packages (cyberflux/ingestion, cyberflux/detection, cyberflux/rag, cyberflux/reasoning, cyberflux/governance, api, and ui). This modular separation allows automated regression testing across every stage using pytest without requiring live cloud API keys or discrete CUDA GPUs, ensuring deterministic scientific reproducibility across academic and enterprise workstations."
    )

    add_h1(doc, "1.7 Problem Formulation & Core Research Challenges")
    add_para(
        doc,
        "Despite rapid progress in academic intrusion detection and generative AI research, operational SOC deployment exposes severe structural gaps when isolated algorithms encounter real-world enterprise environments. Seven core research challenges motivate the design of CyberFluxAI:"
    )
    add_bullet(
        doc,
        "High false-positive volumes and ungrouped point alerts force analysts to manually stitch together multi-stage attack chains across authentication, EDR, WAF, and NetFlow logs, inflating investigation time and causing analyst burnout.",
        bold_prefix="Alert Fatigue and Lack of Multi-Stage Correlation: ",
    )
    add_bullet(
        doc,
        "Standard machine learning intrusion detectors achieve high benchmark scores on datasets like UNSW-NB15 but emit opaque class probabilities without explaining which specific telemetry attributes (e.g., sbytes, sttl, failed_attempts) drove the alert.",
        bold_prefix="Black-Box ML Detection Without Feature Attribution: ",
    )
    add_bullet(
        doc,
        "Unconstrained general-purpose LLMs frequently fabricate CVE numbers, cite non-existent log entries, or propose generic remediation steps disconnected from organizational playbooks.",
        bold_prefix="LLM Hallucination and Lack of Playbook Grounding: ",
    )
    add_bullet(
        doc,
        "Single-stage keyword search or generic general-domain embeddings miss domain-specific cybersecurity relationships (such as linking ${jndi:ldap://...} obfuscation to CVE-2021-44228 and MITRE T1190), degrading context relevance.",
        bold_prefix="Suboptimal Cybersecurity Knowledge Retrieval: ",
    )
    add_bullet(
        doc,
        "Allowing an AI system to execute containment actions autonomously without explicit guardrails risks blocking internal corporate subnets, disabling protected system accounts, or wiping critical infrastructure.",
        bold_prefix="Unsafe Automated Remediation Without Policy Controls: ",
    )
    add_bullet(
        doc,
        "In security operations, missing an active intrusion carries far greater operational cost than escalating a false alarm, yet default 0.50 classification thresholds do not explicitly calibrate precision-recall trade-offs or measure telemetry degradation resilience.",
        bold_prefix="Asymmetric Cost of Missed Attacks and Telemetry Degradation: ",
    )
    add_bullet(
        doc,
        "Enterprise workstations often operate without high-VRAM discrete GPUs and may enforce Windows Application Control policies or intermittent connectivity, requiring lightweight, cache-first, and gracefully degrading architectures.",
        bold_prefix="Workstation Deployment and Auditability Constraints: ",
    )

    add_h1(doc, "1.8 Aim of the Research")
    add_para(
        doc,
        "Across enterprise environments, resolving these seven challenges simultaneously requires moving beyond incremental tweaks to isolated SIEM scripts or single-purpose neural classifiers. A fragmented toolset—even one containing highly accurate individual detectors—fails operationally whenever analysts must manually pivot across disconnected dashboards to validate alerts, look up CVE advisories, interpret raw packet features, and execute unverified containment commands. Instead, modern security operations demand an integrated cognitive-analytical architecture in which quantitative machine learning, contextual Retrieval-Augmented Generation, explainable feature attribution, and policy-driven human oversight operate as a single continuous loop."
    )
    add_para(
        doc,
        "The overarching scientific and engineering aim of this thesis is to design, mathematically formulate, implement, and rigorously validate CyberFluxAI—an end-to-end, GenAI-powered cybersecurity incident response system that unifies high-recall machine learning threat detection, domain-adapted Hugging Face Transformers, two-stage Retrieval-Augmented Generation, multi-level Explainable AI, and policy-enforced Human-in-the-Loop governance. By anchoring generative reasoning in empirical telemetry evidence and authoritative security playbooks, this research establishes a trustworthy, transparent, and workstation-deployable paradigm for rapid SOC incident investigation."
    )
    add_para(
        doc,
        "To achieve this overarching aim, eight interconnected research objectives are pursued:"
    )
    add_bullet(
        doc,
        "Design a unified LogNormalizer and EventCorrelator capable of ingesting heterogeneous JSON, CSV, UNSW-NB15 NetFlow, and raw syslog events into standardized SecurityEvent schemas and consolidating multi-stage intrusions within 30-minute temporal windows.",
        bold_prefix="Unified Telemetry Normalization and Correlation: ",
    )
    add_bullet(
        doc,
        "Train and benchmark a dual-mode Random Forest threat detector on 175,341 real UNSW-NB15 network flow records (80/20 stratified split) alongside behavioral host log classification, achieving high recall and ROC-AUC.",
        bold_prefix="Dual-Mode ML Threat Detection: ",
    )
    add_bullet(
        doc,
        "Implement vectorized baseline-marginal feature attribution (XAI) for every flagged flow and telemetry event, quantifying the exact directional contribution of each feature relative to normal traffic baselines.",
        bold_prefix="Mathematical ML Feature Attribution (XAI): ",
    )
    add_bullet(
        doc,
        "Integrate cisco-ai/SecureBERT2.0-NER complemented by structural pattern extractors to extract CVEs, IPv4 addresses, malicious URLs, file hashes, and malware tools from unstructured security logs.",
        bold_prefix="Domain-Specific IOC Extraction: ",
    )
    add_bullet(
        doc,
        "Construct a two-stage cybersecurity RAG pipeline using SecureBERT 2.0 bi-encoder retrieval and cross-encoder reranking over MITRE ATT&CK, NIST SP 800-61, CISA KEV/CVE, and Sigma knowledge bases.",
        bold_prefix="Two-Stage Cybersecurity RAG Grounding: ",
    )
    add_bullet(
        doc,
        "Develop a multi-backend IncidentReasoningEngine integrating Foundation-Sec-8B-Instruct, local quantized Ollama support, and a deterministic Grounded Evidence Synthesizer paired with programmatic citation faithfulness verification.",
        bold_prefix="Evidence-Grounded GenAI Reasoning and Citation Verification: ",
    )
    add_bullet(
        doc,
        "Enforce deterministic YAML policy guardrails, HITL analyst approval workflows, safe simulated SOAR execution, and a tamper-evident SHA-256 hash-chained SQLite audit trail.",
        bold_prefix="Policy-Gated HITL Governance and Immutable Auditing: ",
    )
    add_bullet(
        doc,
        "Deploy an interactive Streamlit SOC dashboard and FastAPI REST service, and conduct rigorous comparative benchmarking, confusion matrix error analysis, Hanley-McNeil statistical uncertainty propagation, and telemetry stress-testing.",
        bold_prefix="Interactive SOC Console Deployment and Empirical Validation: ",
    )

    add_h1(doc, "1.9 Scope and Delimitations of the Research")
    add_para(
        doc,
        "The operational scope of this research encompasses automated triage, correlation, explanation, and governed response recommendation for enterprise network flows and host/application security logs. Specifically, the system covers flow-level intrusion detection across all ten UNSW-NB15 categories (Normal, Generic, Exploits, Fuzzers, DoS, Reconnaissance, Analysis, Backdoor, Shellcode, and Worms) as well as multi-stage host/application scenarios spanning SSH brute-force attacks, remote payload execution, credential dumping, C2 beaconing, and Log4Shell (CVE-2021-44228) exploitation."
    )
    add_para(
        doc,
        "The delimitations of the current study are explicitly defined as follows: (1) To preserve operational safety in academic and prototype environments, the SOAR execution layer (SafeResponseExecutor) performs simulated action execution with verified command previews and rollback steps rather than mutating live production firewalls or Active Directory controllers; (2) Threat intelligence grounding utilizes a curated local JSON knowledge base (MITRE ATT&CK, NIST SP 800-61, CISA KEV, Sigma) rather than live paid commercial threat feeds; (3) Full 8B-parameter generative LLM inference requires either an external Hugging Face Inference API token (HF_TOKEN) or a local quantized Ollama runtime when executing on CPU/24 GB RAM workstations without discrete NVIDIA CUDA GPUs, with deterministic grounded synthesis serving as an offline-safe fallback."
    )
    add_para(
        doc,
        "Furthermore, from a methodological evaluation perspective, the flow-level empirical benchmarks in this thesis focus on the 175,341-flow UNSW-NB15 corpus (80/20 stratified split) complemented by curated multi-stage host, authentication, EDR, and WAF enterprise telemetry scenarios. Cross-dataset zero-shot transfer to additional corpora such as CIC-IDS2017 and Bot-IoT, live STIX/TAXII threat-feed ingestion, and hardware-accelerated GGUF/OpenVINO quantization on Intel Arc integrated graphics are documented as structured extensions in Chapter 6."
    )
