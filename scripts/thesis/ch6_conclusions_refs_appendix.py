"""Chapter 6, References (64 Verified Citations), Appendix A, and Appendix B."""

from __future__ import annotations

import json
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt

from scripts.thesis.doc_helpers import (
    add_chapter_title,
    add_equation,
    add_h1,
    add_h2,
    add_para,
    add_styled_table,
)


def build_chapter_6_and_backmatter(doc: Document, thesis_assets_dir: Path) -> None:
    stats = json.loads((thesis_assets_dir / "appendix_a_stats.json").read_text(encoding="utf-8"))

    # --- CHAPTER 6 ---
    add_chapter_title(doc, "CHAPTER 6", "CONCLUSIONS AND FUTURE SCOPE", page_break=True)

    add_h1(doc, "6.1 Conclusion")
    add_para(
        doc,
        "The escalating scale, speed, and multi-stage complexity of contemporary cyber threats have created an unsustainable investigative burden for modern Security Operations Centers (SOCs). Enterprise networks ingest continuous telemetry across NetFlow sensors, authentication daemons, Endpoint Detection and Response (EDR) agents, Web Application Firewalls (WAFs), and cloud audit logs. Conventional SOC workflows—dependent on static SIEM signature rules, manual cross-tool alert correlation, and human searches across threat intelligence portals—suffer from severe alert fatigue, elevated Mean Time to Detect (MTTD), and delayed incident containment. Conversely, naive adoption of black-box machine learning classifiers or ungrounded Large Language Models introduces critical operational risks, including unexplained anomaly alerts, fabricated CVE citations, and unsafe autonomous containment proposals."
    )
    add_para(
        doc,
        "To resolve these twin challenges of operational speed and trustworthy transparency, this thesis formulated, mathematically modeled, implemented, and empirically validated CyberFluxAI: A GenAI-Powered System for Rapid and Explainable Cybersecurity Incident Response. The proposed framework unifies six modular computational layers inside an open-source, workstation-compatible Python architecture: (1) schema-validated multi-format LogNormalizer and 30-minute temporal EventCorrelator; (2) dual-mode Random Forest intrusion detection across 40-feature UNSW-NB15 NetFlow telemetry (120 trees) and 10-feature behavioral host logs (160 trees); (3) batched baseline-marginal Explainable AI (XAI) feature attributions; (4) Hugging Face cisco-ai/SecureBERT2.0-NER combined with structural regex extractors for IOC capture; (5) two-stage cybersecurity RAG using SecureBERT2.0-biencoder and SecureBERT2.0-cross_encoder over MITRE ATT&CK, NIST SP 800-61, CISA KEV, and Sigma playbooks; and (6) Foundation-Sec-8B reasoning guarded by programmatic citation verification, YAML policy controls, Human-in-the-Loop (HITL) sign-off, and SHA-256 hash-chained SQLite audit logging."
    )
    add_para(
        doc,
        "Every research objective established in Section 2.3 was systematically satisfied and verified experimentally. First, LogNormalizer and EventCorrelator successfully normalized JSON SIEM events, CSV NetFlow records, and raw syslog strings while consolidating multi-stage intrusions (such as SSH brute-force -> curl payload staging -> Mimikatz dumping -> Cobalt Strike C2 on prod-web-01) into unified Critical Incident Bundles. Second, rigorous validation on the real-world UNSW-NB15 benchmark dataset (175,341 network flows partitioned strictly 80/20 into 140,272 training and 35,069 unseen held-out test flows) confirmed high diagnostic effectiveness: at tau = 0.50, CyberFluxAI achieved 95.01% accuracy, 93.58% precision, 99.50% recall (capturing 23,750 of 23,869 attack flows), 96.45% F1-score, 0.9936 ROC-AUC (95% CI: [0.9929, 0.9943] via Hanley-McNeil estimation), 0.9969 Average Precision, and 0.0469 Equal Error Rate, with only 119 missed attacks (0.50% false-negative rate). Threshold calibration demonstrated smooth operational controllability peaking at 96.91% F1-score (95.64% precision, 98.22% recall) at tau = 0.65. In comparative testing against Decision Tree, Logistic Regression, and Gaussian Naive Bayes models on identical splits, CyberFluxAI delivered the highest recall and highest ROC-AUC while avoiding the elevated miss rates of unconstrained single trees."
    )
    add_para(
        doc,
        "Third, batched baseline-marginal XAI delivered faithful, directional per-feature explanations in milliseconds across both UNSW-NB15 flow attributes (sttl, sbytes, smean, ct_state_ttl, ct_srv_dst) and behavioral log features (status_risk, payload_keyword_risk, auth_keyword_risk, is_external_src). Fourth, telemetry degradation stress testing verified strong structural resilience: even when 40% of NetFlow attributes were randomly dropped, CyberFluxAI maintained 0.9107 ROC-AUC (91.7% retention of clean performance), outperforming Logistic Regression (0.8040) by +0.1067 AUC, while preserving 0.9871 ROC-AUC under coarse byte/rate quantization. Fifth, across cybersecurity NLP and RAG evaluation, cached SecureBERT 2.0 bi-encoder and cross-encoder models achieved Recall@3 = 1.00 and MRR@5 = 1.00, while programmatic citation verification enforced 100% faithfulness across all correlated Critical incidents."
    )
    add_para(
        doc,
        "Finally, workstation engineering and governance testing confirmed practical deployability on Intel Core Ultra 5 / 24 GB RAM machines. Cache-first local loading eliminated unintended model re-downloads, pure-Python InferenceClient endpoints bypassed Windows Application Control DLL restrictions whenever HF_TOKEN is configured, all 10 automated pytest regression checks passed in 10.82 seconds, and both the Streamlit SOC dashboard and FastAPI REST service demonstrated deterministic policy blocking (internal CIDRs and wipe_host), HITL approval workflows, and immediate SQLite SHA-256 tamper detection. Remaining prototype boundaries include simulated rather than live firewall/EDR execution, static local RAG playbooks, and external HF_TOKEN or Ollama requirements for 8B LLM generation without discrete GPU VRAM."
    )

    add_h2(doc, "Overall Research Conclusion")
    add_para(
        doc,
        "In summary, this dissertation demonstrates that combining ensemble Random Forest intrusion detection, batched baseline-marginal XAI, domain-adapted SecureBERT 2.0 NER and two-stage RAG, citation-verified Foundation-Sec-8B reasoning, and policy-enforced HITL governance provides a scalable, transparent, and trustworthy blueprint for next-generation cybersecurity incident response—delivering 99.50% attack recall, 0.9936 ROC-AUC, 100% verified evidence citations, and tamper-evident operational accountability."
    )
    add_para(
        doc,
        "From an organizational SOC maturity perspective, the contributions of CyberFluxAI map directly onto practical operational needs across all three analyst tiers. For Tier-1 triage analysts overwhelmed by thousands of raw alerts, automated dual-mode scoring and 30-minute temporal EventCorrelator consolidation collapse multi-stage intrusions (such as four separate SSH, curl, Mimikatz, and C2 alerts on prod-web-01) into single prioritized Critical Incident Bundles. For Tier-2 incident responders, baseline-marginal XAI bar charts, SecureBERT 2.0 extracted IOCs, and two-stage RAG retrieval over MITRE ATT&CK, NIST SP 800-61, and Sigma playbooks eliminate slow manual cross-referencing while guaranteeing 100% citation faithfulness. For Tier-3 SOC leads, CISOs, and compliance auditors, YAML policy guardrails, mandatory HITL approval gates, explicit rollback plans, and SHA-256 hash-chained SQLite audit trails ensure responsible, non-repudiable governance over every AI-assisted containment decision."
    )

    add_h1(doc, "6.2 Future Scope")
    add_para(
        doc,
        "Looking forward, rapid advances in autonomous offensive AI agents, multi-cloud enterprise architectures, and hardware-accelerated local inference create eight high-impact research and engineering directions for extending CyberFluxAI beyond its current validated prototype boundaries. Each direction addresses concrete technical, operational, and governance requirements observed during enterprise SOC modernization."
    )
    add_para(
        doc,
        "First, integrating live external threat intelligence feeds and dynamic vulnerability synchronization represents a critical operational enhancement. While the current prototype grounds two-stage RAG retrieval in a curated local JSON knowledge base (MITRE ATT&CK, NIST SP 800-61, CISA KEV, Sigma), production enterprise SOC deployments require automated ingestion pipelines connected directly to STIX 2.1 / TAXII 2.1 threat-sharing servers, live NVD CVE JSON feeds, CISA KEV catalogs, and external IOC reputation APIs (such as VirusTotal and AbuseIPDB). Implementing incremental vector indexing with content-hash deduplication, scheduled background refresh, and source provenance timestamps will allow CyberFluxAI to surface newly disclosed zero-day mitigation guidance within minutes of advisory publication without restarting core analytical services. Furthermore, integrating automated Sigma rule parsers will allow defensive engineering teams to convert new community detection YAML rules directly into searchable RAG chunks."
    )
    add_para(
        doc,
        "Second, comprehensive cross-dataset and zero-day attack generalization benchmarks represent an essential scientific next step. Training CyberFluxAI models on UNSW-NB15 while evaluating zero-shot transfer against CIC-IDS2017, CSE-CIC-IDS2018, Bot-IoT, and live cyber-range packet captures will quantify feature-distribution shift across heterogeneous enterprise, cloud, and IoT topologies. Incorporating unsupervised outlier ensembles (such as Isolation Forest or autoencoder reconstruction error) alongside supervised Random Forest probabilities—paired with online test-time threshold calibration—will strengthen sensitivity toward previously unseen zero-day traffic profiles. Developing automated feature-alignment mappers between Argus/Zeek schemas and CICFlowMeter schemas will further enable unified cross-sensor benchmarking."
    )
    add_para(
        doc,
        "Third, optimizing local generative LLM execution on consumer and analyst workstations equipped with integrated accelerators (such as Intel Core Ultra NPUs and Intel Arc integrated GPUs sharing 24 GB unified memory) will eliminate external cloud API dependencies entirely. Converting Foundation-Sec-8B-Reasoning and Lily-Cybersecurity-7B-v0.2 into 4-bit quantized GGUF, llama.cpp Vulkan, or OpenVINO IR formats will enable private, air-gapped generative reasoning at low latency directly on local workstation hardware, ensuring sensitive internal telemetry and incident logs never leave organizational boundaries. Profiling token-per-second throughput and memory bandwidth across 4-bit NF4 and IQ4_XS quantizations will establish practical latency benchmarks for local SOC deployments."
    )
    add_para(
        doc,
        "Fourth, hardening CyberFluxAI against adversarial machine learning evasion and indirect prompt-injection attacks warrants dedicated security research. Sophisticated adversaries may craft padded packet timings and split byte transfers to evade tabular flow classifiers, or embed malicious prompt-injection instructions inside HTTP User-Agent headers, DNS queries, and SSH usernames to manipulate downstream LLM reasoning outputs. Future iterations should incorporate adversarial min-max training on perturbed NetFlow vectors, randomized smoothing certificates around numeric flow boundaries, strict structural delimiter sandboxing around untrusted raw_message strings inside LLM prompts, and automated red-teaming co-training suites verifying prompt-injection immunity."
    )
    add_para(
        doc,
        "Fifth, transitioning SafeResponseExecutor from simulated containment receipts to sandboxed live enforcement adapters inside isolated cyber-range containers (integrating Suricata IPS, Linux iptables/nftables, Wazuh EDR, and IAM session revocation APIs) will validate end-to-end execution latency, automated rollback safety, and multi-step orchestration reliability. Every live connector should enforce idempotent dry-run validation, automatic post-execution connectivity health checks, and one-click rollback triggers inside the Streamlit SOC console so containment never causes prolonged unintended outages. Containerized cyber-range replay harnesses simulating multi-host intrusions will also allow empirical measurement of Mean Time to Contain (MTTC) improvements over manual analyst workflows."
    )
    add_para(
        doc,
        "Sixth, expanding event correlation from single-entity 30-minute temporal buckets to multi-hop heterogeneous Attack Graph Correlation will significantly deepen forensic visibility across lateral movement campaigns. Modeling relationships across user principals, source/destination IP nodes, process parent-child trees, and shared CVE targets via temporal graph networks will enable CyberFluxAI to link seemingly unrelated low-severity reconnaissance alerts on a perimeter bastion with delayed privilege escalation on an internal database server. Interactive graph visualization panels inside Streamlit will allow Tier-2 and Tier-3 responders to trace full kill-chain paths visually alongside baseline-marginal XAI drivers."
    )
    add_para(
        doc,
        "Seventh, augmenting the SHA-256 hash-chained SQLite audit log with standardized cryptographic provenance manifests (aligned with enterprise SIEM retention, WORM storage exports, and zero-knowledge redaction proofs) will strengthen legal and regulatory admissibility. When incident summaries must be shared with external regulators, cyber insurance providers, or partner CERTs after redacting sensitive internal hostnames, IPv4 addresses, and usernames, cryptographic commitments will prove that shared incident timelines derive faithfully from unaltered raw telemetry without exposing confidential organizational assets."
    )
    add_para(
        doc,
        "Finally, extending CyberFluxAI to federated, privacy-preserving collaborative defense across multiple organizations offers substantial strategic impact. Because enterprises, financial institutions, and government agencies cannot centralize raw internal security logs due to privacy, sovereignty, and regulatory mandates, federated decision-tree ensemble aggregation and differentially private LoRA adapter sharing across distributed CyberFluxAI deployments will allow SOCs to share emerging threat-detection intelligence rapidly while keeping sensitive network logs strictly on-premises. Together, these eight extensions chart a clear scientific and engineering roadmap from CyberFluxAI's validated workstation prototype to enterprise-grade collaborative cyber defense."
    )
    add_para(
        doc,
        "From a broader regulatory and governance standpoint, the architectural principles demonstrated in CyberFluxAI align closely with emerging international standards for trustworthy AI in critical infrastructure, including NIST AI Risk Management Framework (AI RMF) transparency guidelines, ISO/IEC 27001 incident evidence logging controls, and EU AI Act human-oversight mandates for high-risk security systems. By proving that explainable feature attributions, deterministic citation verification, policy-gated execution, and cryptographic audit trails can coexist with high-recall ML detection and GenAI reasoning on modest workstation hardware, this research provides a reproducible reference blueprint for next-generation accountable SOC engineering."
    )

    # --- REFERENCES ---
    add_chapter_title(doc, "REFERENCES", "", page_break=True)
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
        '[18] M. T. Ribeiro, S. Singh, and C. Guestrin, "\\"Why should I trust you?\\": Explaining the predictions of any classifier," in Proc. 22nd ACM SIGKDD Int. Conf., 2016, pp. 1135–1144.',
        '[19] M. Tavallaee, E. Bagheri, W. Lu, and A. A. Ghorbani, "A detailed analysis of the KDD CUP 99 data set," in Proc. IEEE Symp. Computational Intelligence for Security and Defense Applications (CISDA), 2009, pp. 1–6.',
        '[20] N. Koroniotis, N. Moustafa, E. Sitnikova, and B. Turnbull, "Towards the development of realistic botnet dataset in the Internet of Things for network forensic analytics: Bot-IoT dataset," Future Generation Computer Systems, vol. 100, pp. 779–796, 2019.',
        '[21] T. Chen and C. Guestrin, "XGBoost: A scalable tree boosting system," in Proc. 22nd ACM SIGKDD Int. Conf., 2016, pp. 785–794.',
        '[22] G. Ke et al., "LightGBM: A highly efficient gradient boosting decision tree," in Advances in Neural Information Processing Systems (NeurIPS), vol. 30, 2017, pp. 3146–3154.',
        '[23] F. T. Liu, K. M. Ting, and Z.-H. Zhou, "Isolation forest," in Proc. 8th IEEE Int. Conf. Data Mining (ICDM), 2008, pp. 413–422.',
        '[24] P. Ranade, A. Piplai, A. Joshi, and T. Finin, "CyBERT: Contextualized embeddings for the cybersecurity domain," in Proc. IEEE Int. Conf. Big Data, 2021, pp. 3334–3342.',
        '[25] M. Du, F. Li, G. Zheng, and V. Srikumar, "DeepLog: Anomaly detection and diagnosis from system logs through deep learning," in Proc. ACM SIGSAC Conf. Computer and Communications Security (CCS), 2017, pp. 1285–1298.',
        '[26] H. Guo, S. Yuan, and X. Wu, "LogBERT: Log anomaly detection via BERT," in Proc. Int. Joint Conf. Neural Networks (IJCNN), 2021, pp. 1–8.',
        '[27] P. He, J. Zhu, Z. Zheng, and M. R. Lyu, "Drain: An online log parsing approach with fixed depth tree," in Proc. IEEE Int. Conf. Web Services (ICWS), 2017, pp. 33–40.',
        '[28] J. Zhu et al., "Tools and benchmarks for automated log parsing," in Proc. IEEE/ACM 41st Int. Conf. Software Engineering: Software Engineering in Practice (ICSE-SEIP), 2019, pp. 121–130.',
        '[29] A. Oliner and J. Stearley, "What supercomputers say: A study of five system logs," in Proc. IEEE/IFIP Int. Conf. Dependable Systems and Networks (DSN), 2007, pp. 575–584.',
        '[30] V. Karpukhin et al., "Dense passage retrieval for open-domain question answering," in Proc. EMNLP, 2020, pp. 6769–6781.',
        '[31] N. Reimers and I. Gurevych, "Sentence-BERT: Sentence embeddings using Siamese BERT-networks," in Proc. EMNLP-IJCNLP, 2019, pp. 3982–3992.',
        '[32] R. Nogueira and K. Cho, "Passage re-ranking with BERT," arXiv:1901.04085, 2019.',
        '[33] S. Robertson and H. Zaragoza, "The probabilistic relevance framework: BM25 and beyond," Foundations and Trends in Information Retrieval, vol. 3, no. 4, pp. 333–389, 2009.',
        '[34] A. Asai, Z. Wu, Y. Wang, A. Sil, and H. Hajishirzi, "Self-RAG: Learning to retrieve, generate, and critique through self-reflection," in Proc. ICLR, 2024.',
        '[35] S. Es, J. James, L. Espinosa-Anke, and S. Schockaert, "RAGAS: Automated evaluation of retrieval augmented generation," in Proc. EACL System Demonstrations, 2024, pp. 150–158.',
        '[36] S. Lin, J. Hilton, and O. Evans, "TruthfulQA: Measuring how models mimic human falsehoods," in Proc. ACL, 2022, pp. 3214–3252.',
        '[37] S. Min et al., "FActScore: Fine-grained atomic evaluation of factual precision in long form text generation," in Proc. EMNLP, 2023, pp. 12076–12100.',
        '[38] L. Huang et al., "A survey on hallucination in large language models: Principles, taxonomy, challenges, and open questions," arXiv:2311.05232, 2023.',
        '[39] J. Wei et al., "Chain-of-thought prompting elicits reasoning in large language models," in Advances in Neural Information Processing Systems (NeurIPS), vol. 35, 2022, pp. 24824–24837.',
        '[40] S. Yao et al., "ReAct: Synergizing reasoning and acting in language models," in Proc. ICLR, 2023.',
        '[41] Z. Liu, "SecQA: A concise question-answering dataset for evaluating large language models in computer security," arXiv:2312.15838, 2023.',
        '[42] M. Bhatt et al., "Purple Llama CyberSecEval: A secure coding benchmark for language models," arXiv:2312.04724, 2023.',
        '[43] G. Deng et al., "PentestGPT: Evaluating and harnessing large language models for automated penetration testing," in Proc. USENIX Security Symposium, 2024.',
        '[44] J. Xu, J. W. Stokes, G. McDonald, X. Bai, D. Marshall, S. Wang, A. Swaminathan, and Z. Li, "AutoAttacker: A large language model guided system to implement automatic cyber-attacks," arXiv:2403.01038, 2024.',
        '[45] B. A. Alahmadi, L. Axon, and I. Martinovic, "\\"99% false positives\\": A qualitative study of SOC analysts\' perspectives on security alarms," in Proc. USENIX Security Symposium, 2022, pp. 2783–2800.',
        '[46] C. Islam, M. A. Babar, and S. Nepal, "A multi-vocal review of security orchestration," ACM Computing Surveys, vol. 52, no. 2, pp. 1–45, 2019.',
        '[47] J. Kinyua and L. Awuah, "AI/ML in security orchestration, automation and response: Future research directions," Intelligent Automation & Soft Computing, vol. 28, no. 2, pp. 527–545, 2021.',
        '[48] S. Barnum, "Standardizing cyber threat intelligence information with the Structured Threat Information Expression (STIX)," The MITRE Corporation, Tech. Rep., 2012.',
        '[49] E. Mosqueira-Rey, E. Hernández-Pereira, D. Alonso-Ríos, J. Bobes-Bascarán, and Á. Fernández-Leal, "Human-in-the-loop machine learning: A state of the art," Artificial Intelligence Review, vol. 56, pp. 3005–3054, 2023.',
        '[50] Y. Liu et al., "RoBERTa: A robustly optimized BERT pretraining approach," arXiv:1907.11692, 2019.',
        '[51] P. He, X. Liu, J. Gao, and W. Chen, "DeBERTa: Decoding-enhanced BERT with disentangled attention," in Proc. ICLR, 2021.',
        '[52] E. J. Hu et al., "LoRA: Low-rank adaptation of large language models," in Proc. ICLR, 2022.',
        '[53] T. Dettmers, A. Pagnoni, A. Holtzman, and L. Zettlemoyer, "QLoRA: Efficient finetuning of quantized LLMs," in Advances in Neural Information Processing Systems (NeurIPS), vol. 36, 2023.',
        '[54] A. Q. Jiang et al., "Mistral 7B," arXiv:2310.06825, 2023.',
        '[55] M. Roesch, "Snort - lightweight intrusion detection for networks," in Proc. USENIX LISA Conf., 1999, pp. 229–238.',
        '[56] V. Paxson, "Bro: A system for detecting network intruders in real-time," Computer Networks, vol. 31, no. 23–24, pp. 2435–2463, Dec. 1999.',
        '[57] M. H. Bhuyan, D. K. Bhattacharyya, and J. K. Kalita, "Network anomaly detection: Methods, systems and tools," IEEE Communications Surveys & Tutorials, vol. 16, no. 1, pp. 303–336, 2014.',
        '[58] M. A. Ferrag, L. Maglaras, S. Moschoyiannis, and H. Janicke, "Deep learning for cyber security intrusion detection: Approaches, datasets, and comparative study," Journal of Information Security and Applications, vol. 50, p. 102419, 2020.',
        '[59] M. A. Ferrag et al., "Generative AI and large language models for cyber security: All insights you need," arXiv:2405.12750, 2024.',
        '[60] Y. Mirsky, T. Doitshman, Y. Elovici, and A. Shabtai, "Kitsune: An ensemble of autoencoders for online network intrusion detection," in Proc. NDSS Symposium, 2018.',
        '[61] T. Fawcett, "An introduction to ROC analysis," Pattern Recognition Letters, vol. 27, no. 8, pp. 861–874, 2006.',
        '[62] F. Pedregosa et al., "Scikit-learn: Machine learning in Python," Journal of Machine Learning Research, vol. 12, pp. 2825–2830, 2011.',
        '[63] A. Paszke et al., "PyTorch: An imperative style, high-performance deep learning library," in Advances in Neural Information Processing Systems (NeurIPS), vol. 32, 2019, pp. 8024–8035.',
        '[64] T. Wolf et al., "Transformers: State-of-the-art natural language processing," in Proc. EMNLP System Demonstrations, 2020, pp. 38–45.',
    ]
    for ref in refs:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.left_indent = Inches(0.3)
        p.paragraph_format.first_line_indent = Inches(-0.3)
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(2.5)
        r = p.add_run(ref)
        r.font.name = "Times New Roman"
        r.font.size = Pt(9.5)

    # --- APPENDIX A ---
    add_chapter_title(doc, "APPENDIX A", "Sample Statistical Error Propagation Analysis", page_break=True)

    add_h1(doc, "A.1 Given Data")
    add_para(
        doc,
        f"In the baseline empirical evaluation of the proposed CyberFluxAI framework on the independent held-out UNSW-NB15 test dataset (N = {stats['N']:,} flows, stratified 80/20 partition with zero training leakage), the following experimental values were observed at operating threshold tau = 0.50:"
    )
    add_para(
        doc,
        f"Independent test flow count, N = {stats['N']:,}; Authentic normal ground-truth count, N_normal (N2) = {stats['N2']:,}; Attack ground-truth count, N_attack (N1) = {stats['N1']:,}; True Positives (TP) = {stats['TP']:,}; True Negatives (TN) = {stats['TN']:,}; False Positives (FP) = {stats['FP']:,}; False Negatives (FN) = {stats['FN']:,}; Empirical Area Under ROC Curve (AUC) = {stats['auc']:.4f}."
    )
    add_para(
        doc,
        f"Total correctly classified flows: N_correct = TP + TN = {stats['TP']:,} + {stats['TN']:,} = {stats['TP'] + stats['TN']:,}. "
        f"Total predicted positive flows: N_pred_pos = TP + FP = {stats['TP']:,} + {stats['FP']:,} = {stats['TP'] + stats['FP']:,}. "
        f"Total actual positive flows: N_actual_pos = TP + FN = {stats['TP']:,} + {stats['FN']:,} = {stats['N1']:,}. "
        f"Using finite-sample binomial sampling uncertainty (sqrt(p * (1 - p) * N)), the propagated standard errors on the confusion matrix counts are: "
        f"Delta_TP = +/- {stats['se_tp']}, Delta_TN = +/- {stats['se_tn']}, Delta_FP = +/- {stats['se_fp']}, Delta_FN = +/- {stats['se_fn']}, and Delta_N = +/- 0 (fixed test cohort)."
    )

    add_h1(doc, "A.2 Overall Classification Accuracy")
    add_para(doc, "Overall classification accuracy on the unseen UNSW-NB15 test split is computed step-by-step as:")
    add_equation(doc, "Acc = (TP + TN) / N")
    add_equation(doc, f"Acc = ({stats['TP']:,} + {stats['TN']:,}) / {stats['N']:,} = {stats['TP'] + stats['TN']:,} / {stats['N']:,} = {stats['acc']:.6f}")
    add_para(doc, "Hence, Overall Classification Accuracy, Acc = 95.01%.")

    add_h1(doc, "A.3 Precision, Recall (Sensitivity), and F1-Score")
    add_para(doc, "Precision (Positive Predictive Value) is defined and computed as:")
    add_equation(doc, f"Prec = TP / (TP + FP) = {stats['TP']:,} / ({stats['TP']:,} + {stats['FP']:,}) = {stats['TP']:,} / {stats['TP'] + stats['FP']:,} = {stats['prec']:.6f} -> 93.58%")
    add_para(doc, "Recall (Sensitivity / True Positive Rate) is defined and computed as:")
    add_equation(doc, f"Rec = TP / (TP + FN) = {stats['TP']:,} / ({stats['TP']:,} + {stats['FN']:,}) = {stats['TP']:,} / {stats['N1']:,} = {stats['rec']:.6f} -> 99.50%")
    add_para(doc, "Harmonic F1-Score is computed from Precision and Recall as:")
    add_equation(doc, f"F1 = 2 * (Prec * Rec) / (Prec + Rec) = 2 * ({stats['prec']:.6f} * {stats['rec']:.6f}) / ({stats['prec']:.6f} + {stats['rec']:.6f}) = {stats['f1']:.6f} -> 96.45%")

    add_h1(doc, "A.4 Uncertainty in Area Under the ROC Curve (Hanley-McNeil Method)")
    add_para(
        doc,
        f"The non-parametric standard error (SE_AUC) and 95% confidence interval for ROC-AUC are calculated via the Hanley-McNeil formulation with AUC = {stats['auc']:.4f}, N1 = {stats['N1']:,} attack flows, and N2 = {stats['N2']:,} normal flows:"
    )
    add_equation(doc, f"Q1 = AUC / (2 - AUC) = {stats['auc']:.4f} / (2 - {stats['auc']:.4f}) = {stats['q1']:.6f}")
    add_equation(doc, f"Q2 = 2 * AUC^2 / (1 + AUC) = 2 * ({stats['auc']:.4f})^2 / (1 + {stats['auc']:.4f}) = {stats['q2']:.6f}")
    add_equation(doc, "SE_AUC = sqrt( [AUC(1-AUC) + (N1-1)(Q1-AUC^2) + (N2-1)(Q2-AUC^2)] / (N1 * N2) )")
    add_equation(doc, f"SE_AUC = sqrt( {stats['num']:.4f} / {stats['den']:,} ) = {stats['se_auc']:.6f}")
    add_equation(doc, f"CI_95% = AUC +/- 1.96 * SE_AUC = {stats['auc']:.4f} +/- {stats['ci_half']:.5f} -> [{stats['ci_low']:.4f}, {stats['ci_high']:.4f}]")

    add_h1(doc, "A.5 Final Result")
    add_para(
        doc,
        f"Overall Classification Accuracy = 95.01% | Precision = 93.58% | Recall = 99.50% | F1-Score = 96.45% | Area Under ROC Curve (ROC-AUC) = {stats['auc']:.4f} +/- {stats['se_auc']:.4f} [95% CI: {stats['ci_low']:.4f} - {stats['ci_high']:.4f}]."
    )

    # --- APPENDIX B ---
    add_chapter_title(doc, "APPENDIX B", "Sample Experimental Input Data Sheets", page_break=True)

    add_h1(doc, "B.1 Base-Case Framework Training Input Data")
    add_styled_table(
        doc,
        "Table B.1: CyberFluxAI Base-Case Pipeline and Model Parameters",
        ["S. No.", "Input Parameter", "Symbol", "Value", "Operational Description"],
        [
            ["1", "UNSW-NB15 total dataset rows", "N_unsw", "175,341", "flows (56,000 Normal; 119,341 Attacks across 9 classes)"],
            ["2", "UNSW-NB15 feature dimension", "d_unsw", "40", "3 ordinal categorical + 37 float32 numeric features"],
            ["3", "UNSW-NB15 Random Forest trees", "M_unsw", "120", "max_depth=22, min_samples_leaf=2, balanced_subsample"],
            ["4", "Behavioral log Random Forest trees", "M_beh", "160", "max_depth=10, 5 classes, 10 engineered telemetry features"],
            ["5", "XAI perturbed feature count", "K_xai", "12", "batched leave-to-normal-median marginal attributions"],
            ["6", "Correlation window & cap", "Delta_t / N_max", "30 min / 25", "groups correlated alerts by host/IP into IncidentBundle"],
            ["7", "NER transformer backbone", "M_ner", "SecureBERT2.0-NER", "ModernBERT token classifier (F1 0.945 reported), conf >= 0.45"],
            ["8", "RAG bi-encoder & reranker", "M_rag", "SecureBERT2.0 bi/cross", "Top-15 dense retrieval reranked to Top-5 chunks"],
            ["9", "GenAI reasoning LLM", "G_theta", "Foundation-Sec-8B-Instruct", "Llama-3.1-8B security LLM (temp=0.1, max_tokens=900)"],
            ["10", "Pipeline anomaly threshold", "tau*", "0.55 (0.50 eval)", "calibrated for >=99% recall and 96.62% F1 on UNSW-NB15"],
            ["11", "Audit log integrity hash", "H_t", "SHA-256", "sequentially chained SQLite ledger with verify_chain()"],
        ],
    )

    add_h1(doc, "B.2 Common Parameters Used in All Evaluations and Stress Tests")
    add_styled_table(
        doc,
        "Table B.2: Standardized Evaluation and Stress-Testing Configuration",
        ["Parameter Description", "Symbol", "Value", "Operational Description"],
        [
            ["UNSW-NB15 partition split", "Split", "80 / 20 stratified", "140,272 training flows; 35,069 unseen test flows"],
            ["Missing feature dropout sweep", "p_drop", "{0.0, 0.1, 0.2, 0.3, 0.4}", "Random feature zeroing across test flow matrix"],
            ["Additive Gaussian noise sweep", "sigma_noise", "{0.0, 0.1, 0.25, 0.5, 0.75}", "Scaled by per-feature standard deviation"],
            ["Byte/rate quantization steps", "q_step", "{1, 10, 100, 1000}", "Applied to sbytes, dbytes, rate, sload, dload"],
            ["Threshold calibration sweep", "tau", "{0.25, 0.35, 0.45, 0.55, 0.65, 0.75}", "Evaluates F1, Precision, Recall trade-offs"],
            ["Automated pytest regression suite", "N_tests", "10 tests", "Covers ingestion, ML/XAI, UNSW, RAG, citations, policy, audit, API"],
        ],
    )

    add_h1(doc, "B.3 UNSW-NB15 40-Feature Schema Grouping")
    add_para(
        doc,
        "Table B.3 documents the 40 flow attributes extracted from Mouwiya/UNSW-NB15 and ingested seamlessly by LogNormalizer and MLThreatDetector for dual-mode network intrusion detection and baseline-marginal XAI."
    )
    add_styled_table(
        doc,
        "Table B.3: UNSW-NB15 40-Feature Schema Grouping Used in CyberFluxAI",
        ["Feature Group", "Attribute Names", "Count", "Encoding & Preprocessing"],
        [
            ["Categorical Protocol & State", "proto, service, state", "3", "OrdinalEncoder (unknown_value=-1), coerced to float32"],
            ["Basic Flow & Byte Counters", "dur, spkts, dpkts, sbytes, dbytes, rate, sload, dload, sloss, dloss", "10", "Continuous float32, NaN/missing zero-imputed"],
            ["Packet Timing, Jitter & TCP RTT", "sttl, dttl, sinpkt, dinpkt, sjit, djit, swin, dwin, tcprtt, synack, ackdat", "11", "Continuous/discrete float32 capturing TTL & handshake latency"],
            ["Content & Payload Statistics", "smean, dmean, trans_depth, response_body_len", "4", "Mean packet size & HTTP transaction depth metrics"],
            ["Sliding-Window Connection Counters", "ct_srv_src, ct_state_ttl, ct_dst_ltm, ct_src_dport_ltm, ct_dst_sport_ltm, ct_dst_src_ltm, is_ftp_login, ct_ftp_cmd, ct_flw_http_mthd, ct_src_ltm, ct_srv_dst, is_sm_ips_ports", "12", "Temporal connection-tracking & protocol-state counters"],
        ],
    )
