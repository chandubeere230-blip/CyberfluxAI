"""Chapter 2: Literature Survey for the CyberFluxAI Thesis (~9,500 words, 64 verified citations)."""

from __future__ import annotations

from docx import Document

from scripts.thesis.doc_helpers import add_bullet, add_chapter_title, add_h1, add_h2, add_para


def build_chapter_2(doc: Document) -> None:
    add_chapter_title(doc, "CHAPTER 2", "LITERATURE SURVEY", page_break=True)

    add_h1(doc, "2.1 Literature Survey")

    reviews = [
        (
            'The foundational paper titled "UNSW-NB15: A Comprehensive Data Set for Network Intrusion Detection Systems," authored by Moustafa and Slay [1], addressed the severe obsolescence of legacy intrusion benchmarks such as KDD Cup 99 and NSL-KDD. Utilizing the IXIA PerfectStorm traffic generation tool at the Cyber Range Lab of the Australian Centre for Cyber Security, the authors captured raw packet traces combining realistic modern normal network activities with nine contemporary synthetic attack families: Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode, and Worms. Through Argus and Bro-IDS (Zeek) packet-inspection pipelines, forty-nine flow, basic, content, time, and connection-tracking attributes were extracted and accompanied by ground-truth labels. Comparative statistical evaluations demonstrated that UNSW-NB15 exhibits substantially lower record redundancy and far more realistic class overlap than KDD99, establishing it as a premier benchmark for modern Network Intrusion Detection Systems (NIDS). Nevertheless, UNSW-NB15 contains exclusively structured network flow statistics and lacks unstructured host log narratives, MITRE ATT&CK playbook linkages, or automated remediation governance.'
        ),
        (
            'In "Random Forests," Breiman [2] introduced an ensemble supervised learning algorithm combining bootstrap aggregating (bagging) with randomized feature subspace selection at every decision tree split node. Through rigorous theoretical upper bounds, Breiman proved that ensemble generalization error is governed jointly by individual tree strength and inter-tree correlation, while out-of-bag (OOB) sampling provides unbiased internal error estimation without separate holdout partitioning. Extensive experimental evaluations across diverse tabular classification and regression datasets confirmed strong resistance to variance overfitting, natural handling of mixed continuous and ordinal features, and resilience against noisy predictors. While Random Forests remain among the highest-performing classifiers for tabular intrusion telemetry, raw ensemble probabilities offer limited per-sample diagnostic transparency unless coupled with local feature-attribution algorithms, and tree ensembles cannot parse unstructured security advisories or synthesize incident response summaries.'
        ),
        (
            'Bang et al. [3], in "A Multitask, Multilingual, Multimodal Evaluation of ChatGPT on Reasoning, Hallucination, and Interactivity," conducted a systematic empirical audit of large autoregressive language models across logical deduction, factual reliability, and interactive prompting. Their quantitative benchmark experiments revealed that although modern LLMs demonstrate strong zero-shot linguistic fluency and multi-step text comprehension, they suffer from measurable intrinsic and extrinsic hallucination rates whenever queried on specialized factual details outside parametric memory. The authors underscored the urgent necessity of external knowledge grounding and post-generation verification mechanisms. Within cybersecurity incident response, ungrounded LLM hallucinations represent a critical operational hazard—potentially fabricating CVE identifiers, inventing log events, or recommending destructive firewall rules—directly motivating CyberFluxAI’s programmatic citation verification architecture.'
        ),
        (
            'Sharafaldin, Lashkari, and Ghorbani [4] authored "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," introducing the CIC-IDS2017 benchmark capturing five consecutive days of realistic enterprise background traffic interleaved with Brute Force FTP/SSH, DoS/DDoS, Heartbleed, Web Attacks, Infiltration, and Botnet campaigns. Using CICFlowMeter, the researchers extracted over eighty bidirectional flow features and benchmarked K-Nearest Neighbors, Random Forest, ID3, Adaboost, Quadratic Discriminant Analysis, and Multi-Layer Perceptrons, observing top F1 performance from tree-based ensembles. While CIC-IDS2017 advanced realistic multi-protocol evaluation, the benchmark isolates packet flows from host EDR logs and lacks retrieval-augmented playbook generation, XAI visualization, or policy-gated SOAR controls.'
        ),
        (
            'In "MITRE ATT&CK: Design and Philosophy," Strom et al. [5] formalized an empirical adversarial behavior knowledge base structuring post-compromise Tactics, Techniques, and Procedures (TTPs) derived from real-world threat intelligence observations. Rather than relying solely on brittle atomic Indicators of Compromise (such as transient IP addresses or MD5 hashes), MITRE ATT&CK organizes adversary behavior into standardized matrix tactics including Initial Access, Execution, Persistence, Privilege Escalation, Credential Access, Discovery, Lateral Movement, Command and Control, Exfiltration, and Impact. This taxonomy established a universal lingua franca for threat hunters and SOC analysts. However, manually mapping raw SIEM alert streams to specific ATT&CK sub-techniques remains time-consuming for Tier-1 analysts, highlighting the value of automated RAG retrieval.'
        ),
        (
            'Cichonski et al. [6] authored NIST Special Publication 800-61 Revision 2, "Computer Security Incident Handling Guide," defining the authoritative four-phase incident response lifecycle adopted across federal and enterprise SOCs: Preparation; Detection and Analysis; Containment, Eradication, and Recovery; and Post-Incident Activity. The standard specifies rigorous guidelines for multi-sensor log correlation, incident prioritization by functional and information impact, containment strategies balancing business continuity against lateral propagation, forensic evidence preservation, and mandatory audit documentation. Despite its widespread adoption, SP 800-61 exists primarily as static prose guidance requiring manual analyst interpretation unless embedded into retrieval-augmented AI copilot workflows.'
        ),
        (
            'Vaswani et al. [7], in "Attention Is All You Need," revolutionized sequence modeling by proposing the Transformer architecture based entirely on multi-head scaled dot-product self-attention and positional encodings, eliminating sequential recurrence bottlenecks. By projecting input embeddings into Query, Key, and Value subspaces across parallel attention heads, Transformers capture arbitrary long-range dependencies while enabling high-throughput parallel computation on modern hardware. Although foundational for both encoder and decoder architectures in CyberFluxAI, raw attention weights do not automatically guarantee factual accuracy or domain-specific cybersecurity vocabulary coverage without specialized pretraining and retrieval grounding.'
        ),
        (
            'Devlin et al. [8] introduced "BERT: Pre-training of Deep Bidirectional Transformers for Language Understanding," demonstrating that joint Masked Language Modeling (MLM) and Next Sentence Prediction across large unlabeled text corpora yield deep bidirectional contextual representations transferable to downstream classification and token tagging. BERT achieved substantial benchmark improvements across GLUE, SQuAD, and CoNLL-2003 Named Entity Recognition. Nevertheless, general-domain WordPiece tokenization fragments specialized cybersecurity strings such as CVE-2021-44228, JNDI payloads, IPv4 addresses, and shell paths, reducing downstream accuracy on SOC logs unless domain adaptation is applied.'
        ),
        (
            'Warner et al. [9] presented "Smarter, Better, Faster, Longer: A Modern Bidirectional Encoder for Fast, Memory Efficient, and Long Context Finetuning and Inference," introducing ModernBERT. By incorporating Rotary Positional Embeddings (RoPE), alternating global-local attention mechanisms, GeGLU activations, and sequence unpadding over an extended 8,192-token context window, ModernBERT delivered substantial speed and accuracy improvements over legacy BERT and RoBERTa on retrieval, text classification, and source code tasks. Crucially, ModernBERT’s compact memory footprint and CPU/GPU efficiency make it ideal as the architectural backbone for domain-tuned cybersecurity encoders.'
        ),
        (
            'In "SecureBERT: A Domain-Specific Language Model for Cybersecurity," Aghaei et al. [10] addressed the vocabulary and semantic shift separating general English text from cybersecurity threat literature. By expanding the RoBERTa tokenizer with domain-specific security tokens while preserving pretrained semantic weights and continuing masked language pretraining on curated cybersecurity text, vulnerability disclosures, and threat intelligence reports, SecureBERT outperformed standard RoBERTa and SecBERT across MLM, sentiment severity estimation, and NER benchmarks. However, the original 512-token context limit and text-only training constrained performance on lengthy log bundles and source-code vulnerability inspection.'
        ),
        (
            'Building directly upon SecureBERT and ModernBERT, Aghaei et al. [11] released SecureBERT 2.0 (Cisco AI), continuing pretraining over more than 13 billion cybersecurity text tokens alongside 53 million source code tokens. Specialized downstream checkpoints—including SecureBERT2.0-NER, SecureBERT2.0-biencoder, and SecureBERT2.0-cross_encoder—achieved marked empirical gains: 0.945 F1-score (0.927 precision, 0.965 recall) on cybersecurity entity extraction (outperforming original SecureBERT at ~0.73 F1) and +0.035 Mean Average Precision (mAP) improvement on security information retrieval over general-purpose cross-encoders. CyberFluxAI integrates these exact Hugging Face models for IOC extraction and two-stage RAG grounding.'
        ),
        (
            'Lewis et al. [12], in "Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks," pioneered combining parametric sequence-to-sequence language models with a non-parametric dense vector index over external Wikipedia passages. By conditioning text generation on top-k retrieved documents via marginalized latent retrieval, RAG outperformed purely parametric closed-book models on open-domain question answering, generated more specific and verifiable responses, and allowed knowledge updates simply by refreshing the index. CyberFluxAI adapts RAG directly to enterprise cybersecurity by indexing MITRE ATT&CK, NIST SP 800-61, CISA KEV, and Sigma playbooks.'
        ),
        (
            'Xiao et al. [13] presented "C-Pack: Packed Resources for General Chinese Embeddings" alongside the BGE English dense retrieval suite (such as BAAI/bge-large-en-v1.5), demonstrating that contrastive pretraining with RetroMAE, diverse in-batch negatives, and hard-negative mining yields top-tier retrieval scores on the Massive Text Embedding Benchmark (MTEB). While BGE models offer strong general technical retrieval across 1024-dimensional embeddings, domain-specialized cybersecurity bi-encoders such as SecureBERT2.0-biencoder provide lighter parameter counts and sharper alignment with security jargon.'
        ),
        (
            'Kassianik et al. [14] published the technical report for Foundation-Sec-8B ("Llama-3.1-FoundationAI-SecurityLLM-Base-8B"), detailing continued domain pretraining and instruction/reasoning post-training of an 8-billion-parameter Llama 3.1 backbone on curated cyber threat intelligence, vulnerability corpora, and incident response workflows. Benchmarked on CTI-Bench, Foundation-Sec-8B-Reasoning outperformed base Llama 3.1 8B substantially on CTI-MCQA (~0.691 vs. 0.607), Root Cause Mapping (~0.753 vs. 0.531), and CVSS Scoring Prediction (~0.856), while Foundation-Sec-8B-Instruct achieved ~0.811 on IF-Eval—demonstrating that compact domain-specialized security LLMs can power high-accuracy SOC triage.'
        ),
        (
            'Grattafiori et al. [15] detailed "The Llama 3 Herd of Models," introducing open-weight autoregressive language models spanning 8B to 405B parameters utilizing Grouped-Query Attention (GQA), 128K-token vocabularies, and multi-stage supervised fine-tuning and preference optimization. The 8B architecture balances strong instruction following and structured JSON output generation with deployability via cloud inference APIs or 4-bit quantized local runtimes, serving as the base architecture for Foundation-Sec-8B.'
        ),
        (
            'Alam et al. [16] introduced "CTI-Bench: A Benchmark for Evaluating LLMs in Cyber Threat Intelligence," establishing standardized quantitative evaluations covering Cyber Threat Intelligence Multiple-Choice QA (CTI-MCQA), Root Cause Mapping (CTI-RCM), Attack Technique Extraction (CTI-ATE), and Vulnerability Scoring Prediction (CTI-VSP). Their empirical findings revealed that general-purpose base LLMs frequently misclassify CWE root causes and CVSS vectors compared to domain-adapted security models, underscoring the necessity of specialized reasoning engines and RAG verification.'
        ),
        (
            'Lundberg and Lee [17], in "A Unified Approach to Interpreting Model Predictions," introduced SHAP (SHapley Additive exPlanations), uniting six prior additive feature attribution methods under cooperative game theory axioms of local accuracy, missingness, and consistency. By quantifying each feature’s marginal contribution relative to an expected background reference distribution, SHAP provides mathematically consistent explanations for tree ensembles and neural classifiers. Inspired by SHAP’s baseline-marginal formulation, CyberFluxAI computes fast batched leave-to-normal-baseline attributions across UNSW-NB15 and behavioral telemetry features.'
        ),
        (
            'Ribeiro, Singh, and Guestrin [18], in "\'Why Should I Trust You?\': Explaining the Predictions of Any Classifier," proposed LIME (Local Interpretable Model-agnostic Explanations), fitting sparse linear surrogate models locally around perturbed neighborhoods of individual predictions. User studies conducted by the authors demonstrated that human decision-makers identify unreliable classifiers and trust accurate models significantly better when shown localized feature explanations—directly informing CyberFluxAI’s analyst-facing XAI bar charts and evidence cards.'
        ),
        (
            'Tavallaee et al. [19] conducted "A Detailed Analysis of the KDD CUP 99 Data Set," revealing that roughly 78% of training records and 75% of test records in KDD99 were exact duplicates, severely inflating classifier accuracy and biasing evaluation toward frequent attack probes. To remedy this flaw, the authors released NSL-KDD by removing redundant records and stratifying difficulty levels across 21 predictors. Although NSL-KDD improved comparative ML rigor, its synthetic 1998 DARPA traffic distributions fail to capture modern encrypted applications, cloud services, and contemporary exploit patterns represented in UNSW-NB15.'
        ),
        (
            'Koroniotis et al. [20] created the Bot-IoT dataset in "Towards the Development of Realistic Botnet Dataset in the Internet of Things for Network Forensic Analytics," simulating realistic IoT smart-home and industrial sensor topologies using Node-RED alongside benign MQTT/HTTP traffic and botnet attacks including DDoS, DoS, OS fingerprinting, service scanning, keylogging, and data exfiltration. Evaluating Support Vector Machines, Recurrent Neural Networks, and Long Short-Term Memory classifiers across more than 72 million records, the authors demonstrated the strong discriminative power of sliding-window statistical flow metrics (such as connection-rate counters and source-to-destination byte ratios). This work reinforced the importance of behavioral flow aggregation in intrusion detection; however, Bot-IoT focuses exclusively on IoT botnet traffic and omits enterprise authentication logs, CVE exploitation payloads, and retrieval-grounded remediation playbooks.'
        ),
        (
            'Chen and Guestrin [21] introduced "XGBoost: A Scalable Tree Boosting System," engineering regularized gradient boosted decision trees incorporating second-order Taylor loss approximations, sparsity-aware default split directions for missing values, and cache-blocked out-of-core quantile computation. Across large-scale tabular benchmarks and competitive network intrusion challenges, XGBoost consistently outperformed linear models and single decision trees in predictive accuracy and runtime speed. The paper established gradient-boosted ensembles as a cornerstone of structured telemetry analytics. Nevertheless, boosted trees share the operational boundaries of all pure tabular ML detectors: without an external Explainable AI layer, natural-language NER extraction, and RAG-grounded reasoning, tree outputs remain opaque numerical scores disconnected from SOC incident workflows.'
        ),
        (
            'Ke et al. [22] proposed "LightGBM: A Highly Efficient Gradient Boosting Decision Tree," addressing computational bottlenecks of standard gradient boosting on high-dimensional, high-volume datasets through two algorithmic innovations: Gradient-based One-Side Sampling (GOSS) to retain high-gradient instances while sub-sampling low-gradient records, and Exclusive Feature Bundling (EFB) to compress mutually exclusive sparse features. Experimental evaluations across public tabular benchmarks demonstrated up to twentyfold training speedup with negligible loss in AUC or classification accuracy. While LightGBM illustrates the scalability of modern tree learners for network telemetry, like XGBoost and Random Forests it operates purely on numeric vectors and cannot parse unstructured host logs, extract IOCs, or enforce HITL governance.'
        ),
        (
            'Liu, Ting, and Zhou [23] developed "Isolation Forest," an unsupervised anomaly detection framework that isolates outlier observations directly by recursively partitioning random feature dimensions at uniformly sampled split thresholds rather than constructing expensive pairwise distance matrices or density estimators. Because rare network intrusions occupy sparse regions far from dense normal traffic clusters, anomalous flows exhibit markedly shorter average path lengths from tree roots, enabling linear-time complexity and minimal memory overhead without labeled training examples. However, pure unsupervised isolation scores cannot distinguish benign administrative maintenance spikes from malicious attacks, classify specific MITRE ATT&CK categories, or generate evidence-cited incident reports.'
        ),
        (
            'Ranade et al. [24] presented "CyBERT: Contextualized Embeddings for the Cybersecurity Domain," addressing the failure of general-domain BERT models to represent specialized security terminology accurately. By continuing masked language pretraining over a curated corpus of cyber threat intelligence blogs, malware descriptions, and vulnerability advisories, CyBERT produced domain-aligned contextual token representations evaluated on cybersecurity sequence tagging and threat-claim classification. Experimental benchmarks confirmed measurable F1 improvements over generic BERT baselines, validating domain-specific pretraining for security NLP. Nonetheless, 512-token BERT-base encoders struggled on lengthy multi-event logs and lacked joint source-code pretraining, paving the way for ModernBERT-based SecureBERT 2.0.'
        ),
        (
            'Du et al. [25] introduced "DeepLog: Anomaly Detection and Diagnosis from System Logs through Deep Learning," parsing raw unstructured system logs into discrete execution log keys and modeling normal operational workflows via stacked Long Short-Term Memory (LSTM) networks. Deviations in predicted next-log-key probability distributions or unexpected numerical parameter vectors signaled anomalous execution paths across HDFS and OpenStack logs with high detection sensitivity and workflow-tree diagnosis. Despite its foundational impact on deep log analytics, DeepLog requires clean normal-only training traces, degrades under unseen template evolution, and provides neither threat intelligence retrieval nor policy-controlled response synthesis.'
        ),
        (
            'Guo, Yuan, and Wu [26] proposed "LogBERT: Log Anomaly Detection via BERT," replacing unidirectional recurrent LSTMs with bidirectional Transformer encoders trained jointly under two self-supervised objectives: masked log-key prediction and hypersphere volume minimization bounding normal log sequence representations. Evaluated across HDFS, Blue Gene/L (BGL), and Thunderbird production logs, LogBERT captured richer bidirectional execution context than DeepLog and achieved superior F1 anomaly detection scores. However, LogBERT operates strictly as a binary sequence anomaly detector over parsed log keys and omits IOC entity extraction, CVE knowledge grounding, feature-level XAI explanations, and Human-in-the-Loop remediation governance.'
        ),
        (
            'He et al. [27] developed "Drain: An Online Log Parsing Approach with Fixed Depth Tree," introducing a streaming log parser utilizing a fixed-depth parse tree alongside custom token-similarity heuristics to extract structured event templates from raw syslog lines in constant tree-depth traversal time. Evaluated across 16 diverse system log datasets, Drain achieved higher parsing accuracy and faster throughput than clustering-based alternatives such as IPLoM and Spell. While Drain excels at discovering unknown log templates at scale, CyberFluxAI adopts a schema-first LogNormalizer pairing structured JSON/CSV NetFlow mapping with targeted regex parsing of IPv4 addresses, usernames, ports, and status codes directly into Pydantic SecurityEvent objects.'
        ),
        (
            'Zhu et al. [28], in "Tools and Benchmarks for Automated Log Parsing" (LogPAI), conducted a comprehensive empirical benchmark of thirteen automated log parsers across sixteen distributed system, operating-system, and supercomputer datasets totaling millions of log lines. Their systematic evaluation revealed that log-parsing consistency, parameter-masking rules, and preprocessing heuristics exert decisive impacts on downstream anomaly detection precision and recall. This finding directly informed CyberFluxAI’s design decision to preserve exact raw log strings alongside normalized telemetry attributes and extracted IOCs rather than discarding raw message context during ingestion.'
        ),
        (
            'Oliner and Stearley [29] published "What Supercomputers Say: A Study of Five System Logs," releasing large-scale production telemetry datasets including Blue Gene/L (BGL) and Thunderbird while characterizing real-world alert storms, cascading hardware/software failures, and temporal burst correlations across thousands of nodes. Their empirical analysis demonstrated that isolated single-line log inspection overwhelms human operators during cascading incidents, whereas grouping temporally proximate alerts targeting shared hosts or subsystems sharply reduces investigative workload—a core principle implemented in CyberFluxAI’s 30-minute entity-centric EventCorrelator.'
        ),
        (
            'Karpukhin et al. [30] introduced "Dense Passage Retrieval for Open-Domain Question Answering" (DPR), replacing traditional sparse lexical matching with dual BERT encoders trained via contrastive in-batch negative log-likelihood loss to project questions and knowledge passages into a shared dense inner-product space. Across Natural Questions, TriviaQA, WebQuestions, and CuratedTREC benchmarks, DPR outperformed BM25 retrieval substantially in top-20 and top-100 passage recall. DPR established the architectural blueprint for modern RAG first-stage vector retrieval, directly paralleling Stage 1 of CyberFluxAI’s SecureBERT 2.0 bi-encoder retriever.'
        ),
        (
            'Reimers and Gurevych [31] proposed "Sentence-BERT: Sentence Embeddings using Siamese BERT-Networks," resolving the prohibitive quadratic inference cost of feeding every candidate sentence pair through cross-attention BERT layers. By fine-tuning siamese and triplet BERT encoders with mean pooling over NLI and STS benchmarks, Sentence-BERT mapped individual texts to fixed-length embeddings comparable via millisecond cosine similarity. Sentence-BERT made dense semantic search practical on CPU-only enterprise workstations, enabling CyberFluxAI to embed and query MITRE ATT&CK, NIST SP 800-61, and Sigma playbooks locally without dedicated GPU clusters.'
        ),
        (
            'Nogueira and Cho [32], in "Passage Re-ranking with BERT," demonstrated that passing top first-stage retrieval candidates through a deep pairwise BERT cross-encoder evaluating concatenated [CLS] query [SEP] passage [SEP] sequences yields substantial gains in Mean Reciprocal Rank (MRR@10) and NDCG@10 on MS MARCO and TREC benchmarks. Because full cross-attention allows every query token to attend directly to every document token, cross-encoders capture subtle technical matches missed by pooled bi-encoder vectors. CyberFluxAI implements this exact two-stage retrieve-then-rerank pattern using SecureBERT2.0-biencoder followed by SecureBERT2.0-cross_encoder.'
        ),
        (
            'Robertson and Zaragoza [33] formalized "The Probabilistic Relevance Framework: BM25 and Beyond," deriving Okapi BM25 term-frequency saturation and inverse document frequency normalization from probabilistic information retrieval theory. Decades of search evaluations confirm that lexical term weighting remains remarkably competitive whenever queries contain rare exact identifiers—such as CVE-2021-44228, port numbers, or MITRE technique codes like T1110—where dense embeddings alone can over-smooth exact token matches. Consequently, CyberFluxAI pairs dense neural retrieval with a TF-IDF n-gram plus Jaccard lexical-overlap offline fallback.'
        ),
        (
            'Asai et al. [34] introduced "Self-RAG: Learning to Retrieve, Generate, and Critique through Self-Reflection," training language models via special reflection tokens to decide adaptively when retrieval is necessary and to critique whether retrieved passages factually support generated claims. Across open-domain QA and biography generation benchmarks, Self-RAG significantly reduced unsupported factual hallucinations compared to standard RAG prompting. While Self-RAG relies on custom model fine-tuning not present in off-the-shelf security checkpoints, its core principle—explicitly verifying every generated assertion against retrieved evidence—is enforced deterministically in CyberFluxAI via verify_citations().'
        ),
        (
            'Es et al. [35] presented "RAGAS: Automated Evaluation of Retrieval Augmented Generation," defining reference-free diagnostic metrics spanning Faithfulness, Context Precision, Context Recall, and Answer Relevance. By decomposing generated outputs into atomic claims and testing entailment against retrieved passages, RAGAS established quantitative faithfulness auditing as an essential safeguard for production RAG deployments. CyberFluxAI operationalizes a deterministic runtime equivalent of faithfulness auditing: every EvidenceCitation inside an IncidentReport is checked programmatically against observed log IDs, retrieved RAG chunk IDs, extracted IOCs, and ML feature names.'
        ),
        (
            'Lin, Hilton, and Evans [36], in "TruthfulQA: Measuring How Models Mimic Human Falsehoods," constructed 817 adversarial questions spanning 38 domains to test whether generative language models emit truthful answers versus plausible misconceptions absorbed during web-scale pretraining. Their benchmark demonstrated striking inverse scaling on ungrounded prompts, proving that fluency and model size do not guarantee factual reliability. Within cybersecurity incident response, where misstating a CVE remediation step or attributing an attack incorrectly compromises operational security, TruthfulQA underscores the necessity of strict RAG grounding and programmatic citation checks.'
        ),
        (
            'Min et al. [37] proposed "FActScore: Fine-grained Atomic Evaluation of Factual Precision in Long Form Text Generation," decomposing complex multi-sentence outputs into individual atomic facts and verifying each fact independently against trusted reference corpora. Their empirical audit demonstrated that even flagship generative models emit subtle unsupported details inside otherwise accurate paragraphs, confirming that coarse document-level quality checks miss localized hallucinations. CyberFluxAI adopts claim-level verification across every EvidenceCitation entry, surfacing verified checkmarks versus unverified warnings directly in the Streamlit analyst console.'
        ),
        (
            'Huang et al. [38] published "A Survey on Hallucination in Large Language Models: Principles, Taxonomy, Challenges, and Open Questions," synthesizing root causes of intrinsic and extrinsic hallucinations across pretraining data noise, exposure bias during autoregressive decoding, and parametric-versus-contextual knowledge conflicts. Surveying mitigation architectures across retrieval conditioning, constrained decoding, and post-hoc verification, the authors established defense-in-depth principles against unreliable generation. CyberFluxAI embodies this taxonomy by delegating numeric risk scoring to Random Forests, grounding reasoning in SecureBERT 2.0 RAG, enforcing Pydantic schemas, and gating execution via HITL policies.'
        ),
        (
            'Wei et al. [39] demonstrated in "Chain-of-Thought Prompting Elicits Reasoning in Large Language Models" that guiding autoregressive transformers to articulate intermediate logical steps prior to emitting final conclusions significantly improves multi-step reasoning accuracy across arithmetic, symbolic, and commonsense benchmarks while enhancing human interpretability. In SOC incident response, presenting an opaque severity label such as "Critical" without analytical justification erodes analyst trust. CyberFluxAI therefore captures explicit four-step reasoning traces inside every IncidentReport—linking telemetry drivers, IOCs, RAG playbooks, and severity rationale.'
        ),
        (
            'Yao et al. [40] introduced "ReAct: Synergizing Reasoning and Acting in Language Models," interleaving explicit natural-language reasoning traces with executable tool invocations against external environments on HotpotQA and interactive decision tasks. While ReAct demonstrated powerful autonomous problem-solving capabilities, applying unconstrained tool-calling loops directly to live enterprise firewalls, EDR consoles, or identity providers poses catastrophic operational risk if a hallucinated IP or critical hostname is targeted. CyberFluxAI retains structured reasoning-to-action synthesis while interposing deterministic YAML policy guardrails and mandatory Human-in-the-Loop approval prior to action execution.'
        ),
        (
            'Liu [41] introduced "SecQA: A Concise Question-Answering Dataset for Evaluating Large Language Models in Computer Security," assembling textbook-grounded multiple-choice benchmarks across network defense, cryptography, access control, and software security under zero-shot and few-shot prompting regimes. Empirical comparisons highlighted substantial accuracy gaps among unadapted general LLMs on technical security reasoning, motivating adoption of cybersecurity-pretrained models such as Foundation-Sec-8B.'
        ),
        (
            'Bhatt et al. [42] presented "Purple Llama CyberSecEval: A Secure Coding Benchmark for Language Models," establishing standardized evaluations measuring whether coding and chat LLMs generate vulnerable code snippets or comply with unsafe cyberattack instructions. Their findings underscored that deploying generative models within security environments requires deterministic safety controls, strict output schemas, and explicit execution policies rather than relying solely on model alignment.'
        ),
        (
            'Deng et al. [43] introduced "PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing," decomposing complex multi-step security testing across three specialized LLM modules (Reasoning, Generation, and Parsing) coordinated through a Pentesting Task Tree. Evaluated across HackTheBox and VulnHub targets, modular task decomposition markedly outperformed naive single-prompt LLM execution by preventing context loss across long command histories. Although oriented toward offensive security assessment, PentestGPT’s modular separation between parsing, reasoning, and action generation mirrors CyberFluxAI’s decoupled detection, RAG, and reasoning architecture.'
        ),
        (
            'Xu et al. [44] presented "AutoAttacker: A Large Language Model Guided System to Implement Automatic Cyber-Attacks," demonstrating that LLM-guided agents integrating observation summarization, tactical planning, and automated shell execution can chain post-breach MITRE ATT&CK techniques autonomously against target hosts. The emergence of machine-speed autonomous offensive agents fundamentally alters enterprise threat timelines—rendering slow manual Tier-1 log correlation untenable and proving the urgent necessity of GenAI-powered defensive copilots like CyberFluxAI.'
        ),
        (
            'Alahmadi, Axon, and Martinovic [45] conducted "\'99% False Positives\': A Qualitative Study of SOC Analysts\' Perspectives on Security Alarms," interviewing practicing SOC analysts across diverse organizations to diagnose why automated alerting tools fail in real operations. Their empirical study documented that high false-positive rates, lack of contextual correlation, and uninformative alert descriptions force analysts to waste shifts verifying benign events manually. These qualitative findings directly motivated CyberFluxAI’s emphasis on multi-stage alert bundling, high-precision XAI feature attributions, and verified playbook evidence.'
        ),
        (
            'Islam, Babar, and Nepal [46] published "A Multi-Vocal Review of Security Orchestration," synthesizing academic and industry literature on SOAR platforms across 54 studies. The authors identified rigid manual playbook maintenance, fragmented APIs across SIEM and EDR vendors, and absence of automated contextual threat enrichment as primary bottlenecks limiting SOAR ROI. CyberFluxAI addresses these bottlenecks by automating incident enrichment via SecureBERT 2.0 RAG and generating structured, policy-checked containment actions with explicit rollback commands.'
        ),
        (
            'Kinyua and Awuah [47] surveyed "AI/ML in Security Orchestration, Automation and Response: Future Research Directions," analyzing how supervised intrusion detection, NLP threat intelligence extraction, and intelligent playbook recommendation can elevate legacy static SOAR engines. Crucially, the authors emphasized that trustworthy AI-driven orchestration must retain human-in-the-loop oversight over high-impact containment actions—a foundational design requirement enforced throughout CyberFluxAI’s PolicyEngine and Streamlit HITL console.'
        ),
        (
            'Barnum [48] authored "Standardizing Cyber Threat Intelligence Information with the Structured Threat Information Expression (STIX)," establishing a machine-readable representation uniting observables, indicators, adversary tactics, and courses of action for automated threat sharing. Although CyberFluxAI stores internal records in lightweight Pydantic schemas and JSON knowledge chunks for workstation speed, its explicit separation of IOCEntity, RAGChunk, and RecommendedAction mirrors STIX’s structured threat modeling principles.'
        ),
        (
            'Mosqueira-Rey et al. [49] published "Human-in-the-Loop Machine Learning: A State of the Art," categorizing interactive machine learning, active learning, and human-supervised decision architectures across high-stakes domains including healthcare, defense, and cybersecurity. Their framework clarifies why fully autonomous execution should be restricted to reversible low-risk tasks while high-impact interventions require transparent explanations and explicit human authorization—principles operationalized directly in CyberFluxAI’s AUTO_APPROVED versus PENDING_APPROVAL policy tiers.'
        ),
        (
            'Liu et al. [50] introduced "RoBERTa: A Robustly Optimized BERT Pretraining Approach," demonstrating that removing Next Sentence Prediction, training with dynamic token masking over larger mini-batches, and scaling pretraining corpora markedly improved bidirectional encoder representations across GLUE, RACE, and SQuAD. RoBERTa established the architectural base later adapted into Aghaei et al.’s original SecureBERT [10] before evolving into ModernBERT-based SecureBERT 2.0 [11].'
        ),
        (
            'He et al. [51] proposed "DeBERTa: Decoding-enhanced BERT with Disentangled Attention," separating token content embeddings from relative positional embeddings across attention weight matrices and incorporating an enhanced mask decoder. Evaluated on SuperGLUE and passage ranking tasks, disentangled attention captured fine-grained syntactic and semantic relationships—informing modern cross-encoder reranking architectures.'
        ),
        (
            'Hu et al. [52] introduced "LoRA: Low-Rank Adaptation of Large Language Models," and Dettmers et al. [53] proposed "QLoRA: Efficient Finetuning of Quantized LLMs," proving that injecting trainable low-rank matrix decompositions atop frozen 4-bit NormalFloat quantized weights reduces GPU memory footprints dramatically without sacrificing downstream task accuracy—enabling compact 7B–8B security models to run on modest hardware.'
        ),
        (
            'Jiang et al. [54] released "Mistral 7B," combining Grouped-Query Attention (GQA) for faster autoregressive decoding with Sliding Window Attention for extended context efficiency. Outperforming significantly larger 13B models across reasoning and coding benchmarks, Mistral 7B provided the lightweight foundation for open-source cybersecurity fine-tunes such as segolilylabs/Lily-Cybersecurity-7B-v0.2 integrated as CyberFluxAI’s low-VRAM fallback option.'
        ),
        (
            'Roesch [55] created "Snort - Lightweight Intrusion Detection for Networks," engineering an open-source signature-driven packet sniffer and intrusion rule engine utilizing libpcap capture, protocol preprocessors, and pattern-matching payloads. Widely deployed across enterprise network perimeters, Snort demonstrated real-time signature alerting at modest memory footprints. However, signature engines require continuous manual rule authoring for emerging zero-days and are readily bypassed by encrypted C2 channels and polymorphic payload obfuscation unless paired with behavioral ML and GenAI analysis.'
        ),
        (
            'Paxson [56] engineered "Bro: A System for Detecting Network Intruders in Real-Time" (subsequently renamed Zeek), pioneering passive semantic network monitoring coupled with a domain-specific policy scripting language. Unlike pure pattern matchers, Zeek reconstructs transport sessions, parses application-layer protocols (HTTP, DNS, SSL, SSH), and emits structured connection logs that later enabled datasets such as UNSW-NB15 [1]. While Zeek provides rich telemetry streams, correlating its outputs against MITRE playbooks traditionally demanded manual analyst triage.'
        ),
        (
            'Bhuyan, Bhattacharyya, and Kalita [57] published "Network Anomaly Detection: Methods, Systems and Tools," presenting a comprehensive IEEE survey categorizing statistical, classification-based, clustering, soft-computing, and information-theoretic intrusion detectors alongside benchmark datasets and evasion challenges. The authors highlighted persistent false-alarm instability under shifting background traffic and lack of interpretable root-cause attribution—limitations explicitly targeted by CyberFluxAI’s threshold calibration and baseline-marginal XAI.'
        ),
        (
            'Ferrag et al. [58] authored "Deep Learning for Cyber Security Intrusion Detection: Approaches, Datasets, and Comparative Study," evaluating RNNs, CNNs, Deep Autoencoders, and Restricted Boltzmann Machines across thirty-five intrusion datasets including UNSW-NB15, CIC-IDS2017, and Bot-IoT. Their empirical benchmarks underscored strong detection performance on clean datasets alongside high computational overhead and opaque feature reasoning compared with tree ensembles plus XAI.'
        ),
        (
            'Extending their intrusion taxonomy into foundation models, Ferrag et al. [59] surveyed "Generative AI and Large Language Models for Cyber Security: All Insights You Need," reviewing LLM architectures across threat intelligence, vulnerability detection, automated SOC copilot workflows, and cyber defense datasets. The survey emphasized hallucination risks, data privacy constraints, and the critical necessity of RAG grounding and human-in-the-loop governance.'
        ),
        (
            'Mirsky et al. [60] introduced "Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection," designing an unsupervised plug-and-play NIDS (KitNET) utilizing incremental damped statistics mapped to an ensemble of lightweight autoencoders executable on edge routers. While Kitsune achieved impressive online anomaly detection throughput, reconstruction-error scores alone lack multi-class attack categorization, extracted IOCs, and NIST-aligned remediation recommendations.'
        ),
        (
            'Fawcett [61], in "An Introduction to ROC Analysis," formalized Receiver Operating Characteristic curves, Area Under the Curve (AUC) ranking semantics, and class-skew invariance for binary classifier evaluation. Fawcett proved that accuracy alone misleads under imbalanced threat distributions and established ROC-AUC alongside Precision-Recall curves as rigorous comparative criteria—guiding CyberFluxAI’s evaluation across 35,069 UNSW-NB15 test flows.'
        ),
        (
            'Pedregosa et al. [62] introduced "Scikit-learn: Machine Learning in Python," standardizing consistent estimator-transformer APIs, cross-validation splits, ordinal encoders, and multi-core Random Forest implementations across scientific computing. Scikit-learn underpins CyberFluxAI’s UNSW-NB15 training pipeline, TF-IDF offline RAG fallback, and comparative baseline evaluations.'
        ),
        (
            'Paszke et al. [63] presented "PyTorch: An Imperative Style, High-Performance Deep Learning Library," establishing dynamic computation graphs, zero-copy NumPy tensor interoperability, and hardware-accelerated neural execution. PyTorch serves as the underlying tensor engine powering Hugging Face Transformers and Sentence-Transformers inside CyberFluxAI.'
        ),
        (
            'Wolf et al. [64] published "Transformers: State-of-the-Art Natural Language Processing," introducing the open-source Hugging Face Transformers library providing standardized model cards, tokenizers, and inference pipelines. Together with Hugging Face Hub checkpoints, Transformers enables seamless integration of SecureBERT 2.0 and Foundation-Sec-8B within CyberFluxAI.'
        ),
    ]

    for rev in reviews:
        add_para(doc, rev)

    add_h1(doc, "2.2 Machine Learning, Transformer & RAG Paradigms in Incident Response")

    add_h2(doc, "2.2.1 Classical Signature and Flow Anomaly Detectors")
    add_para(
        doc,
        "Early enterprise intrusion detection rested primarily upon deterministic signature engines such as Snort [55] and programmable network monitors such as Zeek [56], later standardized across SIEM platforms via vendor-neutral Sigma YAML detection rules. Signature matching delivers near-zero false alarms on explicitly documented exploit strings and fast line-rate inspection; however, minor payload obfuscation, encrypted C2 tunnels, and zero-day vulnerabilities evade rigid rule definitions while imposing heavy rule-maintenance burdens on SOC teams. In high-volume enterprise environments, static threshold correlation rules frequently trigger thousands of redundant point alerts whenever port scanners or misconfigured services generate repetitive connection attempts, directly fueling the alarm fatigue documented in SOC qualitative studies [45]."
    )
    add_para(
        doc,
        "To overcome signature brittleness, researchers shifted toward supervised and unsupervised machine learning classifiers operating on tabular flow features extracted from UNSW-NB15 [1], CIC-IDS2017 [4], NSL-KDD [19], and Bot-IoT [20]. Ensemble decision-tree models—including Random Forests [2], XGBoost [21], and LightGBM [22]—demonstrated strong capability in modeling non-linear interactions across packet rates, byte asymmetries, TTL headers, and sliding connection-state counters, while unsupervised methods such as Isolation Forest [23] and Kitsune [60] identified novel outliers without labeled signatures. Evaluation frameworks formalized by Fawcett [61] emphasized that Accuracy alone misleads on imbalanced traffic, establishing ROC-AUC, Precision-Recall curves, and Equal Error Rate as indispensable benchmarks. Yet tabular ML models act as numerical black boxes unless augmented with feature-attribution explainability [17], [18], and they cannot correlate textual logs, parse CVEs, or retrieve NIST containment playbooks."
    )
    add_para(
        doc,
        "Furthermore, tabular intrusion classifiers face three practical deployment hurdles inside modern SOCs: (1) schema mismatch across heterogeneous NetFlow exporters and host-based logging agents, requiring defensive normalization and unknown-category encoding; (2) asymmetric misclassification cost, where missing a single backdoor or exploit session carries severe organizational impact compared to reviewing a false alarm; and (3) multi-process thread contention when scikit-learn or joblib parallel workers compete with Transformer inference threads on CPU-only analyst workstations."
    )

    add_h2(doc, "2.2.2 Deep Sequence and Transformer Log Analyzers")
    add_para(
        doc,
        "Complementary research addressed unstructured host, authentication, and application logs through automated template parsers such as Drain [27] and LogPAI benchmarks [28] coupled with deep sequence anomaly detectors including DeepLog [25] and LogBERT [26]. While sequence-key models identify anomalous execution orderings across system logs such as BGL [29], they depend on stable log-template extraction and do not extract named threat indicators or link logs to external vulnerability knowledge. When attackers inject novel payload strings—such as obfuscated JNDI lookup expressions or living-off-the-land curl pipelines—template parsers often fragment unseen parameters into wildcard tokens, discarding valuable forensic clues."
    )
    add_para(
        doc,
        "Following the introduction of Transformers [7], BERT [8], RoBERTa [50], DeBERTa [51], and long-context ModernBERT [9], domain-adapted cybersecurity encoders progressed from CyBERT [24] and SecureBERT [10] to SecureBERT 2.0 [11]. By pretraining ModernBERT encoders across more than 13 billion cybersecurity text tokens and 53 million source code tokens using Rotary Positional Embeddings (RoPE) and alternating attention, SecureBERT 2.0 preserves domain tokenization around CVE identifiers, vulnerability descriptions, malware names, and system artifacts—achieving 0.945 F1-score on cybersecurity NER and enabling compact CPU-friendly extraction of structured IOCs directly from raw SOC telemetry. In addition, SecureBERT 2.0's compact 0.1B-parameter architecture allows CyberFluxAI to run NER, bi-encoder retrieval, and cross-encoder reranking locally inside 24 GB unified workstation memory without discrete server GPUs."
    )
    add_para(
        doc,
        "Nevertheless, deploying Transformer encoders on live security logs introduces practical engineering nuances that motivate hybrid pattern fusion. First, raw SIEM records frequently contain hexadecimal file hashes, IPv4/port tuples, and obfuscated URI schemes whose exact boundaries must be extracted with 100% syntactic fidelity. Second, corporate Windows workstations running Application Control policies may restrict native PyTorch shared libraries, causing pure-Transformer pipelines to fail at startup unless paired with deterministic regex/signature extractors and pure-Python Hugging Face InferenceClient endpoints. CyberFluxAI's HFSecurityExtractor addresses both constraints simultaneously, merging neural SecureBERT 2.0 spans with high-precision regex capture and graceful offline failover."
    )

    add_h2(doc, "2.2.3 Retrieval-Augmented Generation and Faithfulness Verification")
    add_para(
        doc,
        "Although generative Large Language Models produce fluent natural-language incident narratives, empirical studies including Bang et al. [3], TruthfulQA [36], and hallucination surveys [38] demonstrate that ungrounded parametric generation fabricates unverified facts in specialized technical domains. In cybersecurity incident response, parametric memory rapidly becomes stale as newly disclosed CVEs enter CISA's Known Exploited Vulnerabilities (KEV) catalog and threat actors adopt updated MITRE ATT&CK sub-techniques [5]."
    )
    add_para(
        doc,
        "Retrieval-Augmented Generation [12] resolves knowledge staleness and reduces hallucination by conditioning generation on authoritative external document stores indexed via dense bi-encoders such as DPR [30], Sentence-BERT [31], and BGE [13], further refined through pairwise cross-encoder reranking [32] and hybrid lexical baselines [33]. Crucially, evaluation frameworks such as Self-RAG [34], RAGAS [35], and FActScore [37] underscore that production RAG pipelines cannot assume LLMs will faithfully cite retrieved passages automatically: every generated claim must be verified programmatically against retrieved document identifiers and raw input evidence. In CyberFluxAI, two-stage retrieval compresses candidate evaluation to top-15 dense matches followed by top-5 cross-encoder reranking, ensuring high context precision while keeping CPU latency minimal."
    )
    add_para(
        doc,
        "Moreover, hybrid fallback resilience represents a crucial yet frequently neglected aspect of cybersecurity RAG engineering. When an enterprise SOC workstation operates inside an air-gapped enclave or encounters endpoint DLL policies blocking local PyTorch binaries, purely neural RAG systems crash completely. By pairing SecureBERT 2.0 dense retrieval and cross-encoder reranking with an automatic scikit-learn TF-IDF bigram vectorizer plus normalized token-overlap scorer—and pure-Python InferenceClient cloud embeddings when HF_TOKEN is present—CyberFluxAI guarantees continuous knowledge grounding across every deployment environment."
    )

    add_h2(doc, "2.2.4 Domain-Adapted Security LLMs, XAI, and Governed SOAR")
    add_para(
        doc,
        "Domain-adapted cybersecurity LLMs such as Foundation-Sec-8B [14] built atop Llama 3 [15] demonstrate substantial reasoning improvements on CTI-Bench [16] and SecQA [41] compared to general-purpose models, while compact 7B architectures such as Mistral 7B [54] and PEFT techniques such as LoRA [52] and QLoRA [53] reduce deployment overhead. Meanwhile, autonomous offensive agents such as PentestGPT [43] and AutoAttacker [44] and safety audits like CyberSecEval [42] highlight both the accelerating speed of cyber threats and the dual-use risks of unconstrained automation. Qualitative SOC analyst studies [45] and SOAR surveys [46], [47] emphasize that human analysts reject opaque automation unless recommendations include interpretable Chain-of-Thought traces [39], SHAP/LIME-inspired feature attributions [17], [18], deterministic policy guardrails, Human-in-the-Loop validation [49], and immutable audit logs. Table 2.1 synthesizes these paradigm trade-offs relative to CyberFluxAI."
    )
    add_para(
        doc,
        "Critically, comparing Foundation-Sec-8B against general-purpose open-weight models underscores why domain specialization matters for incident response. On CTI-Bench root-cause mapping (CTI-RCM), Foundation-Sec-8B-Reasoning improves accuracy by more than +22 percentage points over base Llama-3.1-8B (~0.753 vs. 0.531), while Foundation-Sec-8B-Instruct achieves ~0.811 instruction-following accuracy on IF-Eval—enabling reliable JSON schema output for structured IncidentReport generation. Pairing this domain reasoning capability with SHAP-inspired baseline-marginal feature attributions, deterministic YAML policy gates, and SHA-256 hash-chained SQLite logging bridges the final trust gap preventing AI adoption in regulated enterprise SOCs."
    )

    from scripts.thesis.doc_helpers import add_styled_table
    add_styled_table(
        doc,
        "Table 2.1: Comparative Synthesis of Reviewed Incident Detection, Transformer, RAG, and Governance Paradigms",
        ["Paradigm / Representative Works", "Primary Capability", "Key Strength", "Critical Limitation Addressed by CyberFluxAI"],
        [
            ["Signature & Rule Engines (Snort [55], Zeek [56], Sigma)", "Deterministic regex/YAML packet & log matching", "Near-zero false positives on known signatures", "Evaded by obfuscation & zero-days; no XAI or narrative triage"],
            ["Tabular ML Flow Classifiers (RF [2], XGBoost [21], LightGBM [22])", "Supervised classification on UNSW-NB15 [1] & CIC-IDS2017 [4]", "High recall & ROC-AUC on numeric flow telemetry", "Black-box outputs without SHAP/marginal XAI or RAG playbooks"],
            ["Unsupervised Anomaly Models (Isolation Forest [23], Kitsune [60])", "Outlier scoring on unlabeled traffic", "Detects novel deviations without labels", "Lacks attack categorization, MITRE mapping, & remediation"],
            ["Sequence Log Models (Drain [27], DeepLog [25], LogBERT [26])", "Template parsing & next-log-key prediction", "Captures sequential workflow anomalies", "No IOC extraction, CVE grounding, or HITL SOAR actions"],
            ["Domain Security Encoders (CyBERT [24], SecureBERT [10], SecureBERT 2.0 [11])", "Cybersecurity NER, embeddings, & reranking", "High F1 (0.945) on IOCs & domain IR", "Does not classify tabular flows or execute policy-gated SOAR"],
            ["RAG & Security LLMs (RAG [12], BGE [13], Foundation-Sec-8B [14])", "Retrieval-conditioned threat reasoning", "Synthesizes readable incident summaries", "Risk of hallucinated IDs & unsafe actions without verifier/policy"],
            ["XAI & HITL Governance (SHAP [17], LIME [18], RAGAS [35], HITL [49])", "Feature attribution, faithfulness, human sign-off", "Builds analyst trust & accountability", "Requires end-to-end integration into unified SOC pipeline"],
        ],
    )

    add_h2(doc, "2.2.5 Comparative Evaluation of Benchmark Datasets and Operational Telemetry")
    add_para(
        doc,
        "A critical observation emerging from the sixty-four reviewed studies is the persistent divide between tabular network intrusion benchmarks and unstructured host/application log corpora. Classic network datasets—beginning with KDD Cup 99 and NSL-KDD [19], advancing through UNSW-NB15 [1], CIC-IDS2017 [4], and Bot-IoT [20]—provide meticulously labeled packet-flow statistics derived via Argus, Bro/Zeek [56], or CICFlowMeter. These corpora enable rigorous supervised training and ROC-AUC comparison [61] across volumetric DoS floods, port scanning, fuzzers, and backdoors. However, tabular NetFlow benchmarks strip away application-layer payload strings, shell commands, user authentication contexts, and CVE advisories, leaving flow classifiers blind to semantic attack context."
    )
    add_para(
        doc,
        "Examining these intrusion datasets chronologically reveals steady methodological maturation alongside persistent structural trade-offs. KDD Cup 99 and NSL-KDD [19] captured 41 legacy DARPA simulation attributes lacking modern TLS/HTTPS traffic, cloud microservices, or contemporary web exploits. UNSW-NB15 [1] resolved duplicate-record bias while introducing nine realistic attack families across 49 Argus/Zeek flow, content, and connection-tracking dimensions, making it exceptionally well-suited for evaluating multi-class and binary tree ensembles. CIC-IDS2017 [4] expanded capture duration across five enterprise workdays with HTTP/SSH/FTP workloads, while Bot-IoT [20] targeted smart-home IoT botnets. Across all four benchmarks, empirical evaluations consistently confirm that ensemble tree learners generalize more stably than unregularized neural classifiers under skewed feature scales, yet none of these datasets include multi-stage MITRE ATT&CK playbook annotations or human-in-the-loop response validation."
    )
    add_para(
        doc,
        "Conversely, system log anomaly corpora such as BGL [29], HDFS, and LogPAI [28] capture rich textual error messages and operational sequences suitable for Drain template parsing [27], DeepLog [25], and LogBERT [26], yet they lack contemporary cyberattack kill chains spanning network reconnaissance, web application exploitation, and C2 exfiltration. Meanwhile, threat-intelligence NLP benchmarks such as CTI-Bench [16] and SecQA [41] evaluate domain reasoning over vulnerability reports and MITRE ATT&CK matrices [5] in isolation from live packet flows. Consequently, operational SOC pipelines encounter multi-modal telemetry in production that spans both domains simultaneously. CyberFluxAI directly resolves this benchmark fragmentation by uniting UNSW-NB15 real flow evaluation (175,341 flows across 10 classes) with multi-stage enterprise auth/EDR/WAF telemetry and MITRE/NIST RAG evaluation in a single unified architecture."
    )

    add_h2(doc, "2.2.6 Synthesis of Open Research Gaps Addressed by CyberFluxAI")
    add_para(
        doc,
        "Synthesizing insights across intrusion detection, cybersecurity Transformers, Retrieval-Augmented Generation, and SOAR governance reveals five interconnected research gaps in prior art: (1) Lack of Dual-Mode Flow and Log Integration, where existing prototypes analyze either numeric NetFlow tables or unstructured syslog text exclusively; (2) Missing Fast Local XAI Attribution, where tree ensembles emit opaque threat probabilities without per-event feature drivers capable of explaining alerts to Tier-1 analysts in milliseconds; (3) Unverified LLM Reasoning, where general-purpose or even domain-adapted LLMs lack programmatic post-hoc citation checks verifying every claimed log ID, chunk ID, IOC, and feature driver against runtime evidence; (4) Absence of Policy-Enforced Governance, where automated SOAR suggestions lack declarative CIDR/host/user guardrails, Human-in-the-Loop approval gates, and tamper-evident cryptographic audit logs; and (5) Hardware & Environment Fragility, where heavy GPU-dependent pipelines fail on CPU-only analyst workstations or under corporate Windows Application Control restrictions. Each of these five gaps directly motivates a core architectural module of CyberFluxAI."
    )
    add_para(
        doc,
        "In addition to these architectural gaps, the reviewed literature highlights a critical methodological gap in evaluation rigor: many prior cybersecurity AI papers report aggregate F1-scores on clean, unperturbed test sets without examining confusion matrix error trade-offs, confidence intervals on AUC estimates, sensitivity to dropped telemetry columns, or resilience against coarse metric quantization. By incorporating Hanley-McNeil confidence interval estimation, missing-feature dropout stress tests (up to 40% feature loss), additive Gaussian sensor noise evaluations, byte/rate quantization checks, threshold calibration sweeps, and deterministic citation faithfulness auditing, this thesis establishes a substantially higher empirical standard for GenAI-assisted incident response systems."
    )
    add_para(
        doc,
        "Finally, from a software engineering perspective, open-source reproducibility across heterogeneous academic and practitioner workstations requires graceful fallback design. Whereas research prototypes frequently hard-code CUDA GPU assumptions or fail silently when offline or behind corporate proxies, CyberFluxAI leverages cache-first Hugging Face loading, single-threaded Random Forest inference to eliminate thread contention, pure-Python InferenceClient cloud routing when HF_TOKEN is available, local quantized Ollama support, and deterministic TF-IDF/grounded synthesis fallbacks—ensuring reproducible verification across both connected and air-gapped environments."
    )

    add_h2(doc, "2.2.7 Evolution from Rule-Based SIEM to Explainable GenAI SOC Copilots")
    add_para(
        doc,
        "Tracing the historical progression of Security Operations Center tooling across three decades reveals a steady shift from brittle syntactic matching toward semantic, AI-assisted decision support. First-generation intrusion detection in the late 1990s centered on packet-inspection engines such as Snort [55] and stateful analyzers such as Zeek [56], forcing security engineers to translate emerging exploits manually into regular-expression rules. Second-generation SIEM platforms during the 2000s and 2010s centralized heterogeneous firewall, OS, and application logs into searchable indices governed by correlation queries and Sigma rules, yet left Tier-1 analysts buried beneath millions of daily events and repetitive false alarms [45]. Third-generation SOAR platforms introduced automated containment playbooks [46], [47], but static if-then workflows struggled to generalize when novel attack chains crossed multiple protocols or obfuscated payload syntax."
    )
    add_para(
        doc,
        "The emergence of ensemble tabular machine learning [2], [21], [22], domain-adapted bidirectional encoders [10], [11], Retrieval-Augmented Generation [12], and cybersecurity-specialized LLMs [14] enables a fourth-generation paradigm: the explainable GenAI SOC copilot. Rather than discarding deterministic controls or relying on opaque black-box classifiers, fourth-generation platforms combine high-recall statistical flow detectors with SHAP-inspired feature attributions [17], dense semantic playbook retrieval over MITRE ATT&CK [5] and NIST SP 800-61 [6], programmatic faithfulness verification [35], [37], and Human-in-the-Loop policy governance [49]. CyberFluxAI embodies this fourth-generation architectural synthesis while ensuring practical execution on standard CPU workstations."
    )

    add_h2(doc, "2.2.8 Hardware Deployment, Latency, and Governance Considerations in Literature")
    add_para(
        doc,
        "A practical insight highlighted across applied ML and SOAR literature is that laboratory accuracy alone does not guarantee real-world SOC adoption. Enterprise analyst workstations and regional security enclaves frequently operate without discrete NVIDIA A100/H100 server GPUs, relying instead on multi-core CPUs with 16–32 GB unified memory (such as Intel Core Ultra 5 processors) and enforcing strict operating-system Application Control policies over native DLLs. Heavy multi-billion-parameter pipelines that require 32-bit GPU VRAM or trigger repeated multi-gigabyte model downloads on startup are operationally unusable in such environments. Similarly, regulatory compliance and incident forensics mandate non-repudiable audit trails documenting exactly which telemetry records, model scores, retrieved playbooks, and human approvals authorized a firewall block or host isolation. CyberFluxAI incorporates these deployment and governance lessons natively through cache-first loading, single-threaded inference routing, pure-Python Hugging Face Inference API support, YAML policy guardrails, and SHA-256 hash-chained SQLite logging."
    )

    add_h1(doc, "2.3 Objectives")
    add_para(doc, "In pursuit of bridging the operational and methodological gaps identified across the reviewed literature, the following specific research objectives have been formulated for this thesis:")
    add_bullet(doc, "Construct a unified multi-format LogNormalizer and 30-minute sliding-window EventCorrelator capable of ingesting UNSW-NB15 NetFlow CSVs alongside heterogeneous JSON, auth, EDR, WAF, and raw syslog telemetry.", bold_prefix="Unified Multi-Format Ingestion and Correlation: ")
    add_bullet(doc, "Train and empirically validate a dual-mode Random Forest classifier across 175,341 real UNSW-NB15 flows (80/20 stratified split) and behavioral host telemetry, prioritizing high attack recall and minimal false-negative escape rates.", bold_prefix="Dual-Mode High-Recall Threat Detection: ")
    add_bullet(doc, "Implement vectorized baseline-marginal feature attribution (XAI) for every flagged flow and log event, exposing the exact positive and negative feature drivers relative to normal traffic baselines.", bold_prefix="Interpretable Baseline-Marginal XAI: ")
    add_bullet(doc, "Integrate cisco-ai/SecureBERT2.0-NER complemented by high-precision structural regex extractors to identify CVEs, IPv4 addresses, malicious URLs, file hashes, and malware signatures.", bold_prefix="Domain-Adapted Cybersecurity IOC Extraction: ")
    add_bullet(doc, "Design a two-stage cybersecurity RAG pipeline pairing SecureBERT 2.0 bi-encoder retrieval (top-15) with cross-encoder reranking (top-5) over MITRE ATT&CK, NIST SP 800-61, CISA KEV, and Sigma playbooks.", bold_prefix="Two-Stage Cybersecurity RAG Retrieval: ")
    add_bullet(doc, "Develop a multi-backend IncidentReasoningEngine supporting Foundation-Sec-8B-Instruct, local quantized Ollama endpoints, and a deterministic Grounded Evidence Synthesizer, guarded by programmatic citation faithfulness verification.", bold_prefix="Evidence-Grounded GenAI Reasoning and Verification: ")
    add_bullet(doc, "Enforce declarative YAML policy controls, Human-in-the-Loop analyst approval, safe simulated SOAR execution, and tamper-evident SHA-256 hash-chained SQLite audit logging.", bold_prefix="Policy-Gated HITL Governance and Immutable Auditing: ")
    add_bullet(doc, "Deploy an interactive Streamlit SOC dashboard and FastAPI REST service optimized for CPU/24 GB RAM workstations, validated via comparative baselines, Hanley-McNeil error propagation, and telemetry degradation stress tests.", bold_prefix="Workstation Deployment and Empirical Benchmarking: ")

    add_h1(doc, "2.4 Summary")
    add_para(
        doc,
        "In this chapter, an extensive literature survey spanning sixty-four foundational and contemporary works across network intrusion detection, log parsing, domain-adapted cybersecurity Transformers, Retrieval-Augmented Generation, security-tuned Large Language Models, Explainable AI, and SOAR governance was presented. Across intrusion datasets from KDD99 and NSL-KDD to UNSW-NB15, CIC-IDS2017, and Bot-IoT, ensemble decision trees consistently deliver strong tabular discrimination but lack semantic context and explainability. Across NLP and GenAI research from BERT and ModernBERT to SecureBERT 2.0 and Foundation-Sec-8B, domain pretraining markedly boosts cybersecurity entity extraction and threat comprehension, yet ungrounded generation remains vulnerable to factual hallucination without two-stage RAG and citation verification."
    )
    add_para(
        doc,
        "Equally critical, qualitative investigations of practicing SOC analysts confirm that automated incident response systems fail in production when they emit unexplained alerts, execute unverified actions against critical internal assets, or lack auditable accountability chains. Examining signature engines (Snort, Zeek, Sigma), deep sequence log detectors (Drain, DeepLog, LogBERT), dense retrieval pipelines (DPR, SBERT, BGE, cross-encoder rerankers), and faithfulness frameworks (Self-RAG, RAGAS, FActScore) demonstrates that no single isolated model satisfies the operational demands of rapid, explainable, and policy-governed incident response. These findings establish the clear scientific rationale for CyberFluxAI’s integrated dual-stream design—uniting Random Forest telemetry detection and baseline-marginal XAI with SecureBERT 2.0 NER/RAG, Foundation-Sec-8B reasoning, citation verification, policy guardrails, HITL approval, and SHA-256 auditing. Chapter 3 presents the formal mathematical model of this architecture."
    )

    add_h1(doc, "2.5 Organisation of the Thesis")
    add_para(
        doc,
        "This thesis is organized systematically into six chapters followed by complete bibliographic references and two technical appendices, progressing logically from operational motivation and literature synthesis to mathematical modeling, software implementation, empirical validation, and future research directions:"
    )
    add_para(
        doc,
        "Chapter 1: Introduction introduces the modern cybersecurity incident response landscape, characterizes four primary attack vector categories across credential access, CVE exploitation, C2 post-exploitation, and NetFlow intrusions, contrasts four defensive paradigms, outlines CyberFluxAI’s dual-stream architecture and Python/Hugging Face stack, and defines research aims and delimitations."
    )
    add_para(
        doc,
        "Chapter 2: Literature Survey critically evaluates sixty-four peer-reviewed papers and technical frameworks spanning intrusion benchmarks, ensemble ML, log sequence analysis, cybersecurity Transformers, RAG retrieval and faithfulness auditing, security LLMs, XAI, and governed SOAR workflows, culminating in explicit research objectives and open gap synthesis."
    )
    add_para(
        doc,
        "Chapter 3: Mathematical Model of the System formalizes CyberFluxAI across ten numbered equations covering feature projection, Random Forest scoring, baseline-marginal XAI attributions, multi-stage temporal correlation, SecureBERT 2.0 token classification, two-stage RAG ranking, citation faithfulness verification, threshold calibration, policy gating, and SHA-256 hash-chain auditing."
    )
    add_para(
        doc,
        "Chapter 4: Proposed Methodology and Implementation details UNSW-NB15 and multi-stage telemetry preprocessing, architectural justifications, hyperparameter interactions, OFAT parametric sensitivity analysis, comparison against conventional unimodal SOC pipelines, Pydantic schemas, REST endpoints, and the Streamlit workstation implementation."
    )
    add_para(
        doc,
        "Chapter 5: Results and Discussion reports experimental outcomes on 35,069 unseen UNSW-NB15 test flows, 10-class per-category performance, diagnostic confusion matrix analysis, ROC and Precision-Recall trajectories, telemetry degradation stress tests, comparative benchmarking against Decision Tree, Logistic Regression, and Gaussian Naive Bayes, and RAG/citation verification results."
    )
    add_para(
        doc,
        "Chapter 6: Conclusions and Future Scope synthesizes key scientific contributions, prototype limitations, and eight technical future directions covering STIX/TAXII threat feeds, cross-dataset generalization, quantized Intel Arc/OpenVINO deployment, adversarial hardening, live cyber-range execution, attack-graph correlation, cryptographic provenance, and federated SOC collaboration."
    )
