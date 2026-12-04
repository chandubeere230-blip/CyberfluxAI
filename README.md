# CyberFluxAI

**CyberFluxAI: A GenAI-Powered System for Rapid and Explainable Cybersecurity Incident Response**

## Architecture
1. **Log Ingestion & Correlation (`cyberflux/ingestion/`)**: Normalizes Auth, EDR, IDS/Zeek, WAF, and raw syslog events into `SecurityEvent` records and consolidates multi-stage attacks into `IncidentBundle` objects.
2. **ML + Hugging Face Detection (`cyberflux/detection/`)**:
   - `MLThreatDetector`: Calibrated RandomForest telemetry classifier with per-sample baseline-marginal feature attribution (XAI).
   - `HFSecurityExtractor`: Uses `cisco-ai/SecureBERT2.0-NER` (F1 0.945 on cybersecurity NER) paired with structural IOC extractors.
3. **Cybersecurity RAG (`cyberflux/rag/`)**: Two-stage retrieval over MITRE ATT&CK, NIST SP 800-61, CISA KEV/CVE, and Sigma rules using `cisco-ai/SecureBERT2.0-biencoder` (or `BAAI/bge-large-en-v1.5`) + `cisco-ai/SecureBERT2.0-cross_encoder` (with offline TF-IDF fallback).
4. **LLM Reasoning & Explainability (`cyberflux/reasoning/`)**: Supports `fdtn-ai/Foundation-Sec-8B-Instruct` / `Foundation-Sec-8B-Reasoning` (via Hugging Face Inference API `HF_TOKEN` or local transformers) plus a deterministic Grounded Evidence Synthesizer fallback, with programmatic citation verification.
5. **Governance & Audit (`cyberflux/governance/`)**: YAML policy guardrails (`data/policies.yaml`), Human-in-the-Loop (HITL) approval workflow, safe simulated SOAR execution, and SHA-256 hash-chained SQLite audit logging.

## Quick Start

```bash
# 1. Train/Benchmark the Real UNSW-NB15 Network Flow Detector
python scripts/train_unsw.py

# 2. Run CLI Demo (offline-safe mode)
python scripts/run_demo.py

# 3. Run CLI Demo with cached Hugging Face SecureBERT 2.0 models
python scripts/run_demo.py --hf

# 4. Run Evaluation Benchmarks
python scripts/evaluate.py --hf

# 5. Run Unit & Integration Tests
python -m pytest tests -v

# 6. Launch SOC Analyst Dashboard (Streamlit)
streamlit run ui/app.py

# 7. Launch REST API (FastAPI)
uvicorn api.main:app --reload
```

To enable **Foundation-Sec-8B** via Hugging Face Inference API, set `HF_TOKEN` in your environment before running:
```powershell
$env:HF_TOKEN="hf_your_token_here"
```
