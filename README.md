# CyberFluxAI

**CyberFluxAI: A GenAI-Powered System for Rapid and Explainable Cybersecurity Incident Response**

## Architecture
1. **Log Ingestion & Correlation (`cyberflux/ingestion/`)**: Normalizes Auth, EDR, IDS/Zeek, WAF, UNSW-NB15 NetFlow, and raw syslog events into `SecurityEvent` records and consolidates multi-stage attacks into `IncidentBundle` objects.
2. **ML + NLP Threat Detection (`cyberflux/detection/`)**:
   - `MLThreatDetector`: Dual-mode RandomForest classifier (120-tree UNSW-NB15 flow model + 160-tree behavioral host telemetry model) with vectorized baseline-marginal feature attribution (XAI).
   - `HFSecurityExtractor`: Extracts CVEs, IPv4 addresses, URLs, file hashes, and malware signatures using `cisco-ai/SecureBERT2.0-NER` paired with deterministic regex patterns.
3. **Cybersecurity RAG (`cyberflux/rag/`)**: Two-stage retrieval over MITRE ATT&CK, NIST SP 800-61, CISA KEV/CVE, and Sigma rules using `cisco-ai/SecureBERT2.0-biencoder` (or `BAAI/bge-large-en-v1.5`) + `cisco-ai/SecureBERT2.0-cross_encoder` (with offline TF-IDF/Jaccard fallback).
4. **Incident Reasoning & Verification (`cyberflux/reasoning/`)**: Supports `fdtn-ai/Foundation-Sec-8B-Instruct` / `Foundation-Sec-8B-Reasoning` (via `HF_TOKEN` Inference API or local Ollama `CYBERFLUX_OLLAMA_MODEL`) plus a deterministic Grounded Evidence Synthesizer fallback, guarded by programmatic citation faithfulness checks.
5. **Governance & Audit (`cyberflux/governance/`)**: YAML policy guardrails (`data/policies.yaml`), Human-in-the-Loop (HITL) approval workflow, safe simulated SOAR execution, and SHA-256 hash-chained SQLite audit logging.

---

## Run with Docker (Recommended for Any Environment)

### 1. Build the Image
Standard lightweight CPU build (runs offline ML/XAI/TF-IDF RAG, Cloud Reasoning API, or Host Ollama out-of-the-box):
```bash
docker build -t cyberfluxai:latest .
```

Optional build with local CPU PyTorch & Transformer encoders bundled inside the image:
```bash
docker build --build-arg INSTALL_LOCAL_NLP=true -t cyberfluxai:latest .
```

### 2. Run the Interactive SOC Dashboard (Streamlit)
```bash
docker run -d --name cyberfluxai-ui -p 8501:8501 cyberfluxai:latest
```
Open **`http://localhost:8501`** in your browser.

### 3. Run the REST API Server (FastAPI)
```bash
docker run -d --name cyberfluxai-api -p 8000:8000 cyberfluxai:latest uvicorn api.main:app --host 0.0.0.0 --port 8000
```
Open **`http://localhost:8000/docs`** (or check health at `http://localhost:8000/health`).

### 4. Run Tests Inside the Container
```bash
docker run --rm cyberfluxai:latest python -m pytest tests -v
```

### 5. Run Both UI & API with Docker Compose
Create a `.env` file from `.env.example` if you want to pass optional credentials or local LLM settings:
```bash
cp .env.example .env
docker-compose up -d --build
```
- **Streamlit Dashboard:** `http://localhost:8501`
- **FastAPI REST Docs:** `http://localhost:8000/docs`
- **Stop containers:** `docker-compose down`

### 6. Optional Environment Variables (`.env.example`)
| Variable | Default | Purpose |
|---|---|---|
| `HF_TOKEN` | _(empty)_ | Enables Cloud GenAI / Inference API calls when set |
| `CYBERFLUX_OLLAMA_MODEL` | _(empty)_ | Enables local quantized Ollama model (e.g., `foundation-sec-8b-q4`) |
| `OLLAMA_HOST` | `http://host.docker.internal:11434` | Lets containers connect to an Ollama server running on your host machine |
| `INSTALL_LOCAL_NLP` | `false` | Build arg (`true`) to bundle CPU `torch`, `transformers`, and `sentence-transformers` |

To pass `HF_TOKEN` or host Ollama directly in `docker run`:
```bash
docker run -d --name cyberfluxai-ui -p 8501:8501 \
  -e HF_TOKEN="hf_your_token_here" \
  cyberfluxai:latest
```

---

## Run Locally (Without Docker)

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. (Optional) Re-train/Benchmark the UNSW-NB15 Network Flow Detector
python scripts/train_unsw.py

# 3. Run CLI Demo (offline-safe mode or --hf with cached encoders)
python scripts/run_demo.py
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
