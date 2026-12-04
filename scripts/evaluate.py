"""Evaluation suite for CyberFluxAI: Detection, RAG Retrieval, and Citation Faithfulness."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from cyberflux.pipeline import CyberFluxPipeline

RAG_EVAL_QUERIES = [
    ("SSH brute force failed password followed by valid account login", "MITRE-T1110"),
    ("curl piped to bash remote payload execution and mimikatz credential dump", "MITRE-T1059"),
    ("Cobalt Strike periodic encrypted C2 beacon on port 8443 exfiltration", "MITRE-T1071"),
    ("Log4j JNDI lookup CVE-2021-44228 exploit payload in HTTP header", "CVE-2021-44228"),
    ("NIST incident containment quarantine host preserve forensics", "NIST-800-61-CONTAINMENT"),
]


def main() -> None:
    use_hf = "--hf" in sys.argv
    pipe = CyberFluxPipeline(
        config_path=ROOT_DIR / "config.yaml",
        enable_hf_models=use_hf,
        audit_db_path=ROOT_DIR / "data" / "eval_audit.db",
    )

    ml_metrics = pipe.ml_detector.get_benchmark_metrics()

    # Evaluate RAG Recall@3 & MRR@5
    rec_hits = 0
    mrr_sum = 0.0
    for query, expected_id in RAG_EVAL_QUERIES:
        hits = pipe.rag_retriever.retrieve(query, top_k_retrieve=10, top_k_rerank=5)
        ids = [h.chunk_id for h in hits]
        if expected_id in ids[:3]:
            rec_hits += 1
        if expected_id in ids:
            mrr_sum += 1.0 / (ids.index(expected_id) + 1)

    rag_recall_at_3 = round(rec_hits / len(RAG_EVAL_QUERIES), 4)
    rag_mrr_at_5 = round(mrr_sum / len(RAG_EVAL_QUERIES), 4)

    # Evaluate End-to-End Sample Scenario & Citation Faithfulness
    sample_events = json.loads((ROOT_DIR / "data" / "sample_logs.json").read_text(encoding="utf-8"))
    out = pipe.process_logs(sample_events)
    avg_faithfulness = round(
        sum(r.citation_faithfulness for r in out["reports"]) / max(1, len(out["reports"])),
        4,
    )

    unsw_csv = ROOT_DIR / "data" / "unsw_sample_flows.csv"
    unsw_e2e = None
    if unsw_csv.exists():
        unsw_events = pipe.normalizer.from_csv_text(unsw_csv.read_text(encoding="utf-8"))
        unsw_out = pipe.process_logs(unsw_events)
        unsw_e2e = {
            "total_flows": unsw_out["total_events"],
            "malicious_flows": unsw_out["malicious_events"],
            "incidents_created": unsw_out["incidents_created"],
        }

    report = {
        "hf_models_enabled": use_hf,
        "ner_backend": pipe.hf_extractor.backend_name,
        "rag_backend": pipe.rag_retriever.backend_name,
        "ml_detection": ml_metrics,
        "rag_metrics": {
            "recall_at_3": rag_recall_at_3,
            "mrr_at_5": rag_mrr_at_5,
        },
        "e2e_explainability": {
            "incidents_detected": out["incidents_created"],
            "malicious_events": out["malicious_events"],
            "avg_citation_faithfulness": avg_faithfulness,
            "audit_chain_valid": pipe.audit_logger.verify_chain(),
        },
        "e2e_unsw_sample_flows": unsw_e2e,
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
