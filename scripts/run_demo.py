"""CLI demonstration script for CyberFluxAI."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from cyberflux.pipeline import CyberFluxPipeline


def main() -> None:
    use_hf = "--hf" in sys.argv
    pipe = CyberFluxPipeline(
        config_path=ROOT_DIR / "config.yaml",
        enable_hf_models=use_hf,
        audit_db_path=ROOT_DIR / "data" / "demo_audit.db",
    )
    sample_events = json.loads((ROOT_DIR / "data" / "sample_logs.json").read_text(encoding="utf-8"))
    out = pipe.process_logs(sample_events)

    print("=== CyberFluxAI Demo Run ===")
    print(f"Events: {out['total_events']} | Malicious: {out['malicious_events']} | Incidents: {out['incidents_created']}")
    print(f"ML Benchmark: {pipe.ml_detector.get_benchmark_metrics()}")
    print(f"NER Backend: {pipe.hf_extractor.backend_name} | RAG Backend: {pipe.rag_retriever.backend_name}")
    print()

    for rep in out["reports"]:
        print(f"--- {rep.incident_id}: {rep.title} ---")
        print(f"Severity: {rep.severity.value} ({rep.severity_score:.2f}) | Faithfulness: {rep.citation_faithfulness:.2f}")
        print(f"MITRE: {', '.join(rep.mitre_techniques)}")
        print(f"Summary: {rep.threat_description}")
        print("Top ML Drivers:", [(d.feature, d.contribution) for d in rep.top_ml_drivers[:3]])
        print("IOCs:", [(i.text, i.entity_type) for i in rep.extracted_iocs])
        print("Actions:")
        for act in rep.recommended_actions:
            print(f"  - [{act.policy_status.value}] {act.action_type} -> {act.target}")
        print()

    print(f"Audit Chain Valid: {pipe.audit_logger.verify_chain()}")


if __name__ == "__main__":
    main()
