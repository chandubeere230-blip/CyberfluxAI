"""FastAPI endpoint tests for CyberFluxAI (deadlock-free direct route & schema verification)."""

from pathlib import Path

import api.main as api_main
from cyberflux.pipeline import CyberFluxPipeline

ROOT = Path(__file__).resolve().parent.parent


def test_health_metrics_and_sample_flow(tmp_path: Path) -> None:
    api_main._pipeline = CyberFluxPipeline(
        config_path=ROOT / "config.yaml",
        enable_hf_models=False,
        audit_db_path=tmp_path / "api_audit.db",
    )

    # Verify FastAPI routes are registered
    route_paths = {r.path for r in api_main.app.routes}
    assert {"/health", "/metrics", "/analyze", "/analyze/sample", "/incidents", "/audit"} <= route_paths

    res_health = api_main.health()
    assert res_health["status"] == "ok"

    res_metrics = api_main.metrics()
    assert res_metrics["ml_detector_metrics"]["macro_f1"] >= 0.90

    body = api_main.analyze_sample()
    assert body["total_events"] == 8
    assert body["incidents_created"] == 2

    incidents = api_main.list_incidents()
    assert len(incidents) == 2

    audit_data = api_main.list_audit()
    assert audit_data["chain_valid"] is True
    assert len(audit_data["entries"]) >= 2
