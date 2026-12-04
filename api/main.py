"""FastAPI backend for CyberFluxAI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Union

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cyberflux.pipeline import CyberFluxPipeline

app = FastAPI(
    title="CyberFluxAI API",
    description="GenAI-Powered Rapid and Explainable Cybersecurity Incident Response",
    version="1.0.0",
)

_pipeline: CyberFluxPipeline | None = None


def get_pipeline() -> CyberFluxPipeline:
    global _pipeline
    if _pipeline is None:
        _pipeline = CyberFluxPipeline(config_path="config.yaml")
    return _pipeline


class AnalyzeRequest(BaseModel):
    events: List[Union[Dict[str, Any], str]]


class ReviewRequest(BaseModel):
    decision: str  # "approve" | "reject"
    analyst: str = "soc-analyst"
    comment: str = ""


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "service": "CyberFluxAI"}


@app.get("/metrics")
def metrics() -> Dict[str, Any]:
    pipe = get_pipeline()
    return {
        "ml_detector_metrics": pipe.ml_detector.get_benchmark_metrics(),
        "ner_backend": pipe.hf_extractor.backend_name,
        "rag_backend": pipe.rag_retriever.backend_name,
        "audit_chain_valid": pipe.audit_logger.verify_chain(),
    }


@app.post("/analyze")
def analyze_logs(req: AnalyzeRequest) -> Dict[str, Any]:
    pipe = get_pipeline()
    result = pipe.process_logs(req.events)
    return {
        "total_events": result["total_events"],
        "malicious_events": result["malicious_events"],
        "benign_events": result["benign_events"],
        "incidents_created": result["incidents_created"],
        "reports": [r.model_dump(mode="json") for r in result["reports"]],
    }


@app.post("/analyze/sample")
def analyze_sample() -> Dict[str, Any]:
    sample_path = Path("data/sample_logs.json")
    events = json.loads(sample_path.read_text(encoding="utf-8"))
    pipe = get_pipeline()
    result = pipe.process_logs(events)
    return {
        "total_events": result["total_events"],
        "malicious_events": result["malicious_events"],
        "benign_events": result["benign_events"],
        "incidents_created": result["incidents_created"],
        "reports": [r.model_dump(mode="json") for r in result["reports"]],
    }


@app.get("/incidents")
def list_incidents() -> List[Dict[str, Any]]:
    pipe = get_pipeline()
    return [r.model_dump(mode="json") for r in pipe.reports.values()]


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: str) -> Dict[str, Any]:
    pipe = get_pipeline()
    if incident_id not in pipe.reports:
        raise HTTPException(status_code=404, detail="Incident not found")
    return pipe.reports[incident_id].model_dump(mode="json")


@app.post("/incidents/{incident_id}/actions/{action_id}/review")
def review_action(incident_id: str, action_id: str, req: ReviewRequest) -> Dict[str, Any]:
    pipe = get_pipeline()
    try:
        updated = pipe.review_action(
            incident_id=incident_id,
            action_id=action_id,
            decision=req.decision,
            analyst=req.analyst,
            comment=req.comment,
        )
        return updated.model_dump(mode="json")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/audit")
def list_audit() -> Dict[str, Any]:
    pipe = get_pipeline()
    entries = pipe.audit_logger.list_entries()
    return {
        "chain_valid": pipe.audit_logger.verify_chain(),
        "entries": [e.model_dump(mode="json") for e in entries],
    }
