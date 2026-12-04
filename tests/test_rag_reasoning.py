"""Tests for cybersecurity RAG retrieval, reasoning, and citation verification."""

from pathlib import Path

from cyberflux.pipeline import CyberFluxPipeline
from cyberflux.rag.retriever import CyberRAGRetriever
from cyberflux.reasoning.explainability import verify_citations
from cyberflux.schemas import EvidenceCitation

ROOT = Path(__file__).resolve().parent.parent


def test_rag_retrieves_relevant_playbooks() -> None:
    retriever = CyberRAGRetriever(
        kb_path=str(ROOT / "data" / "knowledge_base.json"),
        enable_hf_models=False,
    )
    chunks = retriever.retrieve(
        "Log4j JNDI injection CVE-2021-44228 exploit in HTTP User-Agent",
        top_k_retrieve=10,
        top_k_rerank=3,
    )
    ids = [c.chunk_id for c in chunks]
    assert "CVE-2021-44228" in ids


def test_pipeline_end_to_end_citation_faithfulness(tmp_path: Path) -> None:
    import json

    pipe = CyberFluxPipeline(
        config_path=ROOT / "config.yaml",
        enable_hf_models=False,
        audit_db_path=tmp_path / "test_audit.db",
    )
    sample = json.loads((ROOT / "data" / "sample_logs.json").read_text(encoding="utf-8"))
    out = pipe.process_logs(sample)
    assert out["incidents_created"] == 2
    for rep in out["reports"]:
        assert rep.citation_faithfulness == 1.0
        assert len(rep.reasoning_trace) >= 4
        assert len(rep.recommended_actions) >= 2


def test_verify_citations_flags_hallucinated_ids(tmp_path: Path) -> None:
    import json

    pipe = CyberFluxPipeline(
        config_path=ROOT / "config.yaml",
        enable_hf_models=False,
        audit_db_path=tmp_path / "test_audit2.db",
    )
    sample = json.loads((ROOT / "data" / "sample_logs.json").read_text(encoding="utf-8"))
    events = pipe.normalizer.normalize_many(sample[:2])
    dets = []
    from cyberflux.schemas import DetectionResult

    for ev in events:
        is_mal, score, cat, conf, contribs = pipe.ml_detector.predict(ev)
        dets.append(
            DetectionResult(
                event_id=ev.event_id,
                is_malicious=is_mal,
                threat_score=score,
                predicted_category=cat,
                confidence=conf,
                feature_contributions=contribs,
            )
        )
    bundle = pipe.correlator.correlate(events, dets)[0]
    chunks = pipe.rag_retriever.retrieve("SSH brute force", top_k_retrieve=5, top_k_rerank=2)

    citations = [
        EvidenceCitation(claim="Valid log", source_type="raw_log", source_id="EVT-1001", snippet="..."),
        EvidenceCitation(claim="Fake log", source_type="raw_log", source_id="EVT-9999", snippet="..."),
    ]
    verified, faithfulness = verify_citations(citations, bundle, chunks)
    assert verified[0].verified is True
    assert verified[1].verified is False
    assert faithfulness == 0.5
