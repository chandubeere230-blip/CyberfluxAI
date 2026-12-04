"""Tests for log normalization, ML threat detection, IOC extraction, and correlation."""

import json
from pathlib import Path

from cyberflux.detection.hf_ner_classifier import HFSecurityExtractor
from cyberflux.detection.ml_detector import MLThreatDetector
from cyberflux.ingestion.correlator import EventCorrelator
from cyberflux.ingestion.normalizer import LogNormalizer
from cyberflux.schemas import DetectionResult

ROOT = Path(__file__).resolve().parent.parent


def test_normalizer_parses_sample_and_raw_lines() -> None:
    norm = LogNormalizer()
    sample = json.loads((ROOT / "data" / "sample_logs.json").read_text(encoding="utf-8"))
    events = norm.normalize_many(sample)
    assert len(events) == 8
    assert events[0].event_id == "EVT-1001"

    raw_events = norm.normalize_many(
        ["Failed password for invalid user root from 203.0.113.5 port 22 ssh2"]
    )
    assert len(raw_events) == 1
    assert raw_events[0].src_ip == "203.0.113.5"
    assert raw_events[0].status == "failed"


def test_ml_detector_and_xai_contributions() -> None:
    norm = LogNormalizer()
    sample = json.loads((ROOT / "data" / "sample_logs.json").read_text(encoding="utf-8"))
    events = norm.normalize_many(sample)

    detector = MLThreatDetector()
    metrics = detector.get_benchmark_metrics()
    assert metrics["macro_f1"] >= 0.90

    # Brute force / C2 / Log4j events should be flagged malicious, benign should not
    results = [detector.predict(ev) for ev in events]
    assert results[0][0] is True  # SSH brute force
    assert results[3][0] is True  # C2 beacon
    assert results[4][0] is True  # Log4j CVE-2021-44228
    assert results[6][0] is False  # Normal SSO login
    assert results[7][0] is False  # Routine DB query
    assert len(results[0][4]) == 10  # Feature contributions for XAI


def test_ioc_extraction_and_correlation() -> None:
    norm = LogNormalizer()
    sample = json.loads((ROOT / "data" / "sample_logs.json").read_text(encoding="utf-8"))
    events = norm.normalize_many(sample)

    detector = MLThreatDetector()
    extractor = HFSecurityExtractor(enable_hf_model=False)
    correlator = EventCorrelator()

    detections = []
    for ev in events:
        is_mal, score, cat, conf, contribs = detector.predict(ev)
        iocs = extractor.extract_iocs(ev) if is_mal else []
        detections.append(
            DetectionResult(
                event_id=ev.event_id,
                is_malicious=is_mal,
                threat_score=score,
                predicted_category=cat,
                confidence=conf,
                feature_contributions=contribs,
                extracted_iocs=iocs,
            )
        )

    bundles = correlator.correlate(events, detections)
    assert len(bundles) == 2
    hosts = {b.primary_entity for b in bundles}
    assert hosts == {"prod-web-01", "api-gateway-02"}
    cve_texts = {i.text.upper() for b in bundles for i in b.all_iocs}
    assert "CVE-2021-44228" in cve_texts


def test_unsw_nb15_real_flow_detection_and_xai() -> None:
    sample_csv = ROOT / "data" / "unsw_sample_flows.csv"
    if not sample_csv.exists():
        return
    norm = LogNormalizer()
    events = norm.from_csv_text(sample_csv.read_text(encoding="utf-8"))
    assert len(events) == 12
    assert events[0].source_type == "unsw_nb15_netflow"

    detector = MLThreatDetector()
    unsw_metrics = detector.get_unsw_metrics()
    assert unsw_metrics is not None
    assert unsw_metrics["binary_detection"]["f1"] >= 0.90

    preds = [detector.predict(ev) for ev in events]
    # First 2 rows in unsw_sample_flows.csv are Normal; remaining rows are real UNSW-NB15 attacks
    assert preds[0][0] is False
    assert any(p[0] is True and p[2].startswith("UNSW_") for p in preds[2:])
    assert len(preds[2][4]) == 10
