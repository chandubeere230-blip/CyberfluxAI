"""Explainability verification: ML feature aggregation and RAG/log citation checking."""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, List, Tuple

from cyberflux.schemas import (
    EvidenceCitation,
    FeatureContribution,
    IncidentBundle,
    RAGChunk,
)


def aggregate_ml_drivers(
    bundle: IncidentBundle, top_k: int = 5
) -> List[FeatureContribution]:
    """Aggregate per-event feature contributions across all events in an incident."""
    sum_contrib: Dict[str, float] = defaultdict(float)
    max_val: Dict[str, float] = {}
    count = max(1, len(bundle.detections))

    for det in bundle.detections:
        for fc in det.feature_contributions:
            sum_contrib[fc.feature] += fc.contribution
            if fc.feature not in max_val or abs(fc.value) > abs(max_val[fc.feature]):
                max_val[fc.feature] = fc.value

    aggregated: List[FeatureContribution] = []
    for feat, total in sum_contrib.items():
        avg = round(total / count, 4)
        aggregated.append(
            FeatureContribution(
                feature=feat,
                value=round(max_val[feat], 4),
                contribution=avg,
                direction="increases_risk" if avg >= 0 else "reduces_risk",
            )
        )
    aggregated.sort(key=lambda x: abs(x.contribution), reverse=True)
    return aggregated[:top_k]


def verify_citations(
    citations: List[EvidenceCitation],
    bundle: IncidentBundle,
    rag_chunks: List[RAGChunk],
) -> Tuple[List[EvidenceCitation], float]:
    """Verify every citation refers to a real log ID, RAG chunk ID, IOC, or ML feature."""
    valid_event_ids = {ev.event_id for ev in bundle.events}
    valid_chunk_ids = {ch.chunk_id for ch in rag_chunks}
    valid_iocs = {ioc.text.lower() for ioc in bundle.all_iocs}
    valid_features = {
        fc.feature for det in bundle.detections for fc in det.feature_contributions
    }

    verified_list: List[EvidenceCitation] = []
    ok_count = 0
    for cit in citations:
        is_ok = False
        if cit.source_type == "raw_log" and cit.source_id in valid_event_ids:
            is_ok = True
        elif cit.source_type == "rag_knowledge" and cit.source_id in valid_chunk_ids:
            is_ok = True
        elif cit.source_type == "ner_ioc" and cit.source_id.lower() in valid_iocs:
            is_ok = True
        elif cit.source_type == "ml_feature" and cit.source_id in valid_features:
            is_ok = True

        updated = cit.model_copy(update={"verified": is_ok})
        verified_list.append(updated)
        if is_ok:
            ok_count += 1

    faithfulness = round(ok_count / len(verified_list), 4) if verified_list else 1.0
    return verified_list, faithfulness
