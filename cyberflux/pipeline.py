"""End-to-end CyberFluxAI Incident Response Pipeline orchestrator."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

import yaml

from cyberflux.detection.hf_ner_classifier import HFSecurityExtractor
from cyberflux.detection.ml_detector import MLThreatDetector
from cyberflux.governance.audit_log import AuditLogger
from cyberflux.governance.executor import SafeResponseExecutor
from cyberflux.governance.policy_engine import PolicyEngine
from cyberflux.ingestion.correlator import EventCorrelator
from cyberflux.ingestion.normalizer import LogNormalizer
from cyberflux.rag.retriever import CyberRAGRetriever
from cyberflux.reasoning.llm_engine import IncidentReasoningEngine
from cyberflux.schemas import (
    DetectionResult,
    IncidentBundle,
    IncidentReport,
    PolicyActionStatus,
    SecurityEvent,
)


class CyberFluxPipeline:
    """Connects Ingestion -> Detection & HF NER -> Correlation -> RAG -> LLM XAI -> Policy -> Audit."""

    def __init__(
        self,
        config_path: str | Path = "config.yaml",
        enable_hf_models: Optional[bool] = None,
        local_files_only: bool = False,
        audit_db_path: Optional[str | Path] = None,
    ) -> None:
        cfg = yaml.safe_load(Path(config_path).read_text(encoding="utf-8"))
        models_cfg = cfg.get("models", {})
        det_cfg = cfg.get("detection", {})
        rag_cfg = cfg.get("rag", {})
        gov_cfg = cfg.get("governance", {})

        use_hf = (
            enable_hf_models
            if enable_hf_models is not None
            else bool(models_cfg.get("enable_local_hf_encoders", False))
        )
        use_hf_api = bool(models_cfg.get("enable_hf_api", True)) and (enable_hf_models is not False)

        self.normalizer = LogNormalizer()
        self.ml_detector = MLThreatDetector(
            anomaly_threshold=float(det_cfg.get("anomaly_threshold", 0.55))
        )
        self.hf_extractor = HFSecurityExtractor(
            ner_model_name=models_cfg.get("ner_model", "cisco-ai/SecureBERT2.0-NER"),
            enable_hf_model=use_hf,
            enable_hf_api=use_hf_api,
            local_files_only=local_files_only,
        )
        self.correlator = EventCorrelator(
            window_minutes=int(det_cfg.get("correlation_window_minutes", 30)),
            max_events_per_incident=int(det_cfg.get("max_events_per_incident", 25)),
        )
        self.rag_retriever = CyberRAGRetriever(
            kb_path=rag_cfg.get("knowledge_base_path", "data/knowledge_base.json"),
            bi_encoder_name=models_cfg.get("bi_encoder_model", "cisco-ai/SecureBERT2.0-biencoder"),
            fallback_bi_encoder=models_cfg.get("fallback_bi_encoder", "BAAI/bge-large-en-v1.5"),
            cross_encoder_name=models_cfg.get("cross_encoder_model", "cisco-ai/SecureBERT2.0-cross_encoder"),
            enable_hf_models=use_hf,
            enable_hf_api=use_hf_api,
            local_files_only=local_files_only,
        )
        self.reasoning_engine = IncidentReasoningEngine(
            llm_model=models_cfg.get("llm_model", "fdtn-ai/Foundation-Sec-8B-Instruct"),
            backend=models_cfg.get("llm_backend", "auto"),
        )
        self.policy_engine = PolicyEngine(
            policies_path=gov_cfg.get("policies_path", "data/policies.yaml")
        )
        self.executor = SafeResponseExecutor()
        self.audit_logger = AuditLogger(
            db_path=audit_db_path or gov_cfg.get("audit_db_path", "data/audit_log.db")
        )
        self.top_k_retrieve = int(rag_cfg.get("top_k_retrieve", 15))
        self.top_k_rerank = int(rag_cfg.get("top_k_rerank", 5))
        self.allow_auto_execute = bool(gov_cfg.get("allow_auto_execute_low_risk", True))

        # In-memory session store for analyzed incidents
        self.reports: Dict[str, IncidentReport] = {}

    def process_logs(
        self, records: Iterable[Union[Dict[str, Any], str, SecurityEvent]]
    ) -> Dict[str, Any]:
        events = self.normalizer.normalize_many(records)
        detections: List[DetectionResult] = []

        for ev in events:
            is_mal, score, category, conf, contribs = self.ml_detector.predict(ev)
            # Structured NetFlow telemetry has numeric features rather than unstructured text IOCs
            iocs = (
                self.hf_extractor.extract_iocs(ev)
                if (is_mal and ev.source_type != "unsw_nb15_netflow")
                else []
            )
            detections.append(
                DetectionResult(
                    event_id=ev.event_id,
                    is_malicious=is_mal,
                    threat_score=score,
                    predicted_category=category,
                    confidence=conf,
                    feature_contributions=contribs,
                    extracted_iocs=iocs,
                    detector_backend=f"RandomForest+{self.hf_extractor.backend_name}",
                )
            )

        bundles: List[IncidentBundle] = self.correlator.correlate(events, detections)
        reports: List[IncidentReport] = []

        for bundle in bundles:
            query = self.rag_retriever.build_query(bundle)
            rag_chunks = self.rag_retriever.retrieve(
                query, top_k_retrieve=self.top_k_retrieve, top_k_rerank=self.top_k_rerank
            )
            report = self.reasoning_engine.analyze(bundle, rag_chunks)
            evaluated_actions = self.policy_engine.evaluate_actions(report.recommended_actions)

            final_actions = []
            for act in evaluated_actions:
                if (
                    self.allow_auto_execute
                    and act.policy_status == PolicyActionStatus.AUTO_APPROVED
                ):
                    receipt = self.executor.execute(act, actor="CyberFluxAI-PolicyEngine")
                    act = act.model_copy(update={"policy_status": PolicyActionStatus.EXECUTED})
                    self.audit_logger.log(
                        incident_id=report.incident_id,
                        actor="CyberFluxAI-PolicyEngine",
                        event_type="ACTION_AUTO_EXECUTED",
                        action_id=act.action_id,
                        details=receipt,
                    )
                final_actions.append(act)

            report = report.model_copy(update={"recommended_actions": final_actions})
            self.reports[report.incident_id] = report
            reports.append(report)

            self.audit_logger.log(
                incident_id=report.incident_id,
                actor="CyberFluxAI-Pipeline",
                event_type="INCIDENT_GENERATED",
                details={
                    "title": report.title,
                    "severity": report.severity.value,
                    "severity_score": report.severity_score,
                    "citation_faithfulness": report.citation_faithfulness,
                    "llm_backend": report.llm_backend_used,
                    "rag_backend": self.rag_retriever.backend_name,
                },
            )

        return {
            "total_events": len(events),
            "malicious_events": sum(1 for d in detections if d.is_malicious),
            "benign_events": sum(1 for d in detections if not d.is_malicious),
            "incidents_created": len(reports),
            "detections": detections,
            "reports": reports,
        }

    def review_action(
        self,
        incident_id: str,
        action_id: str,
        decision: str,
        analyst: str = "soc-analyst",
        comment: str = "",
    ) -> IncidentReport:
        if incident_id not in self.reports:
            raise KeyError(f"Incident {incident_id} not found.")
        report = self.reports[incident_id]
        updated_actions = []
        found = False

        for act in report.recommended_actions:
            if act.action_id != action_id:
                updated_actions.append(act)
                continue
            found = True
            if act.policy_status == PolicyActionStatus.BLOCKED_BY_POLICY:
                raise PermissionError(f"Action {action_id} is blocked by security policy.")

            if decision.lower() == "approve":
                act_approved = act.model_copy(
                    update={"policy_status": PolicyActionStatus.APPROVED}
                )
                receipt = self.executor.execute(act_approved, actor=analyst)
                act = act_approved.model_copy(
                    update={"policy_status": PolicyActionStatus.EXECUTED}
                )
                self.audit_logger.log(
                    incident_id=incident_id,
                    actor=analyst,
                    event_type="ANALYST_APPROVED_AND_EXECUTED",
                    action_id=action_id,
                    details={"comment": comment, **receipt},
                )
            elif decision.lower() == "reject":
                act = act.model_copy(
                    update={"policy_status": PolicyActionStatus.REJECTED}
                )
                self.audit_logger.log(
                    incident_id=incident_id,
                    actor=analyst,
                    event_type="ANALYST_REJECTED",
                    action_id=action_id,
                    details={"comment": comment, "target": act.target},
                )
            else:
                raise ValueError("Decision must be 'approve' or 'reject'.")
            updated_actions.append(act)

        if not found:
            raise KeyError(f"Action {action_id} not found in incident {incident_id}.")

        updated_report = report.model_copy(update={"recommended_actions": updated_actions})
        self.reports[incident_id] = updated_report
        return updated_report
