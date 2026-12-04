"""Core data schemas for CyberFluxAI."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class SeverityLevel(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class PolicyActionStatus(str, Enum):
    AUTO_APPROVED = "AUTO_APPROVED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    BLOCKED_BY_POLICY = "BLOCKED_BY_POLICY"
    EXECUTED = "EXECUTED"


class SecurityEvent(BaseModel):
    event_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_type: str = "syslog"
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    action: str = "unknown"
    status: str = "unknown"
    failed_attempts: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    raw_message: str
    metadata: Dict[str, Any] = Field(default_factory=dict)


class IOCEntity(BaseModel):
    text: str
    entity_type: str
    confidence: float
    start: int = 0
    end: int = 0
    source_event_id: str = ""
    extractor: str = "SecureBERT2.0-NER"


class FeatureContribution(BaseModel):
    feature: str
    value: float
    contribution: float
    direction: str  # "increases_risk" | "reduces_risk"


class DetectionResult(BaseModel):
    event_id: str
    is_malicious: bool
    threat_score: float
    predicted_category: str
    confidence: float
    feature_contributions: List[FeatureContribution] = Field(default_factory=list)
    extracted_iocs: List[IOCEntity] = Field(default_factory=list)
    detector_backend: str = "ML+SecureBERT2.0"


class IncidentBundle(BaseModel):
    incident_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    primary_entity: str
    events: List[SecurityEvent]
    detections: List[DetectionResult]
    aggregated_score: float
    predicted_attack_stage: str
    all_iocs: List[IOCEntity] = Field(default_factory=list)


class RAGChunk(BaseModel):
    chunk_id: str
    title: str
    source: str
    category: str  # e.g., MITRE_ATTACK, NIST_800_61, CVE_KEV, SIGMA
    technique_id: Optional[str] = None
    tactic: Optional[str] = None
    content: str
    retrieval_score: float = 0.0
    rerank_score: float = 0.0


class RecommendedAction(BaseModel):
    action_id: str
    action_type: str  # e.g., block_ip, isolate_host, disable_user, create_ticket, patch_cve
    target: str
    description: str
    risk_level: SeverityLevel
    command_preview: str
    rollback_step: str
    policy_status: PolicyActionStatus = PolicyActionStatus.PENDING_APPROVAL
    policy_reason: str = ""


class EvidenceCitation(BaseModel):
    claim: str
    source_type: str  # "raw_log" | "rag_knowledge" | "ml_feature" | "ner_ioc"
    source_id: str
    snippet: str
    verified: bool = True


class IncidentReport(BaseModel):
    incident_id: str
    title: str
    severity: SeverityLevel
    severity_score: float
    threat_description: str
    mitre_techniques: List[str] = Field(default_factory=list)
    reasoning_trace: List[str] = Field(default_factory=list)
    evidence_citations: List[EvidenceCitation] = Field(default_factory=list)
    citation_faithfulness: float = 1.0
    recommended_actions: List[RecommendedAction] = Field(default_factory=list)
    top_ml_drivers: List[FeatureContribution] = Field(default_factory=list)
    extracted_iocs: List[IOCEntity] = Field(default_factory=list)
    retrieved_context: List[RAGChunk] = Field(default_factory=list)
    llm_backend_used: str = "grounded_synthesizer"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AuditEntry(BaseModel):
    seq_id: int = 0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    incident_id: str
    actor: str
    event_type: str
    action_id: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = ""
    entry_hash: str = ""
