"""Tests for policy-based response controls, HITL approval, and tamper-evident audit logs."""

import json
import sqlite3
from pathlib import Path

import pytest

from cyberflux.governance.policy_engine import PolicyEngine
from cyberflux.pipeline import CyberFluxPipeline
from cyberflux.schemas import PolicyActionStatus, RecommendedAction, SeverityLevel

ROOT = Path(__file__).resolve().parent.parent


def test_policy_blocks_internal_ip_and_forbidden_actions() -> None:
    engine = PolicyEngine(ROOT / "data" / "policies.yaml")

    internal_block = RecommendedAction(
        action_id="ACT-1",
        action_type="block_ip",
        target="10.0.12.15",
        description="Block internal host",
        risk_level=SeverityLevel.MEDIUM,
        command_preview="fw-ctl deny 10.0.12.15",
        rollback_step="fw-ctl allow 10.0.12.15",
    )
    wipe_action = RecommendedAction(
        action_id="ACT-2",
        action_type="wipe_host",
        target="prod-web-01",
        description="Wipe host",
        risk_level=SeverityLevel.CRITICAL,
        command_preview="wipe",
        rollback_step="none",
    )
    ext_block = RecommendedAction(
        action_id="ACT-3",
        action_type="block_ip",
        target="185.220.101.42",
        description="Block attacker IP",
        risk_level=SeverityLevel.MEDIUM,
        command_preview="fw-ctl deny 185.220.101.42",
        rollback_step="fw-ctl allow 185.220.101.42",
    )

    res1 = engine.evaluate_action(internal_block)
    res2 = engine.evaluate_action(wipe_action)
    res3 = engine.evaluate_action(ext_block)

    assert res1.policy_status == PolicyActionStatus.BLOCKED_BY_POLICY
    assert res2.policy_status == PolicyActionStatus.BLOCKED_BY_POLICY
    assert res3.policy_status == PolicyActionStatus.PENDING_APPROVAL


def test_hitl_approval_and_audit_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    pipe = CyberFluxPipeline(
        config_path=ROOT / "config.yaml",
        enable_hf_models=False,
        audit_db_path=db_path,
    )
    sample = json.loads((ROOT / "data" / "sample_logs.json").read_text(encoding="utf-8"))
    out = pipe.process_logs(sample)
    rep = out["reports"][0]

    pending = [a for a in rep.recommended_actions if a.policy_status == PolicyActionStatus.PENDING_APPROVAL]
    assert len(pending) >= 1

    updated = pipe.review_action(
        rep.incident_id, pending[0].action_id, "approve", analyst="lead.analyst", comment="Verified attack"
    )
    executed = [a for a in updated.recommended_actions if a.action_id == pending[0].action_id][0]
    assert executed.policy_status == PolicyActionStatus.EXECUTED
    assert pipe.audit_logger.verify_chain() is True

    # Simulate tampering in SQLite and verify detection catches it
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("UPDATE audit_entries SET actor = 'attacker' WHERE seq_id = 1")
        conn.commit()
    assert pipe.audit_logger.verify_chain() is False
