"""Safe simulated SOAR response executor respecting policy & HITL status."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict

from cyberflux.schemas import PolicyActionStatus, RecommendedAction


class SafeResponseExecutor:
    """Simulates containment action execution only after policy or analyst approval."""

    def execute(self, action: RecommendedAction, actor: str = "system") -> Dict[str, str]:
        if action.policy_status not in {
            PolicyActionStatus.AUTO_APPROVED,
            PolicyActionStatus.APPROVED,
        }:
            raise PermissionError(
                f"Cannot execute action {action.action_id} in status {action.policy_status.value}."
            )

        return {
            "action_id": action.action_id,
            "action_type": action.action_type,
            "target": action.target,
            "executed_command": action.command_preview,
            "executed_by": actor,
            "status": "SIMULATED_EXECUTION_SUCCESS",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
