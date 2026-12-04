"""YAML-driven policy engine enforcing HITL and asset safety guardrails."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any, Dict, List

import yaml

from cyberflux.schemas import PolicyActionStatus, RecommendedAction


class PolicyEngine:
    """Evaluates recommended response actions against organizational safety policies."""

    def __init__(self, policies_path: str | Path = "data/policies.yaml") -> None:
        raw = yaml.safe_load(Path(policies_path).read_text(encoding="utf-8"))
        self.protected_assets: Dict[str, Any] = raw.get("protected_assets", {})
        self.rules: Dict[str, Dict[str, Any]] = raw.get("rules", {})
        self.internal_nets = [
            ipaddress.ip_network(cidr)
            for cidr in self.protected_assets.get("internal_cidrs", [])
        ]
        self.critical_hosts = set(self.protected_assets.get("critical_hosts", []))
        self.protected_users = set(self.protected_assets.get("protected_users", []))

    def evaluate_actions(self, actions: List[RecommendedAction]) -> List[RecommendedAction]:
        return [self.evaluate_action(act) for act in actions]

    def evaluate_action(self, action: RecommendedAction) -> RecommendedAction:
        rule = self.rules.get(action.action_type)
        if rule is None:
            return action.model_copy(
                update={
                    "policy_status": PolicyActionStatus.PENDING_APPROVAL,
                    "policy_reason": "No explicit auto-approval rule; analyst review required.",
                }
            )

        if rule.get("forbidden"):
            return action.model_copy(
                update={
                    "policy_status": PolicyActionStatus.BLOCKED_BY_POLICY,
                    "policy_reason": "Action type is explicitly forbidden by security policy.",
                }
            )

        if action.action_type == "block_ip" and rule.get("block_internal_targets", True):
            if self._is_protected_ip(action.target):
                return action.model_copy(
                    update={
                        "policy_status": PolicyActionStatus.BLOCKED_BY_POLICY,
                        "policy_reason": f"Target IP {action.target} falls within protected internal CIDR.",
                    }
                )

        if action.action_type == "disable_user" and action.target in self.protected_users:
            return action.model_copy(
                update={
                    "policy_status": PolicyActionStatus.BLOCKED_BY_POLICY,
                    "policy_reason": f"Account '{action.target}' is a protected system account.",
                }
            )

        if action.action_type == "isolate_host" and action.target in self.critical_hosts:
            return action.model_copy(
                update={
                    "policy_status": PolicyActionStatus.PENDING_APPROVAL,
                    "policy_reason": f"Critical infrastructure host '{action.target}' requires senior analyst approval.",
                }
            )

        if not rule.get("require_approval", True):
            return action.model_copy(
                update={
                    "policy_status": PolicyActionStatus.AUTO_APPROVED,
                    "policy_reason": f"Low-risk action auto-approved by policy ({rule.get('description', '')}).",
                }
            )

        return action.model_copy(
            update={
                "policy_status": PolicyActionStatus.PENDING_APPROVAL,
                "policy_reason": f"Requires Human-in-the-Loop approval ({action.risk_level.value} risk).",
            }
        )

    def _is_protected_ip(self, ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
            return any(addr in net for net in self.internal_nets) or addr.is_loopback
        except ValueError:
            return False
