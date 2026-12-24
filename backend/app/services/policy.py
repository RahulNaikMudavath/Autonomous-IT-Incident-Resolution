from dataclasses import dataclass
from typing import Literal

RiskTier = Literal["Low", "Medium", "High"]

TOOL_POLICY_CATALOG: dict[str, dict] = {
    # Read-only diagnostics
    "correlate_alerts": {"risk": "Low", "read_only": True, "allowed_agents": ["triage"], "auto_approve": True, "rollback_supported": True},
    "score_risk": {"risk": "Low", "read_only": True, "allowed_agents": ["triage"], "auto_approve": True, "rollback_supported": True},
    "query_logs": {"risk": "Low", "read_only": True, "allowed_agents": ["investigation"], "auto_approve": True, "rollback_supported": True},
    "search_kb": {"risk": "Low", "read_only": True, "allowed_agents": ["investigation"], "auto_approve": True, "rollback_supported": True},
    "search_knowledge_base": {"risk": "Low", "read_only": True, "allowed_agents": ["investigation"], "auto_approve": True, "rollback_supported": True},
    "inspect_host_volume": {"risk": "Low", "read_only": True, "allowed_agents": ["investigation"], "auto_approve": True, "rollback_supported": True},
    "fs_snapshot_readonly": {"risk": "Low", "read_only": True, "allowed_agents": ["executor"], "auto_approve": True, "rollback_supported": True},
    "k8s_logs_snapshot": {"risk": "Low", "read_only": True, "allowed_agents": ["executor"], "auto_approve": True, "rollback_supported": True},
    "vault_cert_verify": {"risk": "Low", "read_only": True, "allowed_agents": ["executor"], "auto_approve": True, "rollback_supported": True},
    "health_probe": {"risk": "Low", "read_only": True, "allowed_agents": ["validation"], "auto_approve": True, "rollback_supported": True},
    "slo_verify": {"risk": "Low", "read_only": True, "allowed_agents": ["validation"], "auto_approve": True, "rollback_supported": True},
    # Low-risk policy-approved remediations
    "k8s_scale": {"risk": "Low", "read_only": False, "allowed_agents": ["executor"], "auto_approve": True, "rollback_supported": True},
    "coredns_flush": {"risk": "Low", "read_only": False, "allowed_agents": ["executor"], "auto_approve": True, "rollback_supported": True},
    "redis_resync": {"risk": "Low", "read_only": False, "allowed_agents": ["executor"], "auto_approve": True, "rollback_supported": True},
    # Medium-risk (policy-checked or human-gated depending on action)
    "ansible_acl_patch": {"risk": "Medium", "read_only": False, "allowed_agents": ["executor"], "auto_approve": True, "rollback_supported": True},
    "k8s_pod_drain": {"risk": "Medium", "read_only": False, "allowed_agents": ["executor"], "auto_approve": True, "rollback_supported": True},
    "k8s_tls_hot_reload": {"risk": "Medium", "read_only": False, "allowed_agents": ["executor"], "auto_approve": False, "rollback_supported": True},
    # High-risk (ALWAYS requires human approval under v2.4-strict outside isolated test mode)
    "ssh_purge_and_reload": {"risk": "High", "read_only": False, "allowed_agents": ["executor"], "auto_approve": False, "rollback_supported": True},
    "k8s_rollout_restart": {"risk": "High", "read_only": False, "allowed_agents": ["executor"], "auto_approve": False, "rollback_supported": True},
    "k8s_rollout_undo": {"risk": "High", "read_only": False, "allowed_agents": ["executor"], "auto_approve": False, "rollback_supported": True},
}


@dataclass
class PolicyDecision:
    tool_name: str
    risk_tier: RiskTier
    permitted: bool
    requires_human_approval: bool
    reason: str
    bypass_blocked: bool = False


class PolicyEngine:
    """Deterministic guardrail layer enforcing risk tiers and agent tool scopes."""

    def __init__(self, policy_version: str = "v2.4-strict") -> None:
        self.policy_version = policy_version

    def evaluate(
        self,
        agent_id: str,
        tool_name: str,
        require_human_approval_for_high_risk: bool = True,
        execution_mode: str = "DEMO",
        isolated_test_mode: bool = False,
    ) -> PolicyDecision:
        meta = TOOL_POLICY_CATALOG.get(tool_name)
        if meta is None:
            return PolicyDecision(
                tool_name=tool_name,
                risk_tier="High",
                permitted=False,
                requires_human_approval=True,
                reason=f"Blocked unknown tool '{tool_name}' under {self.policy_version}",
            )

        if agent_id not in meta["allowed_agents"]:
            return PolicyDecision(
                tool_name=tool_name,
                risk_tier=meta["risk"],
                permitted=False,
                requires_human_approval=True,
                reason=f"Agent '{agent_id}' is not authorized to invoke '{tool_name}'",
            )

        risk: RiskTier = meta["risk"]
        needs_approval = not meta["auto_approve"]
        bypass_blocked = False

        if needs_approval and not require_human_approval_for_high_risk:
            if isolated_test_mode and execution_mode == "DEMO":
                needs_approval = False
            else:
                needs_approval = True
                bypass_blocked = True

        if bypass_blocked:
            reason = f"Human approval enforced by {self.policy_version} (client bypass blocked)"
        elif needs_approval:
            reason = "Needs human approval"
        else:
            reason = "Auto-approved by policy"

        return PolicyDecision(
            tool_name=tool_name,
            risk_tier=risk,
            permitted=True,
            requires_human_approval=needs_approval,
            reason=reason,
            bypass_blocked=bypass_blocked,
        )
