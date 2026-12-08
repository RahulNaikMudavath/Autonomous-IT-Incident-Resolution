from dataclasses import dataclass
from typing import Literal

RiskTier = Literal["Low", "Medium", "High"]

TOOL_POLICY_CATALOG: dict[str, dict] = {
    # Read-only diagnostics
    "correlate_alerts": {"risk": "Low", "read_only": True, "allowed_agents": ["triage"], "auto_approve": True},
    "score_risk": {"risk": "Low", "read_only": True, "allowed_agents": ["triage"], "auto_approve": True},
    "query_logs": {"risk": "Low", "read_only": True, "allowed_agents": ["investigation"], "auto_approve": True},
    "search_kb": {"risk": "Low", "read_only": True, "allowed_agents": ["investigation"], "auto_approve": True},
    "search_knowledge_base": {"risk": "Low", "read_only": True, "allowed_agents": ["investigation"], "auto_approve": True},
    "inspect_host_volume": {"risk": "Low", "read_only": True, "allowed_agents": ["investigation"], "auto_approve": True},
    "fs_snapshot_readonly": {"risk": "Low", "read_only": True, "allowed_agents": ["executor"], "auto_approve": True},
    "k8s_logs_snapshot": {"risk": "Low", "read_only": True, "allowed_agents": ["executor"], "auto_approve": True},
    "vault_cert_verify": {"risk": "Low", "read_only": True, "allowed_agents": ["executor"], "auto_approve": True},
    "health_probe": {"risk": "Low", "read_only": True, "allowed_agents": ["validation"], "auto_approve": True},
    "slo_verify": {"risk": "Low", "read_only": True, "allowed_agents": ["validation"], "auto_approve": True},
    # Low-risk policy-approved remediations
    "k8s_scale": {"risk": "Low", "read_only": False, "allowed_agents": ["executor"], "auto_approve": True},
    "coredns_flush": {"risk": "Low", "read_only": False, "allowed_agents": ["executor"], "auto_approve": True},
    "redis_resync": {"risk": "Low", "read_only": False, "allowed_agents": ["executor"], "auto_approve": True},
    # Medium-risk (policy-checked or human-gated depending on action)
    "ansible_acl_patch": {"risk": "Medium", "read_only": False, "allowed_agents": ["executor"], "auto_approve": True},
    "k8s_pod_drain": {"risk": "Medium", "read_only": False, "allowed_agents": ["executor"], "auto_approve": True},
    "k8s_tls_hot_reload": {"risk": "Medium", "read_only": False, "allowed_agents": ["executor"], "auto_approve": False},
    # High-risk (ALWAYS requires human approval under v2.4-strict)
    "ssh_purge_and_reload": {"risk": "High", "read_only": False, "allowed_agents": ["executor"], "auto_approve": False},
    "k8s_rollout_restart": {"risk": "High", "read_only": False, "allowed_agents": ["executor"], "auto_approve": False},
    "k8s_rollout_undo": {"risk": "High", "read_only": False, "allowed_agents": ["executor"], "auto_approve": False},
}


@dataclass
class PolicyDecision:
    tool_name: str
    risk_tier: RiskTier
    permitted: bool
    requires_human_approval: bool
    reason: str


class PolicyEngine:
    """Deterministic guardrail layer enforcing risk tiers and agent tool scopes."""

    def __init__(self, policy_version: str = "v2.4-strict") -> None:
        self.policy_version = policy_version

    def evaluate(
        self,
        agent_id: str,
        tool_name: str,
        require_human_approval_for_high_risk: bool = True,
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
        if risk == "High" and not require_human_approval_for_high_risk:
            # Simulator toggle allows testing autonomous execution when explicitly disabled
            needs_approval = False

        return PolicyDecision(
            tool_name=tool_name,
            risk_tier=risk,
            permitted=True,
            requires_human_approval=needs_approval,
            reason="Auto-approved by policy" if not needs_approval else "Needs human approval",
        )
