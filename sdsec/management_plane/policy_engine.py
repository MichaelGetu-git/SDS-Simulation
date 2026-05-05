"""Policy Engine — authoring, validation, conflict detection, simulation,
approval, compilation, distribution. Diagrams 01 and 02.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum

from ..events import Event, EventBus, EventType, Severity
from .audit import AuditLogger


class PolicyState(str, Enum):
    DRAFT = "draft"
    VALIDATED = "validated"
    SIMULATED = "simulated"
    APPROVED = "approved"
    DEPLOYED = "deployed"
    RETIRED = "retired"
    REJECTED = "rejected"


@dataclass
class Policy:
    """A simplified DSL: policy = list of conditions and an action."""

    policy_id: str
    name: str
    author: str
    framework_tags: list[str]  # e.g. ["PCI-DSS-1.2", "GDPR-32"]
    conditions: dict  # e.g. {"src_country":"!NG","time":"after_hours"}
    action: str  # e.g. "block_ip" / "step_up_mfa"
    target: str  # which VSF: vFW, vIDS, vWAF, vNAC, vDLP
    state: PolicyState = PolicyState.DRAFT
    version: int = 1
    history: list[dict] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)

    def transition(self, new_state: PolicyState, note: str = "") -> None:
        self.history.append(
            {"ts": time.time(), "from": self.state.value, "to": new_state.value, "note": note}
        )
        self.state = new_state


class PolicyEngine:
    """Implements diagram 02 — policy lifecycle."""

    def __init__(self, bus: EventBus, audit: AuditLogger) -> None:
        self.bus = bus
        self.audit = audit
        self.policies: dict[str, Policy] = {}

    # ─── PHASE 1 — AUTHORING ────────────────────────────────────────────
    def author_policy(
        self,
        author: str,
        name: str,
        framework_tags: list[str],
        conditions: dict,
        action: str,
        target: str,
    ) -> Policy:
        pid = f"POL-{uuid.uuid4().hex[:6].upper()}"
        policy = Policy(
            policy_id=pid,
            name=name,
            author=author,
            framework_tags=framework_tags,
            conditions=conditions,
            action=action,
            target=target,
        )
        self.policies[pid] = policy
        self.audit.log(author, "policy.author", pid, "success", {"name": name})
        self.bus.publish(
            Event(
                type=EventType.POLICY_AUTHORED,
                source="PolicyEngine",
                message=f"Policy {pid} '{name}' authored by {author}",
                data={"policy_id": pid},
            )
        )
        return policy

    # ─── PHASE 2 — VALIDATION ───────────────────────────────────────────
    def validate(self, policy_id: str) -> tuple[bool, list[str]]:
        p = self.policies[policy_id]
        problems: list[str] = []
        if not p.conditions:
            problems.append("No conditions specified")
        if p.action not in {"allow", "block_ip", "drop", "alert", "step_up_mfa", "quarantine"}:
            problems.append(f"Unknown action: {p.action}")
        if p.target not in {"vFW", "vIDS", "vWAF", "vNAC", "vDLP"}:
            problems.append(f"Unknown target VSF: {p.target}")
        # Conflict detection — does an existing rule contradict?
        for other_id, other in self.policies.items():
            if other_id == policy_id or other.state == PolicyState.RETIRED:
                continue
            if (
                other.target == p.target
                and other.conditions == p.conditions
                and other.action != p.action
            ):
                problems.append(
                    f"Conflict with {other_id}: same conditions, different action ({other.action})"
                )
        if not problems:
            p.transition(PolicyState.VALIDATED, "syntax/conflict checks passed")
            self.bus.publish(
                Event(
                    type=EventType.POLICY_VALIDATED,
                    source="PolicyEngine",
                    message=f"Policy {policy_id} validated",
                    data={"policy_id": policy_id},
                )
            )
        return (not problems, problems)

    # ─── PHASE 2 — SIMULATION (shadow) ─────────────────────────────────
    def simulate(self, policy_id: str, sample_traffic: list[dict]) -> dict:
        p = self.policies[policy_id]
        passed = 0
        for sample in sample_traffic:
            if all(sample.get(k) == v or v == "*" for k, v in p.conditions.items()):
                passed += 1
        report = {
            "policy_id": policy_id,
            "samples": len(sample_traffic),
            "matches": passed,
            "match_rate": passed / max(len(sample_traffic), 1),
        }
        if report["match_rate"] < 0.99:  # synthetic threshold
            p.transition(PolicyState.SIMULATED, "shadow run completed")
        return report

    # ─── PHASE 3 — APPROVAL ─────────────────────────────────────────────
    def approve(self, policy_id: str, approver: str) -> None:
        p = self.policies[policy_id]
        p.transition(PolicyState.APPROVED, f"approved by {approver}")
        self.audit.log(approver, "policy.approve", policy_id, "success", {})
        self.bus.publish(
            Event(
                type=EventType.POLICY_APPROVED,
                source="PolicyEngine",
                message=f"Policy {policy_id} approved by {approver}",
                data={"policy_id": policy_id, "approver": approver},
            )
        )

    def reject(self, policy_id: str, approver: str, reason: str) -> None:
        p = self.policies[policy_id]
        p.transition(PolicyState.REJECTED, f"rejected by {approver}: {reason}")
        self.audit.log(approver, "policy.reject", policy_id, "success", {"reason": reason})

    # ─── PHASE 4 — COMPILATION & DISTRIBUTION ───────────────────────────
    def compile_to_device(self, policy_id: str) -> dict:
        """DSL → device-specific config (mocked)."""
        p = self.policies[policy_id]
        compiled = {
            "vFW": f"iptables -A FORWARD {p.conditions} -j {p.action.upper()}",
            "vIDS": f"alert tcp {p.conditions} (msg:'{p.name}'; sid:99{p.version:03d};)",
            "vWAF": f"SecRule ARGS \"{p.conditions}\" \"id:99{p.version:03d},{p.action}\"",
            "vNAC": f"radius-policy {p.action} when {p.conditions}",
            "vDLP": f"dlp-rule action={p.action} match={p.conditions}",
        }
        return {"policy_id": policy_id, "device_config": compiled.get(p.target, "")}

    def deploy(self, policy_id: str, deployer: str) -> None:
        p = self.policies[policy_id]
        p.transition(PolicyState.DEPLOYED, f"deployed by {deployer}")
        self.audit.log(deployer, "policy.deploy", policy_id, "success", {})
        self.bus.publish(
            Event(
                type=EventType.POLICY_DEPLOYED,
                source="PolicyEngine",
                severity=Severity.INFO,
                message=f"Policy {policy_id} → ENFORCED on {p.target}",
                data={"policy_id": policy_id, "target": p.target},
            )
        )

    # ─── PHASE 6 — RETIRE ───────────────────────────────────────────────
    def retire(self, policy_id: str) -> None:
        p = self.policies[policy_id]
        p.transition(PolicyState.RETIRED, "lifecycle complete")
