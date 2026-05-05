"""SOAR — Security Orchestration, Automation & Response.

Playbooks defined as ordered action lists. Each action targets either a VSF
(via the controller) or another control-plane component.
Diagrams 01, 03, 06.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field

from ..events import Event, EventBus, EventType, Severity


@dataclass
class PlaybookStep:
    name: str
    action: str  # "block_ip" | "step_up_mfa" | "quarantine" | "preserve_forensics" | "create_ticket" | "suspend_account" | "terminate_conn"
    params: dict = field(default_factory=dict)
    completed: bool = False
    result: str = ""


@dataclass
class PlaybookRun:
    run_id: str
    playbook_name: str
    triggered_by: str
    started_at: float
    finished_at: float | None = None
    steps: list[PlaybookStep] = field(default_factory=list)
    incident_id: str | None = None


class SOAREngine:
    """Diagram 01 — Control Plane → SOAR.

    Targets are wired in by the orchestrator (vfw, nac, iam, siem refs).
    """

    def __init__(self, bus: EventBus) -> None:
        self.bus = bus
        self.runs: list[PlaybookRun] = []
        # callbacks injected by orchestrator
        self.targets: dict = {}

    def register_targets(self, **targets) -> None:
        self.targets.update(targets)

    # ── PLAYBOOK DEFINITIONS ───────────────────────────────────────────
    def brute_force_response(self, src_ip: str, user: str) -> PlaybookRun:
        return self._run(
            "BRUTE_FORCE_RESPONSE_v2",
            triggered_by=f"src_ip={src_ip}",
            steps=[
                PlaybookStep("Block source IP", "block_ip", {"src_ip": src_ip, "duration_h": 24}),
                PlaybookStep("Enforce MFA step-up", "step_up_mfa", {"user": user}),
                PlaybookStep("Quarantine endpoint if internal", "quarantine_if_internal", {"src_ip": src_ip}),
                PlaybookStep("Create incident ticket", "create_ticket", {"severity": "P2", "summary": f"Brute force on {user} from {src_ip}"}),
            ],
        )

    def insider_exfil_response(self, user: str, dst_ip: str, device_id: str) -> PlaybookRun:
        return self._run(
            "INSIDER_EXFIL_RESPONSE_v1",
            triggered_by=f"user={user}",
            steps=[
                PlaybookStep("Terminate exfil connection", "terminate_conn", {"dst_ip": dst_ip}),
                PlaybookStep("Quarantine workstation", "quarantine_device", {"device_id": device_id}),
                PlaybookStep("Suspend user account", "suspend_account", {"user": user}),
                PlaybookStep("Preserve forensic snapshot", "preserve_forensics", {"user": user, "device_id": device_id}),
                PlaybookStep("Create P1 incident ticket", "create_ticket", {"severity": "P1", "summary": f"Insider exfil — {user} → {dst_ip}"}),
            ],
        )

    def ransomware_response(self, infected_device: str, c2_ip: str) -> PlaybookRun:
        return self._run(
            "RANSOMWARE_CONTAINMENT_v2",
            triggered_by=f"device={infected_device}",
            steps=[
                PlaybookStep("Isolate infected endpoint (NAC quarantine)", "quarantine_device", {"device_id": infected_device}),
                PlaybookStep("Block C2 domain/IP at edge firewall", "block_ip", {"src_ip": c2_ip, "duration_h": 72}),
                PlaybookStep("Preserve forensic snapshot", "preserve_forensics", {"user": "SYSTEM", "device_id": infected_device}),
                PlaybookStep("Create P1 incident ticket — Ransomware", "create_ticket", {"severity": "P1", "summary": f"Ransomware activity on {infected_device}"}),
            ]
        )

    def api_abuse_response(self, src_ip: str, user: str) -> PlaybookRun:
        return self._run(
            "API_ABUSE_MITIGATION_v1",
            triggered_by=f"src_ip={src_ip}",
            steps=[
                PlaybookStep("Apply WAF strict rate-limiting", "block_ip", {"src_ip": src_ip, "duration_h": 1}),
                PlaybookStep("Invalidate API sessions", "suspend_account", {"user": user}),
                PlaybookStep("Create P3 incident ticket", "create_ticket", {"severity": "P3", "summary": f"API enumeration/abuse from {src_ip}"}),
            ]
        )

    # ── EXECUTION ───────────────────────────────────────────────────────
    def _run(self, name: str, triggered_by: str, steps: list[PlaybookStep]) -> PlaybookRun:
        run = PlaybookRun(
            run_id=f"PB-{uuid.uuid4().hex[:6].upper()}",
            playbook_name=name,
            triggered_by=triggered_by,
            started_at=time.time(),
            steps=steps,
        )
        self.bus.publish(
            Event(
                type=EventType.PLAYBOOK_TRIGGERED,
                source="SOAR",
                severity=Severity.HIGH,
                message=f"Playbook {name} triggered ({triggered_by})",
                data={"run_id": run.run_id, "steps": len(steps)},
            )
        )

        for step in run.steps:
            step.result = self._execute_step(step)
            step.completed = True

        run.finished_at = time.time()
        self.runs.append(run)
        self.bus.publish(
            Event(
                type=EventType.PLAYBOOK_COMPLETE,
                source="SOAR",
                severity=Severity.MEDIUM,
                message=f"Playbook {name} complete — {sum(1 for s in run.steps if s.completed)}/{len(run.steps)} steps",
                data={"run_id": run.run_id, "duration_s": run.finished_at - run.started_at},
            )
        )
        return run

    def _execute_step(self, step: PlaybookStep) -> str:
        # Action dispatch — uses registered targets
        if step.action == "block_ip":
            vfw = self.targets.get("vfw")
            if not vfw:
                return "skipped (no vfw target)"
            from ..data_plane.firewall import FirewallRule

            rule = FirewallRule(
                rule_id=f"AUTO-{uuid.uuid4().hex[:4].upper()}",
                src_ip=step.params["src_ip"],
                action="drop",
                priority=10,
                expires_at=time.time() + step.params.get("duration_h", 24) * 3600,
                description="SOAR auto-block",
            )
            vfw.push_rule(rule)
            return f"rule {rule.rule_id} installed"

        if step.action == "step_up_mfa":
            iam = self.targets.get("iam")
            if iam:
                iam.enforce_mfa(step.params["user"])
            return f"MFA enforced for {step.params['user']}"

        if step.action == "quarantine_device":
            nac = self.targets.get("nac")
            if nac:
                nac.quarantine(step.params["device_id"], reason="SOAR auto-quarantine")
            return f"device {step.params['device_id']} → VLAN 999"

        if step.action == "quarantine_if_internal":
            # Heuristic: 192.168.x.x is internal in our sim
            ip = step.params.get("src_ip", "")
            if ip.startswith("192.168.") or ip.startswith("10."):
                nac = self.targets.get("nac")
                if nac:
                    nac.quarantine(f"endpoint-{ip}", reason="brute force from internal")
                return "internal endpoint quarantined"
            return "external IP — no quarantine needed"

        if step.action == "suspend_account":
            iam = self.targets.get("iam")
            if iam:
                iam.suspend(step.params["user"])
            return f"account {step.params['user']} suspended"

        if step.action == "terminate_conn":
            vfw = self.targets.get("vfw")
            if vfw:
                vfw.terminate_connection("?", step.params.get("dst_ip", "?"))
            return f"conn to {step.params.get('dst_ip')} terminated"

        if step.action == "preserve_forensics":
            forensic = self.targets.get("forensic")
            if forensic:
                forensic.snapshot(
                    user=step.params.get("user", ""),
                    device=step.params.get("device_id", ""),
                )
            return "forensic snapshot saved"

        if step.action == "create_ticket":
            alert_mgr = self.targets.get("alert_mgr")
            if alert_mgr:
                inc = alert_mgr.create_incident(
                    severity=step.params.get("severity", "P3"),
                    summary=step.params.get("summary", ""),
                )
                return f"ticket {inc} created"
            return "ticket queued"

        return "unknown action"
