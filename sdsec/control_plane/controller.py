"""SDSec Central Controller.

Glues control-plane components, runs the Northbound API, pushes config
down to the data plane, and triggers SOAR on high-severity correlated
alerts. Diagram 01 — Control Plane → CTRL.
"""
from __future__ import annotations

from ..events import Event, EventBus, EventType, Severity
from .ml_engine import MLEngine
from .soar import SOAREngine
from .threat_intel import ThreatIntelDB


class SDSecController:
    """Northbound (← mgmt) and Southbound (→ data plane) routing."""

    def __init__(
        self,
        bus: EventBus,
        ml: MLEngine,
        soar: SOAREngine,
        intel: ThreatIntelDB,
    ) -> None:
        self.bus = bus
        self.ml = ml
        self.soar = soar
        self.intel = intel
        self.zero_trust_enabled = True
        # Subscribe to high-severity SIEM correlations and react
        bus.subscribe(self._on_correlated_alert, [EventType.CORRELATED_ALERT])

    def _on_correlated_alert(self, event: Event) -> None:
        """Dispatch SOAR playbook for high-severity correlations."""
        threat = event.data.get("threat_class", "")
        severity = event.severity
        if severity not in (Severity.HIGH, Severity.CRITICAL):
            return
        if threat == "brute_force":
            self.soar.brute_force_response(
                src_ip=event.data.get("src_ip", "?"),
                user=event.data.get("user", "?"),
            )
        elif threat == "data_exfiltration":
            self.soar.insider_exfil_response(
                user=event.data.get("user", "?"),
                dst_ip=event.data.get("dst_ip", "?"),
                device_id=event.data.get("device_id", "?"),
            )

    def zero_trust_check(self, user: str, resource: str, context: dict) -> bool:
        """'Never trust, always verify' — check IAM context + IOC + posture."""
        if not self.zero_trust_enabled:
            return True
        # Block if source IP is a known IOC
        src = context.get("src_ip")
        if src and self.intel.lookup(src):
            self.bus.publish(
                Event(
                    type=EventType.PACKET_DROP,
                    source="ZeroTrust",
                    severity=Severity.HIGH,
                    message=f"ZT denied {user}@{src} → {resource} (IOC match)",
                    data={"user": user, "resource": resource, "src": src},
                )
            )
            return False
        # Block if endpoint is quarantined
        if context.get("posture") == "quarantined":
            return False
        return True
