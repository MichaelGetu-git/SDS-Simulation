"""Event model + in-memory event bus shared across all SDSec planes.

Mirrors the streaming layer in diagram 05 (Kafka/Logstash) but kept in-memory
so the simulation runs with zero external dependencies.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EventType(str, Enum):
    # Auth
    AUTH_SUCCESS = "auth.success"
    AUTH_FAIL = "auth.fail"
    AUTH_THRESHOLD_EXCEEDED = "auth.threshold_exceeded"
    MFA_ENFORCED = "auth.mfa_enforced"
    ACCOUNT_SUSPENDED = "auth.account_suspended"

    # Network / firewall
    PACKET_ALLOW = "net.packet_allow"
    PACKET_DROP = "net.packet_drop"
    LARGE_OUTBOUND = "net.large_outbound"
    CONN_TERMINATED = "net.conn_terminated"

    # IDS / WAF
    SIGNATURE_MATCH = "ids.signature_match"
    WEB_ATTACK = "waf.attack"

    # NAC / endpoint
    DEVICE_QUARANTINED = "nac.quarantined"
    EDR_TELEMETRY = "edr.telemetry"

    # DLP
    LARGE_QUERY = "db.large_query"
    DLP_VIOLATION = "dlp.violation"

    # Control plane
    THREAT_CLASSIFIED = "ml.threat_classified"
    CORRELATED_ALERT = "siem.correlated_alert"
    PLAYBOOK_TRIGGERED = "soar.playbook_triggered"
    PLAYBOOK_COMPLETE = "soar.playbook_complete"
    POLICY_PUSHED = "ctrl.policy_pushed"

    # Management plane
    POLICY_AUTHORED = "policy.authored"
    POLICY_VALIDATED = "policy.validated"
    POLICY_APPROVED = "policy.approved"
    POLICY_DEPLOYED = "policy.deployed"

    # SIEM / SOC
    INCIDENT_CREATED = "soc.incident_created"
    INCIDENT_UPDATED = "soc.incident_updated"
    AUDIT = "audit.entry"


@dataclass
class Event:
    """A single normalised security event (CEEF-style)."""

    type: EventType
    source: str
    severity: Severity = Severity.INFO
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts,
            "type": self.type.value,
            "source": self.source,
            "severity": self.severity.value,
            "message": self.message,
            "data": self.data,
        }


class EventBus:
    """In-memory pub/sub. Subscribers can filter by event type."""

    def __init__(self) -> None:
        self._subs: list[tuple[Callable[[Event], None], set[EventType] | None]] = []
        self._history: list[Event] = []

    def subscribe(
        self,
        handler: Callable[[Event], None],
        types: list[EventType] | None = None,
    ) -> None:
        self._subs.append((handler, set(types) if types else None))

    def publish(self, event: Event) -> None:
        self._history.append(event)
        for handler, filt in self._subs:
            if filt is None or event.type in filt:
                handler(event)

    @property
    def history(self) -> list[Event]:
        return list(self._history)

    def clear(self) -> None:
        self._history.clear()
