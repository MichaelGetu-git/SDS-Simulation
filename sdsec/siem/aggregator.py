"""Log Aggregator + Event Correlator + Alert Manager + Forensic Store.

Single module rather than four — they share state. Diagrams 01, 06.
"""
from __future__ import annotations

import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field

from ..events import Event, EventBus, EventType, Severity


@dataclass
class Incident:
    incident_id: str
    severity: str  # P1 | P2 | P3 | P4
    summary: str
    created_at: float
    state: str = "open"  # open | investigating | contained | closed
    timeline: list[dict] = field(default_factory=list)
    assigned: str = "soc_l1"


class LogAggregator:
    """Diagram 01 — SIEM Layer → Log Aggregator (Kafka/Logstash stand-in)."""

    def __init__(self, bus: EventBus, max_events: int = 10_000) -> None:
        self.bus = bus
        self.events: deque[Event] = deque(maxlen=max_events)
        bus.subscribe(self._collect)

    def _collect(self, event: Event) -> None:
        # Aggregate everything from data plane + control plane
        self.events.append(event)


class EventCorrelator:
    """Sliding-window correlation rules."""

    def __init__(
        self,
        bus: EventBus,
        ml,  # MLEngine
        intel,  # ThreatIntelDB
    ) -> None:
        self.bus = bus
        self.ml = ml
        self.intel = intel
        # Track auth fails per src_ip for brute-force detection
        self._fails: dict[str, list[float]] = defaultdict(list)
        bus.subscribe(self._on_auth_fail, [EventType.AUTH_FAIL])
        bus.subscribe(self._on_large_outbound, [EventType.LARGE_OUTBOUND])
        bus.subscribe(self._on_dlp_violation, [EventType.DLP_VIOLATION])

    def _on_auth_fail(self, event: Event) -> None:
        src = event.data.get("src_ip", "?")
        self._fails[src].append(event.ts)
        # 5 fails in 60s window
        cutoff = time.time() - 60
        self._fails[src] = [t for t in self._fails[src] if t >= cutoff]
        if len(self._fails[src]) >= 5:
            user = event.data.get("user", "?")
            self.bus.publish(
                Event(
                    type=EventType.AUTH_THRESHOLD_EXCEEDED,
                    source="Correlator",
                    severity=Severity.HIGH,
                    message=f"Threshold exceeded — {len(self._fails[src])} fails in 60s from {src}",
                    data={"src_ip": src, "user": user, "count": len(self._fails[src])},
                )
            )
            # ML classify
            verdict = self.ml.classify(
                user=user,
                event_window={
                    "hour": time.localtime().tm_hour,
                    "logins": len(self._fails[src]) + 5,
                    "bytes_out_mb": 0.5,
                    "query_rows": 0,
                    "fail_ratio": 0.95,
                },
            )
            sev = Severity.CRITICAL if verdict.risk_score >= 90 else Severity.HIGH
            self.bus.publish(
                Event(
                    type=EventType.CORRELATED_ALERT,
                    source="Correlator",
                    severity=sev,
                    message=f"CORRELATED: {verdict.threat_class} (risk={verdict.risk_score})",
                    data={
                        "threat_class": verdict.threat_class,
                        "confidence": verdict.confidence,
                        "risk_score": verdict.risk_score,
                        "src_ip": src,
                        "user": user,
                    },
                )
            )
            self._fails[src].clear()

    def _on_large_outbound(self, event: Event) -> None:
        src = event.data.get("src", "?")
        dst = event.data.get("dst", "?")
        bytes_count = event.data.get("bytes", 0)
        verdict = self.ml.classify(
            user=event.data.get("user", "unknown"),
            event_window={
                "hour": time.localtime().tm_hour,
                "logins": 1,
                "bytes_out_mb": bytes_count / (1024 * 1024),
                "query_rows": event.data.get("query_rows", 0),
                "fail_ratio": 0.0,
            },
        )
        if verdict.threat_class == "data_exfiltration":
            self.bus.publish(
                Event(
                    type=EventType.CORRELATED_ALERT,
                    source="Correlator",
                    severity=Severity.CRITICAL,
                    message=f"CORRELATED: data_exfiltration (risk={verdict.risk_score})",
                    data={
                        "threat_class": "data_exfiltration",
                        "confidence": verdict.confidence,
                        "risk_score": verdict.risk_score,
                        "user": event.data.get("user", "?"),
                        "device_id": event.data.get("device_id", "?"),
                        "dst_ip": dst,
                        "bytes": bytes_count,
                    },
                )
            )

    def _on_dlp_violation(self, event: Event) -> None:
        if event.severity == Severity.CRITICAL:
            self.bus.publish(
                Event(
                    type=EventType.CORRELATED_ALERT,
                    source="Correlator",
                    severity=Severity.CRITICAL,
                    message=f"CORRELATED: DLP violation × {event.data.get('count', 0)}",
                    data={
                        "threat_class": "dlp_breach",
                        "user": event.data.get("user", "?"),
                        "channel": event.data.get("channel", "?"),
                    },
                )
            )


class AlertManager:
    """Severity scoring + ticket creation + PagerDuty/Slack stand-in."""

    def __init__(self, bus: EventBus) -> None:
        self.bus = bus
        self.incidents: dict[str, Incident] = {}
        self.notifications: list[dict] = []
        bus.subscribe(self._on_correlated_alert, [EventType.CORRELATED_ALERT])

    def _on_correlated_alert(self, event: Event) -> None:
        severity_map = {
            Severity.CRITICAL: "P1",
            Severity.HIGH: "P2",
            Severity.MEDIUM: "P3",
            Severity.LOW: "P4",
            Severity.INFO: "P4",
        }
        sev = severity_map.get(event.severity, "P3")
        self.notifications.append(
            {"ts": event.ts, "channel": "pagerduty+slack", "severity": sev, "msg": event.message}
        )

    def create_incident(self, severity: str, summary: str, assigned: str = "soc_l2") -> str:
        inc_id = f"INC-{time.strftime('%Y%m%d')}-{uuid.uuid4().hex[:4].upper()}"
        inc = Incident(
            incident_id=inc_id,
            severity=severity,
            summary=summary,
            created_at=time.time(),
            assigned=assigned,
        )
        inc.timeline.append({"ts": time.time(), "phase": "detection", "note": "Incident opened"})
        self.incidents[inc_id] = inc
        self.bus.publish(
            Event(
                type=EventType.INCIDENT_CREATED,
                source="AlertManager",
                severity=Severity.HIGH if severity in ("P1", "P2") else Severity.MEDIUM,
                message=f"Incident {inc_id} ({severity}) — {summary}",
                data={"incident_id": inc_id, "severity": severity},
            )
        )
        return inc_id

    def update_incident(self, inc_id: str, phase: str, note: str) -> None:
        if inc_id in self.incidents:
            self.incidents[inc_id].timeline.append(
                {"ts": time.time(), "phase": phase, "note": note}
            )
            self.bus.publish(
                Event(
                    type=EventType.INCIDENT_UPDATED,
                    source="AlertManager",
                    severity=Severity.INFO,
                    message=f"{inc_id} → {phase}: {note}",
                    data={"incident_id": inc_id, "phase": phase},
                )
            )


@dataclass
class ForensicSnapshot:
    snapshot_id: str
    ts: float
    user: str
    device: str
    artifacts: list[str]


class ForensicStore:
    """Evidence preservation with chain-of-custody (mocked)."""

    def __init__(self, bus: EventBus) -> None:
        self.bus = bus
        self.snapshots: list[ForensicSnapshot] = []

    def snapshot(self, user: str, device: str) -> ForensicSnapshot:
        snap = ForensicSnapshot(
            snapshot_id=f"FS-{uuid.uuid4().hex[:6].upper()}",
            ts=time.time(),
            user=user,
            device=device,
            artifacts=["memory.dump", "disk.img", "network.pcap", "auth.log"],
        )
        self.snapshots.append(snap)
        return snap
