"""Virtual Next-Gen Firewall (vFW) — Data Plane.

Stateful rule engine. Rules are pushed from the SDSec Controller via the
Southbound Interface (NETCONF/REST per diagram 01).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Literal

from ..events import Event, EventBus, EventType, Severity

Action = Literal["allow", "drop", "alert", "log"]


@dataclass
class FirewallRule:
    rule_id: str
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    proto: str | None = None
    action: Action = "allow"
    priority: int = 100
    expires_at: float | None = None
    description: str = ""

    def matches(self, packet: dict) -> bool:
        if self.expires_at and time.time() > self.expires_at:
            return False
        if self.src_ip and self.src_ip != "*" and packet.get("src_ip") != self.src_ip:
            return False
        if self.dst_ip and self.dst_ip != "*" and packet.get("dst_ip") != self.dst_ip:
            return False
        if self.dst_port and packet.get("dst_port") != self.dst_port:
            return False
        if self.proto and self.proto != "*" and packet.get("proto") != self.proto:
            return False
        return True


class VirtualFirewall:
    """Stateful packet filter. Diagram 01 — Data Plane → vFirewall."""

    def __init__(self, bus: EventBus, name: str = "vFW-01") -> None:
        self.bus = bus
        self.name = name
        self.rules: list[FirewallRule] = []
        self.connection_count = 0
        self.dropped_count = 0

    def push_rule(self, rule: FirewallRule) -> None:
        """Southbound rule push from controller."""
        self.rules.append(rule)
        self.rules.sort(key=lambda r: r.priority)
        self.bus.publish(
            Event(
                type=EventType.POLICY_PUSHED,
                source=self.name,
                severity=Severity.INFO,
                message=f"Rule {rule.rule_id} installed: {rule.action} {rule.src_ip or '*'}",
                data={"rule_id": rule.rule_id, "action": rule.action},
            )
        )

    def remove_rule(self, rule_id: str) -> bool:
        before = len(self.rules)
        self.rules = [r for r in self.rules if r.rule_id != rule_id]
        return len(self.rules) < before

    def evaluate(self, packet: dict) -> Action:
        for rule in self.rules:
            if rule.matches(packet):
                self.connection_count += 1
                if rule.action == "drop":
                    self.dropped_count += 1
                    self.bus.publish(
                        Event(
                            type=EventType.PACKET_DROP,
                            source=self.name,
                            severity=Severity.LOW,
                            message=f"Dropped {packet.get('src_ip')} → {packet.get('dst_ip')}:{packet.get('dst_port')}",
                            data={"packet": packet, "rule_id": rule.rule_id},
                        )
                    )
                else:
                    self.bus.publish(
                        Event(
                            type=EventType.PACKET_ALLOW,
                            source=self.name,
                            severity=Severity.INFO,
                            message=f"Allowed {packet.get('src_ip')} → {packet.get('dst_ip')}",
                            data={"packet": packet, "rule_id": rule.rule_id},
                        )
                    )
                return rule.action
        # Default allow (open network) — banking would default-deny in prod
        self.connection_count += 1
        self.bus.publish(
            Event(
                type=EventType.PACKET_ALLOW,
                source=self.name,
                severity=Severity.INFO,
                message=f"No-rule allow {packet.get('src_ip')}",
                data={"packet": packet},
            )
        )
        return "allow"

    def detect_large_outbound(self, src: str, dst: str, bytes_count: int) -> None:
        """DPI hook used by the exfil scenario."""
        if bytes_count > 100 * 1024 * 1024:  # > 100 MB
            self.bus.publish(
                Event(
                    type=EventType.LARGE_OUTBOUND,
                    source=self.name,
                    severity=Severity.HIGH,
                    message=f"Large outbound transfer {src} → {dst} ({bytes_count // (1024 * 1024)} MB)",
                    data={"src": src, "dst": dst, "bytes": bytes_count},
                )
            )

    def terminate_connection(self, src: str, dst: str) -> None:
        self.bus.publish(
            Event(
                type=EventType.CONN_TERMINATED,
                source=self.name,
                severity=Severity.HIGH,
                message=f"Connection terminated {src} → {dst}",
                data={"src": src, "dst": dst},
            )
        )

    def stats(self) -> dict:
        return {
            "name": self.name,
            "rules": len(self.rules),
            "connections": self.connection_count,
            "drops": self.dropped_count,
        }
