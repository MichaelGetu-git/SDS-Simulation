"""Virtual IDS/IPS — signature + heuristic, Suricata-style.

Data Plane — diagram 01 → vIDS/IPS.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..events import Event, EventBus, EventType, Severity


@dataclass
class Signature:
    sig_id: str
    pattern: str
    severity: Severity
    description: str
    category: str  # e.g. "exploit", "scan", "malware"


# A small canned ruleset — enough to demo signature matching
DEFAULT_SIGNATURES: list[Signature] = [
    Signature("SID-1001", r"(?i)union\s+select", Severity.HIGH, "SQL injection — UNION SELECT", "web"),
    Signature("SID-1002", r"(?i)<script[^>]*>", Severity.HIGH, "Cross-site scripting", "web"),
    Signature("SID-1003", r"(?i)nmap|masscan", Severity.MEDIUM, "Network scanner UA", "scan"),
    Signature("SID-1004", r"(?i)cmd\.exe|powershell", Severity.HIGH, "Command shell in payload", "exploit"),
    Signature("SID-1005", r"(?i)mimikatz", Severity.CRITICAL, "Mimikatz signature", "malware"),
    Signature("SID-1006", r"(?i)\.\./\.\.", Severity.HIGH, "Path traversal", "web"),
]


class VirtualIDS:
    def __init__(self, bus: EventBus, name: str = "vIDS-01") -> None:
        self.bus = bus
        self.name = name
        self.signatures: list[Signature] = list(DEFAULT_SIGNATURES)
        self.match_count = 0

    def push_signature(self, sig: Signature) -> None:
        self.signatures.append(sig)
        self.bus.publish(
            Event(
                type=EventType.POLICY_PUSHED,
                source=self.name,
                severity=Severity.INFO,
                message=f"Signature {sig.sig_id} loaded: {sig.description}",
                data={"sig_id": sig.sig_id},
            )
        )

    def inspect(self, payload: str, src: str = "?", dst: str = "?") -> list[Signature]:
        hits: list[Signature] = []
        for sig in self.signatures:
            if re.search(sig.pattern, payload):
                hits.append(sig)
                self.match_count += 1
                self.bus.publish(
                    Event(
                        type=EventType.SIGNATURE_MATCH,
                        source=self.name,
                        severity=sig.severity,
                        message=f"{sig.sig_id} — {sig.description} ({src} → {dst})",
                        data={"sig_id": sig.sig_id, "src": src, "dst": dst, "category": sig.category},
                    )
                )
        return hits

    def stats(self) -> dict:
        return {"name": self.name, "signatures": len(self.signatures), "matches": self.match_count}
