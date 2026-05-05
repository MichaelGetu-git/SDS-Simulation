"""Virtual DLP — content inspection for sensitive data egress."""
from __future__ import annotations

import re

from ..events import Event, EventBus, EventType, Severity


class VirtualDLP:
    """Data Loss Prevention. Diagram 01 — Data Plane → vDLP."""

    PATTERNS = {
        # PCI-DSS — primary account number (rough Luhn-ish length match)
        "PAN": re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        # GDPR — email addresses in bulk
        "EMAIL": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
        # Nigerian BVN (11 digits)
        "BVN": re.compile(r"\b\d{11}\b"),
        # SWIFT code
        "SWIFT_CODE": re.compile(r"\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?\b"),
        # Common secrets
        "SECRET_KEY": re.compile(r"(?i)(api[_-]?key|secret|password)\s*[:=]\s*[\w-]{8,}"),
    }

    def __init__(self, bus: EventBus, name: str = "vDLP-01") -> None:
        self.bus = bus
        self.name = name
        self.violations = 0

    def inspect_payload(self, payload: str, user: str, channel: str) -> list[tuple[str, int]]:
        """Returns list of (pattern_name, count) tuples for hits."""
        hits: list[tuple[str, int]] = []
        for name, regex in self.PATTERNS.items():
            matches = regex.findall(payload)
            if matches:
                hits.append((name, len(matches)))
                self.violations += 1
                sev = Severity.CRITICAL if len(matches) >= 100 else Severity.HIGH
                self.bus.publish(
                    Event(
                        type=EventType.DLP_VIOLATION,
                        source=self.name,
                        severity=sev,
                        message=f"DLP: {name} × {len(matches)} via {channel} (user={user})",
                        data={
                            "pattern": name,
                            "count": len(matches),
                            "user": user,
                            "channel": channel,
                        },
                    )
                )
        return hits

    def stats(self) -> dict:
        return {"name": self.name, "violations": self.violations}
