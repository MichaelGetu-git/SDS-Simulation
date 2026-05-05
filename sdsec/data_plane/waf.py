"""Virtual WAF — OWASP Top-10 rule set."""
from __future__ import annotations

import re

from ..events import Event, EventBus, EventType, Severity


class VirtualWAF:
    """OWASP-style rules. Diagram 01 — Data Plane → vWAF."""

    OWASP_RULES = {
        "A01-broken-access": re.compile(r"(?i)admin|root|/etc/passwd"),
        "A03-injection-sql": re.compile(r"(?i)(union\s+select|or\s+1=1|--\s|;drop\s+table)"),
        "A03-injection-xss": re.compile(r"(?i)(<script|javascript:|onerror=)"),
        "A03-injection-cmd": re.compile(r"(?i)(\|;|`.*`|\$\(.*\))"),
        "A05-misconfig": re.compile(r"(?i)(\.git/|\.env|web\.config)"),
    }

    def __init__(self, bus: EventBus, name: str = "vWAF-01") -> None:
        self.bus = bus
        self.name = name
        self.attack_count = 0

    def inspect_request(
        self,
        method: str,
        path: str,
        body: str = "",
        src_ip: str = "?",
    ) -> tuple[bool, list[str]]:
        """Returns (blocked, list of rule IDs hit)."""
        haystack = f"{method} {path} {body}"
        hits: list[str] = []
        for rule_id, regex in self.OWASP_RULES.items():
            if regex.search(haystack):
                hits.append(rule_id)
                self.attack_count += 1
                self.bus.publish(
                    Event(
                        type=EventType.WEB_ATTACK,
                        source=self.name,
                        severity=Severity.HIGH,
                        message=f"{rule_id} blocked from {src_ip} — {method} {path}",
                        data={
                            "rule": rule_id,
                            "src_ip": src_ip,
                            "method": method,
                            "path": path,
                        },
                    )
                )
        return (bool(hits), hits)

    def stats(self) -> dict:
        return {"name": self.name, "attacks_blocked": self.attack_count}
