"""Compliance Framework — multi-regulation control mapping & continuous
monitoring (diagram 07).
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Control:
    control_id: str
    name: str
    description: str
    frameworks: list[str]  # which regs it covers
    implemented: bool = False
    last_tested: str = ""
    score: float = 0.0  # 0.0–1.0


# Curated control catalogue — small but realistic
CONTROL_CATALOGUE: list[Control] = [
    Control("AC-01", "Multi-factor authentication for privileged users",
            "Force MFA for any account with elevated privileges",
            ["PCI-DSS-8.4", "GDPR-32", "DORA-9.4", "FFIEC-AUTH"]),
    Control("AC-02", "Role-based access control (least privilege)",
            "Permissions assigned only to job role minimum",
            ["PCI-DSS-7.1", "GDPR-32", "NDPC-25"]),
    Control("DP-01", "Encryption of cardholder data at rest",
            "AES-256 minimum for stored CHD",
            ["PCI-DSS-3.4"]),
    Control("DP-02", "Encryption of customer data in transit",
            "TLS 1.3 / IPSec for all external links",
            ["PCI-DSS-4.1", "GDPR-32", "SWIFT-CSCF-2.3"]),
    Control("DP-03", "Data Loss Prevention enforced on egress",
            "Block PAN/PII/secrets leaving the perimeter",
            ["PCI-DSS-3.4", "GDPR-25", "NDPC-26"]),
    Control("NW-01", "Network segmentation & micro-segmentation",
            "Cardholder zone isolated from corporate LAN",
            ["PCI-DSS-1.2", "DORA-9", "SWIFT-CSCF-1.1"]),
    Control("NW-02", "Next-gen firewall with stateful inspection",
            "Default-deny ingress at perimeter",
            ["PCI-DSS-1.2", "FFIEC-NW"]),
    Control("LG-01", "Centralised, immutable audit logging",
            "12-month retention, hash-chained integrity",
            ["PCI-DSS-10", "GDPR-5", "NDPC-32"]),
    Control("VM-01", "Vulnerability scanning & patch SLA",
            "CVSS ≥7 patched within 48h",
            ["PCI-DSS-6.2", "DORA-9.5"]),
    Control("IR-01", "24×7 SOC with incident response runbooks",
            "Documented IR with MTTR targets",
            ["PCI-DSS-12.10", "DORA-17", "CBN-RBCF-IR"]),
    Control("IR-02", "GDPR 72-hour breach notification capability",
            "Automated DPO escalation on personal-data breach",
            ["GDPR-33", "NDPC-32"]),
    Control("BC-01", "Business continuity & DR testing (annual)",
            "RTO/RPO targets validated each year",
            ["DORA-11", "FFIEC-BCP", "CBN-BCM"]),
    Control("TI-01", "Threat intelligence integration",
            "Live STIX/TAXII feed into SDSec controller",
            ["DORA-13", "FFIEC-TI"]),
    Control("TR-01", "Annual security awareness training",
            "All staff complete with ≥80% pass",
            ["PCI-DSS-12.6", "GDPR-39", "NDPC"]),
    Control("ZT-01", "Zero-Trust architecture for critical assets",
            "Never trust, always verify — IAM + device posture",
            ["DORA-9", "SWIFT-CSCF-2.4"]),
]


@dataclass
class FrameworkResult:
    framework: str
    controls_total: int
    controls_implemented: int
    coverage: float
    failing_controls: list[str] = field(default_factory=list)


class ComplianceFramework:
    """Continuous compliance monitor — diagram 07."""

    def __init__(self) -> None:
        self.controls: dict[str, Control] = {c.control_id: c for c in CONTROL_CATALOGUE}

    def attest(self, control_id: str, implemented: bool, score: float, tested_on: str) -> None:
        c = self.controls.get(control_id)
        if not c:
            return
        c.implemented = implemented
        c.score = max(0.0, min(1.0, score))
        c.last_tested = tested_on

    def evaluate_framework(self, framework_prefix: str) -> FrameworkResult:
        """E.g. evaluate_framework('PCI-DSS') aggregates all PCI controls."""
        relevant = [
            c for c in self.controls.values()
            if any(f.startswith(framework_prefix) for f in c.frameworks)
        ]
        if not relevant:
            return FrameworkResult(framework_prefix, 0, 0, 0.0)
        impl = [c for c in relevant if c.implemented]
        failing = [c.control_id for c in relevant if not c.implemented or c.score < 0.7]
        coverage = sum(c.score for c in impl) / len(relevant) if relevant else 0
        return FrameworkResult(
            framework=framework_prefix,
            controls_total=len(relevant),
            controls_implemented=len(impl),
            coverage=round(coverage, 3),
            failing_controls=failing,
        )

    def all_frameworks(self) -> list[FrameworkResult]:
        return [
            self.evaluate_framework(f)
            for f in ["PCI-DSS", "GDPR", "DORA", "FFIEC", "CBN", "NDPC", "SWIFT"]
        ]

    def overall_score(self) -> float:
        results = self.all_frameworks()
        if not results:
            return 0.0
        return round(sum(r.coverage for r in results) / len(results), 3)
