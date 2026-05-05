"""Threat Intelligence Database — IOCs, TTPs, CVEs.

Loads STIX-style indicators (mocked). Diagram 01 — Control Plane → TDB.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class IOCType(str, Enum):
    IP = "ipv4-addr"
    DOMAIN = "domain"
    HASH_SHA256 = "file:hashes.SHA-256"
    URL = "url"


@dataclass
class IOC:
    value: str
    ioc_type: IOCType
    threat: str  # e.g. "APT-Lazarus", "LockBit-3"
    confidence: int = 80  # 0–100
    first_seen: str = "2025-01-01"
    tags: list[str] = field(default_factory=list)


@dataclass
class TTP:
    """MITRE ATT&CK technique."""

    technique_id: str  # e.g. "T1110"
    name: str
    tactic: str  # e.g. "Credential Access"
    description: str


# Seed indicators for the simulation
SEED_IOCS = [
    IOC("192.168.1.200", IOCType.IP, "Brute-force botnet", 95, "2025-03-12", ["bruteforce", "C2"]),
    IOC("203.45.67.89", IOCType.IP, "Data exfil sink", 88, "2025-04-02", ["exfil", "dropbox-proxy"]),
    IOC("evil.example.com", IOCType.DOMAIN, "Phishing kit", 91, "2025-02-20", ["phishing"]),
    IOC("a3f2c1...", IOCType.HASH_SHA256, "LockBit-3 ransomware", 99, "2025-01-15", ["ransomware"]),
]

SEED_TTPS = [
    TTP("T1110", "Brute Force", "Credential Access", "Adversaries use brute-force to gain access"),
    TTP("T1052", "Exfiltration Over Physical Medium", "Exfiltration", "Bulk data transfer to external host"),
    TTP("T1566", "Phishing", "Initial Access", "Spearphishing with link/attachment"),
    TTP("T1486", "Data Encrypted for Impact", "Impact", "Encrypt files for ransom"),
    TTP("T1003", "OS Credential Dumping", "Credential Access", "Mimikatz / LSASS dump"),
]


class ThreatIntelDB:
    def __init__(self) -> None:
        self.iocs: dict[str, IOC] = {i.value: i for i in SEED_IOCS}
        self.ttps: dict[str, TTP] = {t.technique_id: t for t in SEED_TTPS}

    def add_ioc(self, ioc: IOC) -> None:
        self.iocs[ioc.value] = ioc

    def lookup(self, value: str) -> IOC | None:
        return self.iocs.get(value)

    def match_ttp(self, technique_id: str) -> TTP | None:
        return self.ttps.get(technique_id)

    def stats(self) -> dict:
        by_type: dict[str, int] = {}
        for i in self.iocs.values():
            by_type[i.ioc_type.value] = by_type.get(i.ioc_type.value, 0) + 1
        return {
            "total_iocs": len(self.iocs),
            "ttps": len(self.ttps),
            "by_type": by_type,
        }
