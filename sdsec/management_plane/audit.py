"""Tamper-evident audit logger (Management Plane).

Hash-chains every entry so any tampering breaks verification — a stand-in
for the immutable / WORM compliance store referenced in diagram 01.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field


@dataclass
class AuditEntry:
    seq: int
    ts: float
    actor: str
    action: str
    resource: str
    outcome: str
    metadata: dict
    prev_hash: str
    hash: str = ""


class AuditLogger:
    """Append-only, hash-chained log."""

    GENESIS = "0" * 64

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    def _hash(self, entry: AuditEntry) -> str:
        payload = {
            "seq": entry.seq,
            "ts": entry.ts,
            "actor": entry.actor,
            "action": entry.action,
            "resource": entry.resource,
            "outcome": entry.outcome,
            "metadata": entry.metadata,
            "prev_hash": entry.prev_hash,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()

    def log(
        self,
        actor: str,
        action: str,
        resource: str,
        outcome: str = "success",
        metadata: dict | None = None,
    ) -> AuditEntry:
        prev = self._entries[-1].hash if self._entries else self.GENESIS
        entry = AuditEntry(
            seq=len(self._entries) + 1,
            ts=time.time(),
            actor=actor,
            action=action,
            resource=resource,
            outcome=outcome,
            metadata=metadata or {},
            prev_hash=prev,
        )
        entry.hash = self._hash(entry)
        self._entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        prev = self.GENESIS
        for e in self._entries:
            if e.prev_hash != prev:
                return False
            recomputed = self._hash(e)
            if recomputed != e.hash:
                return False
            prev = e.hash
        return True

    @property
    def entries(self) -> list[dict]:
        return [asdict(e) for e in self._entries]

    def __len__(self) -> int:
        return len(self._entries)
