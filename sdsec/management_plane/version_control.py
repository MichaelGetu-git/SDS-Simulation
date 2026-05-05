"""Git-style versioned policy store (in-memory)."""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field


@dataclass
class Commit:
    sha: str
    ts: float
    author: str
    message: str
    snapshot: dict
    parent: str | None = None


@dataclass
class PolicyRepo:
    """Mock VCS — stores immutable commit chain per policy."""

    commits: dict[str, list[Commit]] = field(default_factory=dict)

    def commit(self, policy_id: str, author: str, message: str, snapshot: dict) -> Commit:
        chain = self.commits.setdefault(policy_id, [])
        parent = chain[-1].sha if chain else None
        sha = hashlib.sha1(
            f"{policy_id}{time.time()}{author}{message}{json.dumps(snapshot, sort_keys=True)}".encode()
        ).hexdigest()[:12]
        c = Commit(sha=sha, ts=time.time(), author=author, message=message, snapshot=snapshot, parent=parent)
        chain.append(c)
        return c

    def history(self, policy_id: str) -> list[dict]:
        return [asdict(c) for c in self.commits.get(policy_id, [])]

    def rollback(self, policy_id: str, target_sha: str) -> dict | None:
        for c in self.commits.get(policy_id, []):
            if c.sha == target_sha:
                return c.snapshot
        return None
