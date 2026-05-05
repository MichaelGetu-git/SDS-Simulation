"""IAM / AD / PAM stand-in for the protected network."""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..events import Event, EventBus, EventType, Severity


@dataclass
class Account:
    username: str
    full_name: str
    password_hash: str  # mock — never store real
    mfa_enabled: bool = False
    suspended: bool = False
    last_login: float = 0.0


class IAM:
    """AD/LDAP-style identity provider with MFA + lockout."""

    def __init__(self, bus: EventBus) -> None:
        self.bus = bus
        self.accounts: dict[str, Account] = {}
        self._seed()

    def _seed(self) -> None:
        seed = [
            ("j.smith", "John Smith", "hash_correct_horse"),
            ("admin_r.obi", "Robert Obi (Admin)", "hash_pam_admin"),
            ("a.adeyemi", "Alice Adeyemi (CISO)", "hash_ciso"),
            ("b.bello", "Bob Bello (SOC L2)", "hash_soc"),
        ]
        for u, n, h in seed:
            self.accounts[u] = Account(u, n, h, mfa_enabled=False)

    def authenticate(self, username: str, password_hash: str, src_ip: str) -> bool:
        acct = self.accounts.get(username)
        ok = bool(acct) and not acct.suspended and acct.password_hash == password_hash
        if ok:
            acct.last_login = time.time()
            self.bus.publish(
                Event(
                    type=EventType.AUTH_SUCCESS,
                    source="IAM",
                    severity=Severity.INFO,
                    message=f"Auth OK — {username} from {src_ip}",
                    data={"user": username, "src_ip": src_ip},
                )
            )
        else:
            self.bus.publish(
                Event(
                    type=EventType.AUTH_FAIL,
                    source="IAM",
                    severity=Severity.LOW,
                    message=f"Auth FAIL — {username} from {src_ip}",
                    data={"user": username, "src_ip": src_ip},
                )
            )
        return ok

    def enforce_mfa(self, username: str) -> bool:
        if username in self.accounts:
            self.accounts[username].mfa_enabled = True
            self.bus.publish(
                Event(
                    type=EventType.MFA_ENFORCED,
                    source="IAM",
                    severity=Severity.MEDIUM,
                    message=f"MFA step-up enforced for {username}",
                    data={"user": username},
                )
            )
            return True
        return False

    def suspend(self, username: str) -> bool:
        if username in self.accounts:
            self.accounts[username].suspended = True
            self.bus.publish(
                Event(
                    type=EventType.ACCOUNT_SUSPENDED,
                    source="IAM",
                    severity=Severity.HIGH,
                    message=f"Account suspended — {username}",
                    data={"user": username},
                )
            )
            return True
        return False

    def stats(self) -> dict:
        return {
            "accounts": len(self.accounts),
            "mfa_enabled": sum(1 for a in self.accounts.values() if a.mfa_enabled),
            "suspended": sum(1 for a in self.accounts.values() if a.suspended),
        }
