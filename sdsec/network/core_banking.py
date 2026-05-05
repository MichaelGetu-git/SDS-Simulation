"""Core Banking System (T24/Finacle-style) — protected asset."""
from __future__ import annotations

import random
import time
from dataclasses import dataclass

from ..events import Event, EventBus, EventType, Severity


@dataclass
class Customer:
    customer_id: int
    name: str
    bvn: str
    account_number: str
    pan: str  # primary account number / card
    email: str
    balance_ngn: float


class CoreBankingSystem:
    """Synthetic customer DB + audit hooks for the simulation."""

    def __init__(self, bus: EventBus, n_customers: int = 50_000) -> None:
        self.bus = bus
        self.n_customers = n_customers
        self.customers: list[Customer] = []
        self._generate(n_customers)

    def _generate(self, n: int) -> None:
        random.seed(2025)
        first = ["Adaeze", "Babatunde", "Chinedu", "Damilola", "Ebere", "Folake", "Gbemi"]
        last = ["Okafor", "Adeyemi", "Bello", "Eze", "Obi", "Lawal", "Akande"]
        # Generate just a sample — full 50K only for the count
        for i in range(min(n, 5_000)):
            self.customers.append(
                Customer(
                    customer_id=100000 + i,
                    name=f"{random.choice(first)} {random.choice(last)}",
                    bvn=f"{random.randint(10**10, 10**11 - 1):011d}",
                    account_number=f"{random.randint(10**9, 10**10 - 1):010d}",
                    pan=f"5432{random.randint(10**11, 10**12 - 1):012d}"[:16],
                    email=f"user{i}@example.ng",
                    balance_ngn=round(random.uniform(1_000, 5_000_000), 2),
                )
            )

    def query(self, user: str, sql_like: str, limit: int) -> list[Customer]:
        rows = self.customers[: min(limit, len(self.customers))]
        # Audit huge queries
        if limit > 1000:
            self.bus.publish(
                Event(
                    type=EventType.LARGE_QUERY,
                    source="CoreBanking",
                    severity=Severity.MEDIUM,
                    message=f"Large query by {user} — {len(rows)} rows ({sql_like[:60]})",
                    data={"user": user, "rows": len(rows), "query": sql_like[:120]},
                )
            )
        return rows

    def export_payload(self, rows: list[Customer]) -> str:
        """Serialise rows as a CSV-like blob (used by exfil scenario)."""
        lines = ["customer_id,name,bvn,account_number,pan,email,balance"]
        for c in rows:
            lines.append(f"{c.customer_id},{c.name},{c.bvn},{c.account_number},{c.pan},{c.email},{c.balance_ngn}")
        return "\n".join(lines)

    def stats(self) -> dict:
        return {
            "system": "T24-clone (sim)",
            "total_customers": self.n_customers,
            "loaded_sample": len(self.customers),
        }
