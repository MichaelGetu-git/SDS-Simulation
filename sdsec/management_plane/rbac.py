"""Role-based access control for the Management Console."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Role:
    name: str
    permissions: set[str] = field(default_factory=set)


@dataclass
class User:
    username: str
    full_name: str
    roles: set[str] = field(default_factory=set)


class RBACManager:
    """Diagram 01 — Management Plane → RBAC Manager."""

    DEFAULT_ROLES = {
        "soc_l1": {"alert.view", "incident.create"},
        "soc_l2": {"alert.view", "incident.create", "incident.update", "policy.simulate"},
        "ciso": {
            "alert.view",
            "incident.create",
            "incident.update",
            "policy.simulate",
            "policy.approve",
            "policy.deploy",
            "compliance.view",
            "compliance.attest",
        },
        "policy_author": {"policy.author", "policy.simulate", "policy.submit"},
        "auditor": {"audit.view", "compliance.view"},
        "admin": {"*"},  # superuser
    }

    def __init__(self) -> None:
        self.roles: dict[str, Role] = {
            n: Role(n, set(p)) for n, p in self.DEFAULT_ROLES.items()
        }
        self.users: dict[str, User] = {}
        # Seed a few users for the simulation
        self.add_user(User("alice", "Alice Adeyemi", {"ciso"}))
        self.add_user(User("bob", "Bob Bello", {"soc_l2"}))
        self.add_user(User("eve", "Eve Eze", {"soc_l1"}))
        self.add_user(User("dave", "Dave Daniels", {"policy_author"}))

    def add_user(self, user: User) -> None:
        self.users[user.username] = user

    def can(self, username: str, permission: str) -> bool:
        user = self.users.get(username)
        if not user:
            return False
        for role_name in user.roles:
            role = self.roles.get(role_name)
            if not role:
                continue
            if "*" in role.permissions or permission in role.permissions:
                return True
        return False

    def list_users(self) -> list[dict]:
        return [
            {"username": u.username, "name": u.full_name, "roles": sorted(u.roles)}
            for u in self.users.values()
        ]
