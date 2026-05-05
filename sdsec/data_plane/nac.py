"""Virtual NAC — 802.1X-style endpoint posture & quarantine."""
from __future__ import annotations

from ..events import Event, EventBus, EventType, Severity


class VirtualNAC:
    """Network Access Control. Diagram 01 — Data Plane → vNAC."""

    QUARANTINE_VLAN = 999

    def __init__(self, bus: EventBus, name: str = "vNAC-01") -> None:
        self.bus = bus
        self.name = name
        self.endpoints: dict[str, dict] = {}  # device_id -> posture info
        self.quarantined: set[str] = set()

    def register(self, device_id: str, owner: str, posture: str = "compliant") -> None:
        self.endpoints[device_id] = {
            "owner": owner,
            "posture": posture,
            "vlan": 100,
        }

    def quarantine(self, device_id: str, reason: str) -> bool:
        if device_id not in self.endpoints:
            return False
        self.endpoints[device_id]["vlan"] = self.QUARANTINE_VLAN
        self.endpoints[device_id]["posture"] = "quarantined"
        self.quarantined.add(device_id)
        self.bus.publish(
            Event(
                type=EventType.DEVICE_QUARANTINED,
                source=self.name,
                severity=Severity.HIGH,
                message=f"Device {device_id} → VLAN {self.QUARANTINE_VLAN} ({reason})",
                data={"device_id": device_id, "reason": reason, "vlan": self.QUARANTINE_VLAN},
            )
        )
        return True

    def release(self, device_id: str) -> None:
        if device_id in self.endpoints:
            self.endpoints[device_id]["vlan"] = 100
            self.endpoints[device_id]["posture"] = "compliant"
            self.quarantined.discard(device_id)

    def stats(self) -> dict:
        return {
            "name": self.name,
            "endpoints": len(self.endpoints),
            "quarantined": len(self.quarantined),
        }
