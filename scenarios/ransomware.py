"""Scenario C — Ransomware Lateral Movement (MITRE T1021/T1486).

Simulates ransomware infecting an endpoint, making lateral SMB sweeps, and hitting C2 servers.
"""
from __future__ import annotations

from sdsec.orchestrator import SDSecPlatform
from sdsec.events import Event, EventType, Severity


def run(platform: SDSecPlatform | None = None, infected_endpoint: str = "ws-john-smith",
        c2_ip: str = "185.15.22.99", lateral_targets: int = 5) -> SDSecPlatform:
    """Execute the ransomware lateral movement scenario end-to-end."""
    p = platform or SDSecPlatform()

    # 1. Anomalous encryption activity is detected (EDR endpoint telemetry)
    p.bus.publish(Event(
        type=EventType.EDR_TELEMETRY,
        source="EDR",
        severity=Severity.HIGH,
        message=f"Mass file encryption detected on {infected_endpoint}",
        data={"device": infected_endpoint, "action": "encrypt_sweep"}
    ))

    # 2. Lateral Movement (SMB sweeps across the subnet) — payload carries
    #    a known IOC ("mimikatz") so the vIDS signature engine fires.
    for i in range(lateral_targets):
        target = f"192.168.1.{50+i}"
        p.vids.inspect(
            f"SMB lateral sweep payload (mimikatz + cmd.exe) from {infected_endpoint}",
            src=infected_endpoint,
            dst=target,
        )

    # 3. Call out to C2 server for encryption keys — record suspicious egress
    p.bus.publish(Event(
        type=EventType.LARGE_OUTBOUND,
        source="vFW-01",
        severity=Severity.HIGH,
        message=f"Suspicious C2 beacon {infected_endpoint} → {c2_ip}:443 (POST /api/keyex)",
        data={
            "src": infected_endpoint,
            "dst": c2_ip,
            "dst_port": 443,
            "proto": "TCP",
            "indicator": "ransomware_c2",
        },
    ))

    # 4. Trigger the SOAR Playbook
    # In a real environment, the Correlator would tie the EDR alert + IDS SMB sweep + FW C2 traffic
    # We simulate the Correlator firing the SOAR automation:
    p.soar.ransomware_response(infected_device=infected_endpoint, c2_ip=c2_ip)

    # 5. SOC Analyst follow-up manually resolving step
    # P1 ticket is created by SOAR
    inc_ids = [k for k, v in p.alert_mgr.incidents.items() if "Ransomware" in v.summary]
    if inc_ids:
        inc_id = inc_ids[-1]
        p.alert_mgr.update_incident(inc_id, "investigation", f"Forensic snapshot extracted. Scope limited to {infected_endpoint}.")
        p.alert_mgr.update_incident(inc_id, "containment", f"Lateral movement halted via Micro-segmentation. C2 IP blocked.")

    return p


if __name__ == "__main__":
    plat = run()
    print(f"Scenario C complete — {len(plat.bus.history)} events emitted")
