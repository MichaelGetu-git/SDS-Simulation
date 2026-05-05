"""Scenario B — Insider Data Exfiltration (MITRE T1052).

Mirrors diagram 03 step-for-step:
  • off-hours large DB query
  • large outbound HTTPS to external IP
  • Correlator + ML flag exfil
  • SOAR isolates ws, suspends account, preserves forensics
  • GDPR 72h clock starts
"""
from __future__ import annotations

from sdsec.events import Event, EventType, Severity
from sdsec.orchestrator import SDSecPlatform


def run(
    platform: SDSecPlatform | None = None,
    insider_user: str = "admin_r.obi",
    device_id: str = "ws-admin-obi",
    exfil_dst: str = "203.45.67.89",
    rows: int = 50_000,
) -> SDSecPlatform:
    p = platform or SDSecPlatform()

    # Establish an insider baseline — moderate activity in office hours
    p.ml.update_user_baseline(
        insider_user,
        samples=[
            {"hour": 14, "logins": 4, "bytes_out_mb": 3.2, "query_rows": 50, "fail_ratio": 0.01},
            {"hour": 15, "logins": 3, "bytes_out_mb": 2.7, "query_rows": 80, "fail_ratio": 0.0},
            {"hour": 11, "logins": 2, "bytes_out_mb": 1.9, "query_rows": 30, "fail_ratio": 0.0},
        ],
    )

    # 1) Insider issues a large off-hours DB query
    rows_returned = p.cbs.query(
        user=insider_user,
        sql_like="SELECT * FROM customers",
        limit=rows,
    )
    payload = p.cbs.export_payload(rows_returned)

    # 2) Outbound transfer attempt — vDLP inspects, vFW logs egress size
    bytes_count = len(payload) * 2  # rough — duplicated for "headers + framing"
    # Use a mid-large transfer to ensure detection
    bytes_count = max(bytes_count, 450 * 1024 * 1024)
    # DLP first
    p.vdlp.inspect_payload(payload[: 2 * 1024 * 1024], user=insider_user, channel=f"https→{exfil_dst}")
    # Firewall sees the volume — DPI fires LARGE_OUTBOUND event
    p.bus.publish(
        Event(
            type=EventType.LARGE_OUTBOUND,
            source="vFW-01",
            severity=Severity.HIGH,
            message=f"450 MB outbound {insider_user} → {exfil_dst}",
            data={
                "src": insider_user,
                "user": insider_user,
                "dst": exfil_dst,
                "bytes": bytes_count,
                "device_id": device_id,
                "query_rows": rows,
            },
        )
    )

    # 3) Correlator + ML run in subscribers — generates CORRELATED_ALERT
    #    Controller listens and triggers INSIDER_EXFIL_RESPONSE_v1 playbook.

    # 4) Manual SOC follow-up
    inc_id = p.alert_mgr.create_incident(
        severity="P1",
        summary=f"Insider exfil — {insider_user} → {exfil_dst} (~{bytes_count // (1024 * 1024)} MB)",
        assigned="soc_l3",
    )
    p.alert_mgr.update_incident(inc_id, "containment", "Workstation isolated, account suspended")
    p.alert_mgr.update_incident(inc_id, "investigation", "Forensic snapshot preserved; chain-of-custody started")
    p.alert_mgr.update_incident(inc_id, "regulatory", "GDPR 72h clock started; DPO + Legal notified")
    p.alert_mgr.update_incident(inc_id, "eradication", "Compromised creds revoked, IOCs blocked globally")

    return p


if __name__ == "__main__":
    plat = run()
    print(f"\n✓ Scenario B complete — {len(plat.bus.history)} events emitted")
    print(f"  Quarantined endpoints: {plat.vnac.stats()['quarantined']}")
    print(f"  Suspended accounts: {plat.iam.stats()['suspended']}")
    print(f"  Forensic snapshots: {len(plat.forensic.snapshots)}")
