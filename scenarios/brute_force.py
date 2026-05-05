"""Scenario A — Credential Brute Force (MITRE T1110).

Mirrors diagram 03 step-for-step.
"""
from __future__ import annotations

from sdsec.orchestrator import SDSecPlatform


def run(platform: SDSecPlatform | None = None, attacker_ip: str = "192.168.1.200",
        target_user: str = "j.smith", attempts: int = 6) -> SDSecPlatform:
    """Execute the brute-force scenario end-to-end.

    Returns the platform so the caller (CLI / Streamlit) can inspect events.
    """
    p = platform or SDSecPlatform()

    # Pre-existing baseline so the ML engine can flag anomalies
    p.ml.update_user_baseline(
        target_user,
        samples=[
            {"hour": 9, "logins": 3, "bytes_out_mb": 2.0, "query_rows": 0, "fail_ratio": 0.02},
            {"hour": 10, "logins": 4, "bytes_out_mb": 3.1, "query_rows": 0, "fail_ratio": 0.0},
            {"hour": 11, "logins": 2, "bytes_out_mb": 1.4, "query_rows": 0, "fail_ratio": 0.05},
        ],
    )

    # Attacker hammers the login endpoint — IAM rejects each one and
    # publishes auth.fail events. The Correlator counts them; once 5 occur
    # within 60 s it raises CORRELATED_ALERT, which the Controller picks up
    # and dispatches the SOAR brute-force playbook.
    for i in range(attempts):
        p.iam.authenticate(target_user, password_hash=f"wrong_{i}", src_ip=attacker_ip)

    # SOC analyst follow-up — extend block to 72 h
    inc_id = p.alert_mgr.create_incident(
        severity="P2",
        summary=f"Brute force on {target_user} — IP {attacker_ip} blocked + MFA enforced",
        assigned="soc_l2",
    )
    p.alert_mgr.update_incident(inc_id, "investigation", f"30-day timeline pulled for {attacker_ip}")
    p.alert_mgr.update_incident(inc_id, "containment", f"Block extended to 72h, IP added to global blocklist")
    p.alert_mgr.update_incident(inc_id, "recovery", "Account verified safe, MFA required")
    p.alert_mgr.update_incident(inc_id, "closed", "No CBS access achieved — exit criteria met")

    return p


if __name__ == "__main__":
    plat = run()
    print(f"\n✓ Scenario A complete — {len(plat.bus.history)} events emitted")
    print(f"  Firewall rules: {plat.vfw.stats()['rules']}")
    print(f"  Drops: {plat.vfw.stats()['drops']}")
    print(f"  Incidents: {len(plat.alert_mgr.incidents)}")
