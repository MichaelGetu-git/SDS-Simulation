"""Scenario D — API Abuse / Rate Bypass (MITRE T1190).

Simulates high-velocity API access indicative of data scraping or credential stuffing.
"""
from __future__ import annotations

import time
from sdsec.orchestrator import SDSecPlatform
from sdsec.events import Event, EventType, Severity


def run(platform: SDSecPlatform | None = None, attacker_ip: str = "45.33.22.11",
        target_user: str = "api_service_account", requests_count: int = 2500) -> SDSecPlatform:
    """Execute the API Abuse scenario end-to-end."""
    p = platform or SDSecPlatform()

    # 1. Attacker sends massive flood of requests exceeding standard thresholds.
    #    First, run a sample request through the WAF rule engine (sanity check
    #    that admin-style enumeration would also hit OWASP A01).
    p.vwaf.inspect_request(
        method="GET",
        path="/api/v1/customer_records?role=admin",
        src_ip=attacker_ip,
    )

    # Volumetric / rate-limit alert — represents WAF-RATE-001 firing.
    p.bus.publish(Event(
        type=EventType.WEB_ATTACK,
        source="vWAF-01",
        severity=Severity.HIGH,
        message=(
            f"WAF-RATE-001 rate limit exceeded: {requests_count} req/min "
            f"to /api/v1/customer_records from {attacker_ip}"
        ),
        data={
            "rule": "WAF-RATE-001",
            "src_ip": attacker_ip,
            "rate": requests_count,
            "endpoint": "/api/v1/customer_records",
        },
    ))

    # 2. IAM flags multiple failed or anomalous token uses
    p.iam.authenticate(target_user, password_hash="token_abc123", src_ip=attacker_ip)

    # 3. SIEM Correlator processes WAF + IAM events and triggers API Mitigation via SOAR
    p.soar.api_abuse_response(src_ip=attacker_ip, user=target_user)

    # 4. SOC follow up
    inc_ids = [k for k, v in p.alert_mgr.incidents.items() if "API enumeration" in v.summary]
    if inc_ids:
        inc_id = inc_ids[-1]
        p.alert_mgr.update_incident(inc_id, "investigation", f"Identified scraping pattern targeting customer records APIs.")
        p.alert_mgr.update_incident(inc_id, "containment", f"Token {target_user} revoked. Attacker subnet temporarily sinkholed.")

    return p


if __name__ == "__main__":
    plat = run()
    print(f"Scenario D complete — {len(plat.bus.history)} events emitted")
