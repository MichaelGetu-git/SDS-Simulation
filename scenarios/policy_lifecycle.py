"""Policy Lifecycle scenario — diagram 02, all 6 phases."""
from __future__ import annotations

from sdsec.management_plane.policy_engine import PolicyState
from sdsec.orchestrator import SDSecPlatform


def run(platform: SDSecPlatform | None = None) -> tuple[SDSecPlatform, str, dict]:
    p = platform or SDSecPlatform()

    # ── PHASE 1 — AUTHORING ───────────────────────────────────────────
    pol = p.policy_engine.author_policy(
        author="dave",
        name="Block Tor exit nodes from internet banking",
        framework_tags=["PCI-DSS-1.2", "DORA-9", "CBN-RBCF"],
        conditions={"src_country": "TOR-EXIT", "dst_service": "internet-banking"},
        action="block_ip",
        target="vFW",
    )

    # Commit to VCS
    p.repo.commit(
        policy_id=pol.policy_id,
        author="dave",
        message="Initial draft — block TOR exits from IB portal",
        snapshot=pol.__dict__.copy(),
    )

    # ── PHASE 2 — VALIDATION ──────────────────────────────────────────
    ok, problems = p.policy_engine.validate(pol.policy_id)
    if not ok:
        return p, pol.policy_id, {"validation_problems": problems}

    # ── PHASE 2 — SIMULATION (shadow) ────────────────────────────────
    sim_report = p.policy_engine.simulate(
        pol.policy_id,
        sample_traffic=[
            {"src_country": "TOR-EXIT", "dst_service": "internet-banking"},  # match
            {"src_country": "NG", "dst_service": "internet-banking"},        # miss
            {"src_country": "TOR-EXIT", "dst_service": "internet-banking"},  # match
            {"src_country": "GH", "dst_service": "internet-banking"},        # miss
        ],
    )

    # ── PHASE 3 — APPROVAL ────────────────────────────────────────────
    if not p.rbac.can("alice", "policy.approve"):
        raise PermissionError("alice lacks policy.approve permission")
    p.policy_engine.approve(pol.policy_id, approver="alice")

    # ── PHASE 4 — COMPILATION & DISTRIBUTION ─────────────────────────
    compiled = p.policy_engine.compile_to_device(pol.policy_id)
    p.policy_engine.deploy(pol.policy_id, deployer="alice")

    # Policy actually pushed to vFW
    from sdsec.data_plane.firewall import FirewallRule
    p.vfw.push_rule(
        FirewallRule(
            rule_id=f"POL-RULE-{pol.policy_id[-4:]}",
            src_ip="*",  # in real policy this would resolve TOR exits
            action="drop",
            priority=20,
            description=pol.name,
        )
    )

    # ── PHASE 6 — TELEMETRY summary ──────────────────────────────────
    summary = {
        "policy_id": pol.policy_id,
        "final_state": pol.state.value,
        "validation_ok": ok,
        "simulation": sim_report,
        "compiled_target": pol.target,
        "compiled_config": compiled["device_config"],
        "vcs_commits": len(p.repo.history(pol.policy_id)),
        "audit_chain_valid": p.audit.verify_chain(),
    }

    assert pol.state == PolicyState.DEPLOYED
    return p, pol.policy_id, summary


if __name__ == "__main__":
    _, pid, summary = run()
    print(f"\n✓ Policy lifecycle complete for {pid}")
    for k, v in summary.items():
        print(f"  {k}: {v}")
