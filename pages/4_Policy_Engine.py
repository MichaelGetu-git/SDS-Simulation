"""Policy Engine — author/validate/simulate/approve/deploy a policy."""
from __future__ import annotations

import time

import streamlit as st

from sdsec.management_plane.policy_engine import PolicyState
from ui_helpers import get_platform, page_header

st.set_page_config(page_title="Policy Engine · SDSec", layout="wide", page_icon="SEC")

platform = get_platform()
page_header(
    " Policy Engine — 6-Phase Lifecycle",
    "Diagram 02 · Author → Validate → Simulate → Approve → Deploy → Monitor",
)

tab_author, tab_browse, tab_audit = st.tabs(
    ["📝 Author new policy", "📚 Policy catalogue", " Audit trail"]
)

# ── TAB 1 — author a policy through the pipeline ──────────────────
with tab_author:
    st.markdown("**Phase 1 — Author**")

    c1, c2 = st.columns(2)
    with c1:
        author = st.selectbox(
            "Author (RBAC checked)",
            options=list(platform.rbac.users.keys()),
            index=list(platform.rbac.users.keys()).index("dave"),
        )
        name = st.text_input("Policy name", "Block known IOC IPs from internet banking")
        target = st.selectbox("Target VSF", ["vFW", "vIDS", "vWAF", "vNAC", "vDLP"])
    with c2:
        action = st.selectbox(
            "Action",
            ["block_ip", "drop", "alert", "step_up_mfa", "quarantine", "allow"],
        )
        framework = st.multiselect(
            "Framework tags",
            ["PCI-DSS-1.2", "PCI-DSS-3.4", "GDPR-32", "DORA-9", "DORA-13",
             "FFIEC-AUTH", "CBN-RBCF", "NDPC-26", "SWIFT-CSCF-2.4"],
            default=["PCI-DSS-1.2", "DORA-9"],
        )
        condition_str = st.text_area(
            "Conditions (key=val per line)",
            value="src_country=TOR-EXIT\ndst_service=internet-banking",
            height=100,
        )

    if not platform.rbac.can(author, "policy.author"):
        st.error(f"❌ {author} does not have `policy.author` permission. RBAC blocks authoring.")
    else:
        st.success(f" RBAC: {author} has policy.author permission")

    if st.button("Phase 1 → Author policy", type="primary",
                 disabled=not platform.rbac.can(author, "policy.author")):
        conditions = {}
        for line in condition_str.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                conditions[k.strip()] = v.strip()
        pol = platform.policy_engine.author_policy(
            author=author, name=name, framework_tags=framework,
            conditions=conditions, action=action, target=target,
        )
        platform.repo.commit(
            policy_id=pol.policy_id, author=author,
            message=f"Initial draft — {name}",
            snapshot=pol.__dict__.copy(),
        )
        st.session_state["wip_policy_id"] = pol.policy_id
        st.success(f" Policy {pol.policy_id} authored. State: {pol.state.value}")

    pid = st.session_state.get("wip_policy_id")
    if pid and pid in platform.policy_engine.policies:
        pol = platform.policy_engine.policies[pid]
        st.markdown("---")
        st.markdown(f"### Working policy: `{pid}` — *{pol.name}*")
        st.markdown(f"**State:** `{pol.state.value}` · "
                    f"**Author:** {pol.author} · **Target:** {pol.target}")

        # ── Phase 2 — Validate ───────────────────────────────────
        st.markdown("**Phase 2 — Validate (syntax + conflict detection)**")
        if st.button("Run validation", disabled=pol.state != PolicyState.DRAFT):
            ok, problems = platform.policy_engine.validate(pid)
            if ok:
                st.success(" Validation passed. State → validated")
            else:
                st.error("✗ Validation failed:")
                for p in problems:
                    st.markdown(f"- {p}")

        # ── Phase 2b — Simulate ──────────────────────────────────
        st.markdown("**Phase 2b — Shadow simulation (dry-run)**")
        if st.button("Run shadow simulation",
                     disabled=pol.state not in (PolicyState.VALIDATED, PolicyState.SIMULATED)):
            sample = [
                {"src_country": "TOR-EXIT", "dst_service": "internet-banking"},
                {"src_country": "NG", "dst_service": "internet-banking"},
                {"src_country": "TOR-EXIT", "dst_service": "internet-banking"},
                {"src_country": "GH", "dst_service": "atm-network"},
            ]
            report = platform.policy_engine.simulate(pid, sample)
            st.json(report)

        # ── Phase 3 — Approve ────────────────────────────────────
        st.markdown("**Phase 3 — Approval workflow**")
        approver = st.selectbox("Approver", ["alice"], help="must hold policy.approve")
        if not platform.rbac.can(approver, "policy.approve"):
            st.warning(f"{approver} lacks policy.approve permission.")
        col_a, col_r = st.columns(2)
        with col_a:
            if st.button("Approve",
                         disabled=pol.state not in (PolicyState.SIMULATED, PolicyState.VALIDATED)
                                  or not platform.rbac.can(approver, "policy.approve")):
                platform.policy_engine.approve(pid, approver=approver)
                st.success(f" Approved by {approver}")
        with col_r:
            if st.button("Reject",
                         disabled=pol.state not in (PolicyState.SIMULATED, PolicyState.VALIDATED)):
                platform.policy_engine.reject(pid, approver=approver, reason="manual reject")
                st.warning("Policy rejected.")

        # ── Phase 4 — Compile + Deploy ──────────────────────────
        st.markdown("**Phase 4 — Compilation & distribution**")
        if pol.state == PolicyState.APPROVED:
            compiled = platform.policy_engine.compile_to_device(pid)
            st.code(compiled["device_config"], language="bash")
            if st.button("Push to data plane (deploy)", type="primary"):
                platform.policy_engine.deploy(pid, deployer=approver)
                # Actually push a rule to vFW for visibility
                if pol.target == "vFW":
                    from sdsec.data_plane.firewall import FirewallRule
                    platform.vfw.push_rule(
                        FirewallRule(
                            rule_id=f"POL-{pid[-4:]}",
                            src_ip="*", action="drop",
                            priority=20,
                            description=pol.name,
                        )
                    )
                st.balloons()
                st.success(f" Policy {pid} ENFORCED on {pol.target}")

        # State history
        st.markdown("**State history**")
        for h in pol.history:
            ts = time.strftime("%H:%M:%S", time.localtime(h["ts"]))
            st.markdown(f"- `{ts}` · {h['from']} → **{h['to']}** · *{h.get('note', '')}*")

# ── TAB 2 — browse all policies ───────────────────────────────────
with tab_browse:
    if not platform.policy_engine.policies:
        st.info("No policies yet. Author one in the first tab.")
    else:
        rows = []
        for p in platform.policy_engine.policies.values():
            rows.append({
                "ID": p.policy_id,
                "Name": p.name,
                "State": p.state.value,
                "Target": p.target,
                "Action": p.action,
                "Author": p.author,
                "Frameworks": ", ".join(p.framework_tags),
            })
        st.dataframe(rows, use_container_width=True, hide_index=True)

        sel = st.selectbox("Inspect VCS history", list(platform.policy_engine.policies.keys()))
        history = platform.repo.history(sel)
        for c in history:
            st.markdown(
                f"- `{c['sha']}` · "
                f"{time.strftime('%H:%M:%S', time.localtime(c['ts']))} · "
                f"**{c['author']}** — {c['message']}"
            )

# ── TAB 3 — audit trail ────────────────────────────────────────────
with tab_audit:
    st.markdown(f"**Hash-chained audit log** — chain valid: `{platform.audit.verify_chain()}`")
    if not platform.audit.entries:
        st.info("No audit entries yet.")
    else:
        st.dataframe(
            [
                {
                    "seq": e["seq"],
                    "time": time.strftime("%H:%M:%S", time.localtime(e["ts"])),
                    "actor": e["actor"],
                    "action": e["action"],
                    "resource": e["resource"],
                    "outcome": e["outcome"],
                    "hash": e["hash"][:16] + "…",
                }
                for e in platform.audit.entries
            ],
            use_container_width=True,
            hide_index=True,
        )
