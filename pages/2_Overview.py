"""Overview — platform summary and component status."""
from __future__ import annotations

import streamlit as st

from ui_helpers import get_platform, metric_card, page_header, reset_platform

st.set_page_config(page_title="Overview · SDSec", layout="wide", page_icon="SEC")

platform = get_platform()

page_header(
    " Software-Defined Security Framework",
    "Group 8 · Financial Institution Implementation · Live Simulation",
)

st.markdown(
    """
This is the **runnable companion** to our SDSec report. The platform models a financial-sector
deployment with three logical planes, an ML/UEBA detection pipeline, automated SOAR
playbooks, and a multi-framework compliance monitor.

Use the sidebar to navigate. Suggested order:
1. ** Architecture** — see what's wired in.
2. ** Attack Scenarios** — run the brute-force or insider-exfil scenario and watch the timeline.
3. ** SOC Dashboard** — review events, alerts, and incidents.
4. ** Policy Engine** — author a policy through the 6-phase lifecycle.
5. ** ML Detection** — inspect the UEBA + Isolation-Forest scoring.
6. ** Compliance** — see PCI-DSS / GDPR / DORA / NDPC / SWIFT-CSP coverage.
"""
)

# ── Live posture summary ───────────────────────────────────────────────
st.markdown("### Current Posture")
cols = st.columns(6)

cols[0].markdown(
    metric_card("Events Processed", len(platform.bus.history), "since last reset"),
    unsafe_allow_html=True,
)
cols[1].markdown(
    metric_card("vFW Rules", platform.vfw.stats()["rules"], f"{platform.vfw.stats()['drops']} drops"),
    unsafe_allow_html=True,
)
cols[2].markdown(
    metric_card("Open Incidents", len(platform.alert_mgr.incidents),
                f"{sum(1 for i in platform.alert_mgr.incidents.values() if i.severity == 'P1')} P1"),
    unsafe_allow_html=True,
)
cols[3].markdown(
    metric_card("SOAR Runs", len(platform.soar.runs),
                f"{sum(1 for r in platform.soar.runs for s in r.steps if s.completed)} actions"),
    unsafe_allow_html=True,
)
cols[4].markdown(
    metric_card("Quarantined", platform.vnac.stats()["quarantined"], "endpoints"),
    unsafe_allow_html=True,
)
cols[5].markdown(
    metric_card("Compliance", f"{platform.compliance.overall_score():.0%}",
                "across 7 frameworks"),
    unsafe_allow_html=True,
)

st.markdown("---")

# ── Component status grid ─────────────────────────────────────────────
st.markdown("### Component Status")

c1, c2, c3, c4 = st.columns(4)

with c1:
    st.markdown("** Management Plane**")
    st.write(f"• Policy Engine: {len(platform.policy_engine.policies)} policies")
    st.write(f"• Audit Logger: {len(platform.audit)} entries · chain valid: {platform.audit.verify_chain()}")
    st.write(f"• RBAC: {len(platform.rbac.users)} users · {len(platform.rbac.roles)} roles")

with c2:
    st.markdown("** Control Plane**")
    st.write(f"• Threat Intel: {platform.intel.stats()['total_iocs']} IOCs · {platform.intel.stats()['ttps']} TTPs")
    st.write(f"• ML Engine: {len(platform.ml.user_baselines)} user baselines")
    st.write(f"• SOAR: {len(platform.soar.runs)} playbook runs")

with c3:
    st.markdown("** Data Plane (VSFs)**")
    st.write(f"• vFW: {platform.vfw.stats()['rules']} rules")
    st.write(f"• vIDS: {platform.vids.stats()['signatures']} sigs · {platform.vids.stats()['matches']} hits")
    st.write(f"• vWAF: {platform.vwaf.stats()['attacks_blocked']} blocked")
    st.write(f"• vDLP: {platform.vdlp.stats()['violations']} violations")
    st.write(f"• vNAC: {platform.vnac.stats()['quarantined']} quarantined")

with c4:
    st.markdown("** SIEM Layer**")
    st.write(f"• Events buffered: {len(platform.aggregator.events)}")
    st.write(f"• Notifications sent: {len(platform.alert_mgr.notifications)}")
    st.write(f"• Forensic snapshots: {len(platform.forensic.snapshots)}")

st.markdown("---")

# ── Reset control ─────────────────────────────────────────────────────
left, right = st.columns([1, 4])
with left:
    if st.button(" Reset platform", help="Clears all events, incidents, and counters"):
        reset_platform()
        st.success("Platform reset.")
        st.rerun()

with right:
    st.caption(
        "The platform is a single in-memory instance shared across pages. "
        "Resetting wipes events, incidents, and SOAR runs but keeps the architecture intact."
    )
