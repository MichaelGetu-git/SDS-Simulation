"""Attack Scenarios — interactive playback of threats."""
from __future__ import annotations

import time
import streamlit as st

from scenarios.brute_force import run as run_brute
from scenarios.insider_exfil import run as run_exfil
from scenarios.ransomware import run as run_ransomware
from scenarios.api_abuse import run as run_api

from ui_helpers import (
    SEVERITY_COLORS,
    get_platform,
    page_header,
    reset_platform,
    severity_badge,
)

st.set_page_config(page_title="Attack Scenarios · SDSec", layout="wide", page_icon="SEC")

platform = get_platform()
page_header(
    "Attack Scenarios — Live Playback",
    "Simulate the automated Threat Detection and SOAR response timeline"
)

st.markdown(
    """
Pick a scenario and click **Run**. The platform will execute it using the in-memory
SDSec pipeline: Data Plane (VSFs) → SIEM Correlator → ML Engine → SOAR Playbooks.
"""
)

scenario = st.radio(
    "Choose a scenario",
    options=[
        "Scenario A — Credential Brute Force (T1110)",
        "Scenario B — Insider Data Exfiltration (T1052)",
        "Scenario C — Ransomware Lateral Movement (T1021/T1486)",
        "Scenario D — API Abuse / Rate Bypass (T1190)"
    ],
    horizontal=False,
)

is_brute = scenario.startswith("Scenario A")
is_exfil = scenario.startswith("Scenario B")
is_ransom = scenario.startswith("Scenario C")
is_api = scenario.startswith("Scenario D")

st.markdown("<br>", unsafe_allow_html=True)
c1, c2, c3 = st.columns(3)

if is_brute:
    with c1:
        s_ip = st.text_input("Attacker IP", value="192.168.1.200")
    with c2:
        t_user = st.text_input("Target user", value="j.smith")
    with c3:
        n_att = st.slider("Login attempts", 5, 20, 6)
elif is_exfil:
    with c1:
        i_usr = st.text_input("Insider user", value="admin_r.obi")
    with c2:
        e_dst = st.text_input("Exfil destination", value="203.45.67.89")
    with c3:
        n_rows = st.number_input("Rows queried", 5000, 100000, 50000)
elif is_ransom:
    with c1:
        inf_end = st.text_input("Infected Endpoint", value="ws-john-smith")
    with c2:
        c2ip = st.text_input("C2 Server IP", value="185.15.22.99")
    with c3:
        lat_t = st.slider("Lateral Targets Inspected", 1, 10, 3)
else:
    with c1:
        att_ip = st.text_input("Attacker IP", value="45.33.22.11")
    with c2:
        svc_usr = st.text_input("Compromised Token User", value="api_service_account")
    with c3:
        n_req = st.number_input("Requests per minute", 1000, 10000, 2500)

run_col, reset_col = st.columns([1, 4])
with run_col:
    run_clicked = st.button("RUN SCENARIO")
with reset_col:
    if st.button("RESET PLATFORM"):
        reset_platform()
        st.success("Platform reset successfully.")
        st.rerun()

if run_clicked:
    events_before = len(platform.bus.history)
    with st.spinner("Executing Cyber Scenario..."):
        time.sleep(0.5) # Provide visual feedback simulation time
        if is_brute:
            run_brute(platform=platform, attacker_ip=s_ip, target_user=t_user, attempts=int(n_att))
        elif is_exfil:
            run_exfil(platform=platform, insider_user=i_usr, device_id="ws-admin-obi", exfil_dst=e_dst, rows=int(n_rows))
        elif is_ransom:
            run_ransomware(platform=platform, infected_endpoint=inf_end, c2_ip=c2ip, lateral_targets=int(lat_t))
        elif is_api:
            run_api(platform=platform, attacker_ip=att_ip, target_user=svc_usr, requests_count=int(n_req))
            
    new_events = platform.bus.history[events_before:]
    st.session_state["last_run_events"] = new_events
    st.session_state["last_scenario"] = scenario
    st.success(f"Scenario complete — {len(new_events)} new events emitted and correlated.")

# ── Playback ─────────────────────────────────────────────────────
last_events = st.session_state.get("last_run_events", [])
last_scenario = st.session_state.get("last_scenario", "")

if last_events:
    st.markdown("---")
    st.markdown(f"### Playback Terminal: {last_scenario}")

    show_only_high = st.toggle("Show only HIGH/CRITICAL events", value=False)

    with st.container(height=520):
        st.markdown("<div class='terminal-feed'>", unsafe_allow_html=True)
        for ev in last_events:
            if show_only_high and ev.severity.value not in ("HIGH", "CRITICAL"):
                continue
            msec = int((ev.ts - int(ev.ts)) * 1000)
            ts = time.strftime(f"%H:%M:%S.{msec:03d}", time.localtime(ev.ts))
            color = SEVERITY_COLORS.get(ev.severity.value, "#fff")
            st.markdown(
                f"""
                <div class='terminal-row' style='border-left-color:{color};'>
                  <div style='display:flex;justify-content:space-between;align-items:center'>
                    <span class='terminal-time'>{ts}</span>
                    <div>
                      {severity_badge(ev.severity.value)}
                      <span style='color:#4ade80;font-weight:bold;margin-left:8px;font-family:"Consolas","Courier New",monospace;'>
                        [{ev.source}]
                      </span>
                    </div>
                  </div>
                  <div style='margin-top:6px;font-family:"Consolas","Courier New",monospace;color:#cbd5e1'>{ev.message}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        st.markdown("</div>", unsafe_allow_html=True)

    st.markdown("---")
    st.markdown("### Automated Response Summary (SOAR & Incident Management)")

    # SOAR runs from the last scenario
    if platform.soar.runs:
        st.markdown("**SOAR Playbook executions**")
        for run in platform.soar.runs[-2:]:
            duration = (run.finished_at or run.started_at) - run.started_at
            st.markdown(
                f"<div class='cyber-card' style='margin-bottom:12px'>"
                f"<span style='color:#38bdf8'>[SOAR ENGINE]</span> Executed Playbook: <b>{run.playbook_name}</b> "
                f"(ID: `{run.run_id}`) in {duration*1000:.1f}ms<br/>"
                f"<ul style='margin-top:8px'>", unsafe_allow_html=True)
            for step in run.steps:
                check = "[SUCCESS]" if step.completed else "[PENDING]"
                st.markdown(f"<li><span style='color:#a3e635;font-family:monospace'>{check}</span> <b>{step.name}</b> &rarr; {step.result}</li>", unsafe_allow_html=True)
            st.markdown("</ul></div>", unsafe_allow_html=True)

    # New incidents from the last scenario
    if platform.alert_mgr.incidents:
        st.markdown("**Incident Tickets Created**")
        for inc in list(platform.alert_mgr.incidents.values())[-3:]:
            st.markdown(
                f"<div class='cyber-card' style='margin-bottom:12px; border-left:4px solid #ef4444'>"
                f"<span style='color:#ef4444;font-weight:bold'>INCIDENT {inc.incident_id}</span> ({inc.severity})<br/>"
                f"<b>Summary:</b> {inc.summary}<br/>"
                f"<b>Assigned to:</b> {inc.assigned} | <b>Steps Logged:</b> {len(inc.timeline)}</div>",
                unsafe_allow_html=True
            )
