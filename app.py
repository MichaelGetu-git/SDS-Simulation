"""SDSec Simulation — SOC Dashboard (landing page) · Group 8."""
from __future__ import annotations

import time
from collections import Counter

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from sdsec.events import Severity
from ui_helpers import (
    SEVERITY_COLORS,
    events_to_df,
    get_platform,
    metric_card,
    page_header,
    reset_platform,
    severity_badge,
    severity_filter,
)

st.set_page_config(
    page_title="SOC Dashboard · SDSec",
    page_icon="SEC",
    layout="wide",
    initial_sidebar_state="expanded",
)

platform = get_platform()
page_header(" SOC Dashboard", "Real-time security operations centre view")

events = platform.bus.history

# ── Top metrics ────────────────────────────────────────────────────
sev_counts = Counter(e.severity.value for e in events)
cols = st.columns(6)

cols[0].markdown(
    metric_card("Total events", len(events), f"{sev_counts.get('CRITICAL', 0) + sev_counts.get('HIGH', 0)} high-sev"),
    unsafe_allow_html=True,
)
cols[1].markdown(
    metric_card("Critical", sev_counts.get("CRITICAL", 0), "P1 escalations"),
    unsafe_allow_html=True,
)
cols[2].markdown(
    metric_card("High", sev_counts.get("HIGH", 0), "P2 alerts"),
    unsafe_allow_html=True,
)
cols[3].markdown(
    metric_card("Incidents", len(platform.alert_mgr.incidents),
                f"{sum(1 for i in platform.alert_mgr.incidents.values() if i.severity == 'P1')} P1 active"),
    unsafe_allow_html=True,
)
cols[4].markdown(
    metric_card("SOAR runs", len(platform.soar.runs),
                f"{sum(1 for r in platform.soar.runs for s in r.steps if s.completed)} actions"),
    unsafe_allow_html=True,
)
cols[5].markdown(
    metric_card("MTTR", "< 1 s",
                "avg detect->contain (sim)"),
    unsafe_allow_html=True,
)

st.markdown("---")

if not events:
    st.warning(
        "No events yet — head to ** Attack Scenarios** to run a scenario, "
        "or ** Policy Engine** to author a policy."
    )
    st.stop()

# ── Charts row ──────────────────────────────────────────────────────
chart_col1, chart_col2 = st.columns([1, 1])

with chart_col1:
    st.markdown("**Events by severity**")
    sev_df = pd.DataFrame(
        [(s, sev_counts.get(s, 0)) for s in [s.value for s in Severity]],
        columns=["severity", "count"],
    )
    fig = px.bar(
        sev_df, x="severity", y="count",
        color="severity",
        color_discrete_map=SEVERITY_COLORS,
        height=300,
        template="plotly_dark"
    )
    fig.update_layout(showlegend=False, margin=dict(l=0, r=0, t=10, b=0), plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)")
    st.plotly_chart(fig, use_container_width=True)

with chart_col2:
    st.markdown("**Top event sources**")
    source_counts = Counter(e.source for e in events).most_common(8)
    src_df = pd.DataFrame(source_counts, columns=["source", "count"])
    fig2 = px.bar(
        src_df, x="count", y="source",
        orientation="h",
        height=300,
        color_discrete_sequence=["#38bdf8"],
        template="plotly_dark"
    )
    fig2.update_layout(margin=dict(l=0, r=0, t=10, b=0), plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)")
    st.plotly_chart(fig2, use_container_width=True)

st.markdown("---")

# ── Event timeline ──────────────────────────────────────────────────
st.markdown("### Event Timeline")
filt = severity_filter()

df = events_to_df(events)
filtered = df[df["severity"].isin(filt)].copy() if filt else df

if not filtered.empty:
    timeline_df = filtered.copy()
    timeline_df["idx"] = range(len(timeline_df))
    fig3 = go.Figure()
    for sev in filt:
        sub = timeline_df[timeline_df["severity"] == sev]
        if sub.empty:
            continue
        fig3.add_trace(
            go.Scatter(
                x=sub["idx"], y=[sev] * len(sub),
                mode="markers",
                marker=dict(size=14, color=SEVERITY_COLORS.get(sev, "#888"),
                            line=dict(width=1, color="white")),
                text=sub["message"],
                hovertemplate="<b>%{text}</b><br>source: " + sub["source"].iloc[0] if len(sub) else "%{text}",
                name=sev,
            )
        )
    fig3.update_layout(
        height=240, margin=dict(l=0, r=0, t=10, b=0),
        xaxis_title="event index", yaxis_title="severity",
        template="plotly_dark",
        plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)"
    )
    st.plotly_chart(fig3, use_container_width=True)

# ── Live feed ───────────────────────────────────────────────────────
st.markdown("### Recent events")
recent = list(reversed(events))[:80]

with st.container(height=380):
    st.markdown("<div class='terminal-feed'>", unsafe_allow_html=True)
    for e in recent:
        if e.severity.value not in filt:
            continue
        ts = time.strftime("%H:%M:%S", time.localtime(e.ts))
        st.markdown(
            f"<div class='terminal-row' style='border-left-color:{SEVERITY_COLORS[e.severity.value]};'>"
            f"<span class='terminal-time'>{ts}</span> "
            f"{severity_badge(e.severity.value)} "
            f"<span style='color:#38bdf8;font-weight:bold;margin-left:6px;font-family:monospace'>[{e.source}]</span> "
            f"<span style='color:#cbd5e1;font-family:monospace;margin-left:6px'>{e.message}</span>"
            f"</div>",
            unsafe_allow_html=True,
        )
    st.markdown("</div>", unsafe_allow_html=True)

st.markdown("---")

# ── Open incidents ──────────────────────────────────────────────────
st.markdown("### Active Incidents")
if not platform.alert_mgr.incidents:
    st.info("No incidents created yet.")
else:
    inc_rows = []
    for inc in platform.alert_mgr.incidents.values():
        inc_rows.append({
            "ID": inc.incident_id,
            "Severity": inc.severity,
            "State": inc.state,
            "Assigned": inc.assigned,
            "Summary": inc.summary,
            "Timeline steps": len(inc.timeline),
            "Opened at": time.strftime("%H:%M:%S", time.localtime(inc.created_at)),
        })
    st.dataframe(pd.DataFrame(inc_rows), use_container_width=True, hide_index=True)

    sel = st.selectbox(
        "Inspect incident timeline",
        options=list(platform.alert_mgr.incidents.keys()),
    )
    if sel:
        inc = platform.alert_mgr.incidents[sel]
        for entry in inc.timeline:
            ts = time.strftime("%H:%M:%S", time.localtime(entry["ts"]))
            st.markdown(f"- **{ts}** · *{entry['phase']}* — {entry['note']}")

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
