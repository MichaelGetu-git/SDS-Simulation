"""Compliance Scorecard — multi-framework coverage."""
from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from ui_helpers import get_platform, metric_card, page_header

st.set_page_config(page_title="Compliance · SDSec", layout="wide", page_icon="SEC")

platform = get_platform()
page_header(
    " Compliance Scorecard",
    "Diagram 07 · Continuous control monitoring across 7 regulatory frameworks",
)

results = platform.compliance.all_frameworks()
overall = platform.compliance.overall_score()

# ── Top metrics ────────────────────────────────────────────────────
cols = st.columns(4)
cols[0].markdown(metric_card("Overall coverage", f"{overall:.0%}",
                              "across all frameworks"), unsafe_allow_html=True)
cols[1].markdown(metric_card("Frameworks tracked", len(results),
                              "PCI · GDPR · DORA · FFIEC · CBN · NDPC · SWIFT"),
                 unsafe_allow_html=True)
cols[2].markdown(metric_card("Total controls", len(platform.compliance.controls),
                              "in catalogue"), unsafe_allow_html=True)
cols[3].markdown(metric_card("Gaps", sum(len(r.failing_controls) for r in results),
                              "to remediate"), unsafe_allow_html=True)

st.markdown("---")

# ── Framework coverage chart ───────────────────────────────────────
st.markdown("### Coverage by framework")

df = pd.DataFrame([
    {
        "framework": r.framework,
        "coverage": r.coverage * 100,
        "implemented": r.controls_implemented,
        "total": r.controls_total,
    }
    for r in results
])

fig = go.Figure()
fig.add_trace(
    go.Bar(
        x=df["framework"],
        y=df["coverage"],
        marker_color=[
            "#16a34a" if c >= 90 else "#d97706" if c >= 70 else "#dc2626"
            for c in df["coverage"]
        ],
        text=[f"{c:.0f}%" for c in df["coverage"]],
        textposition="outside",
    )
)
fig.add_hline(y=90, line_dash="dash", line_color="#16a34a",
              annotation_text="Target ≥ 90%", annotation_position="right")
fig.update_layout(
    height=380, margin=dict(l=0, r=0, t=20, b=0),
    yaxis_title="Coverage (%)", yaxis_range=[0, 105],
)
st.plotly_chart(fig, use_container_width=True)

# ── Per-framework detail ───────────────────────────────────────────
st.markdown("### Per-framework detail")
for r in results:
    with st.expander(
        f"**{r.framework}** — {r.coverage:.0%} coverage · "
        f"{r.controls_implemented}/{r.controls_total} controls implemented",
        expanded=(r.coverage < 0.85),
    ):
        if r.failing_controls:
            st.warning(f"⚠️ Failing / weak controls: {', '.join(r.failing_controls)}")
        else:
            st.success(" All in-scope controls passing.")
        # List the controls in this framework with score
        rows = []
        for cid, ctrl in platform.compliance.controls.items():
            if any(f.startswith(r.framework) for f in ctrl.frameworks):
                rows.append({
                    "ID": cid,
                    "Control": ctrl.name,
                    "Implemented": "" if ctrl.implemented else "❌",
                    "Score": f"{ctrl.score:.0%}",
                    "Last tested": ctrl.last_tested or "—",
                })
        st.dataframe(rows, use_container_width=True, hide_index=True)

st.markdown("---")

# ── Control catalogue heatmap ──────────────────────────────────────
st.markdown("### Control × framework coverage matrix")
control_rows = []
all_frameworks = sorted({
    f.split("-")[0] + "-" + f.split("-")[1] if f.count("-") >= 1 else f
    for c in platform.compliance.controls.values()
    for f in c.frameworks
})
# Simpler: just use framework prefixes
fw_prefixes = ["PCI-DSS", "GDPR", "DORA", "FFIEC", "CBN", "NDPC", "SWIFT"]
matrix = []
for cid, ctrl in platform.compliance.controls.items():
    row = {"control": cid}
    for fp in fw_prefixes:
        in_scope = any(f.startswith(fp) for f in ctrl.frameworks)
        row[fp] = ctrl.score if in_scope else None
    matrix.append(row)

mdf = pd.DataFrame(matrix).set_index("control")
fig2 = px.imshow(
    mdf,
    color_continuous_scale=[(0, "#fee2e2"), (0.7, "#fef3c7"), (0.9, "#d1fae5"), (1.0, "#16a34a")],
    aspect="auto",
    height=520,
    labels=dict(color="Score"),
)
fig2.update_layout(margin=dict(l=0, r=0, t=10, b=0))
st.plotly_chart(fig2, use_container_width=True)

st.caption(
    "Cells show the implementation score for each (control × framework) "
    "intersection. Empty cells = control out of scope for that framework."
)
