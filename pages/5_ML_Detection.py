"""ML / UEBA Detection — interactive feature window scoring."""
from __future__ import annotations

import time

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from ui_helpers import get_platform, page_header

st.set_page_config(page_title="ML Detection · SDSec", layout="wide", page_icon="SEC")

platform = get_platform()
page_header(
    " ML Detection Pipeline",
    "Diagram 05 · Isolation-Forest anomaly detector + UEBA peer-baseline scorer",
)

c1, c2 = st.columns([1, 1])

# ── Live classification ──────────────────────────────────────────
with c1:
    st.markdown("### Try a feature window")
    user = st.selectbox("User", list(platform.iam.accounts.keys()) + ["new_user"])
    hour = st.slider("Hour of day", 0, 23, 14)
    logins = st.slider("Login count (this hour)", 0, 50, 4)
    bytes_out = st.slider("Bytes outbound (MB)", 0, 1000, 5)
    query_rows = st.slider("DB rows queried", 0, 100_000, 100, step=100)
    fail_ratio = st.slider("Auth fail ratio", 0.0, 1.0, 0.02, step=0.01)

    # Make sure baseline exists for the chosen user
    if user not in platform.ml.user_baselines:
        platform.ml.update_user_baseline(
            user,
            samples=[
                {"hour": 14, "logins": 4, "bytes_out_mb": 3.0, "query_rows": 100, "fail_ratio": 0.02},
                {"hour": 11, "logins": 3, "bytes_out_mb": 2.5, "query_rows": 80, "fail_ratio": 0.01},
                {"hour": 16, "logins": 2, "bytes_out_mb": 4.0, "query_rows": 120, "fail_ratio": 0.0},
            ],
        )

    if st.button("🔬 Classify", type="primary"):
        verdict = platform.ml.classify(
            user=user,
            event_window={
                "hour": hour, "logins": logins,
                "bytes_out_mb": bytes_out,
                "query_rows": query_rows, "fail_ratio": fail_ratio,
            },
        )
        st.session_state["last_verdict"] = verdict.__dict__

# ── Display last verdict ─────────────────────────────────────────
with c2:
    st.markdown("### Verdict")
    v = st.session_state.get("last_verdict")
    if not v:
        st.info("Tweak the sliders and click Classify.")
    else:
        klass = v["threat_class"].upper().replace("_", " ")
        score = v["risk_score"]
        conf = v["confidence"]
        sigma = v["anomaly_sigma"]

        if score >= 80:
            color = "#7f1d1d"; bg = "#fecaca"
        elif score >= 50:
            color = "#92400e"; bg = "#fef3c7"
        else:
            color = "#065f46"; bg = "#d1fae5"

        st.markdown(
            f"""
            <div style='background:{bg};border:2px solid {color};
                        border-radius:12px;padding:18px;margin-top:8px'>
              <div style='font-size:0.85em;color:{color};opacity:0.8'>Threat class</div>
              <div style='font-size:1.6em;font-weight:bold;color:{color}'>{klass}</div>
              <div style='display:flex;gap:32px;margin-top:14px'>
                <div>
                  <div style='font-size:0.8em;opacity:0.7'>Risk score</div>
                  <div style='font-size:1.4em;font-weight:bold'>{score}/100</div>
                </div>
                <div>
                  <div style='font-size:0.8em;opacity:0.7'>Confidence</div>
                  <div style='font-size:1.4em;font-weight:bold'>{conf:.1%}</div>
                </div>
                <div>
                  <div style='font-size:0.8em;opacity:0.7'>Anomaly σ</div>
                  <div style='font-size:1.4em;font-weight:bold'>{sigma}</div>
                </div>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown("**Contributing features:**")
        for f in v["contributing_features"]:
            st.markdown(f"- `{f}`")

        # Risk gauge
        gauge = go.Figure(
            go.Indicator(
                mode="gauge+number",
                value=score,
                domain={"x": [0, 1], "y": [0, 1]},
                title={"text": "Risk Score"},
                gauge={
                    "axis": {"range": [0, 100]},
                    "bar": {"color": color},
                    "steps": [
                        {"range": [0, 50], "color": "#d1fae5"},
                        {"range": [50, 80], "color": "#fef3c7"},
                        {"range": [80, 100], "color": "#fecaca"},
                    ],
                },
            )
        )
        gauge.update_layout(height=240, margin=dict(l=0, r=0, t=30, b=0))
        st.plotly_chart(gauge, use_container_width=True)

st.markdown("---")

# ── Feature importance + baselines ────────────────────────────────
c3, c4 = st.columns([1, 1])

with c3:
    st.markdown("### Feature importance (Isolation-Forest aggregate)")
    fi = platform.ml.feature_importance()
    fi_df = pd.DataFrame(list(fi.items()), columns=["feature", "weight"])
    fig = px.bar(
        fi_df.sort_values("weight"), x="weight", y="feature",
        orientation="h", height=280,
        color_discrete_sequence=["#581c87"],
    )
    fig.update_layout(margin=dict(l=0, r=0, t=10, b=0))
    st.plotly_chart(fig, use_container_width=True)

with c4:
    st.markdown("### Registered user baselines")
    if not platform.ml.user_baselines:
        st.info("No baselines yet — run a scenario or classify a user.")
    else:
        rows = []
        for u, base in platform.ml.user_baselines.items():
            for k, m, s in zip(base["keys"], base["mean"], base["std"]):
                rows.append({"user": u, "feature": k,
                             "mean": round(m, 2), "std": round(s, 2)})
        st.dataframe(rows, use_container_width=True, hide_index=True)

st.markdown("---")

# ── Recent ML classifications from event history ──────────────────
st.markdown("### Recent classifications (from event log)")
classified = [e for e in platform.bus.history if e.type.value == "ml.threat_classified"]
if not classified:
    st.info("No classifications yet — run an attack scenario.")
else:
    rows = []
    for e in classified[-15:]:
        d = e.data.get("verdict", {})
        rows.append({
            "time": time.strftime("%H:%M:%S", time.localtime(e.ts)),
            "user": e.data.get("user", "?"),
            "class": d.get("threat_class", "?"),
            "risk": d.get("risk_score", "?"),
            "confidence": f"{d.get('confidence', 0):.1%}",
            "anomaly_σ": d.get("anomaly_sigma", "?"),
        })
    st.dataframe(rows, use_container_width=True, hide_index=True)
