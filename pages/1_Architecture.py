"""Architecture overview — mirrors diagram 01 (the planes)."""
from __future__ import annotations

import streamlit as st

from ui_helpers import PLANE_COLORS, get_platform, page_header

st.set_page_config(page_title="Architecture · SDSec", layout="wide", page_icon="SEC")

platform = get_platform()
page_header(" SDSec Architecture", "Three-plane separation · NFV-enforced data plane · ML/SOAR-driven control")


def plane_card(title: str, plane_key: str, components: list[tuple[str, str, str]]) -> None:
    """components = [(name, badge, status_line), …]"""
    bg = PLANE_COLORS[plane_key]
    items_html = "".join(
        f"""
        <div style='background:rgba(255,255,255,0.08);padding:10px 12px;
                    border-radius:8px;margin:6px 0;display:flex;justify-content:space-between'>
          <div>
            <div style='font-weight:bold'>{badge} {name}</div>
            <div style='opacity:0.75;font-size:0.85em'>{status}</div>
          </div>
        </div>
        """
        for name, badge, status in components
    )
    st.markdown(
        f"""
        <div style='background:{bg};color:white;padding:18px;border-radius:12px;height:100%'>
          <div style='font-size:1.15em;font-weight:bold;margin-bottom:8px'>{title}</div>
          {items_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


# ─── Row 1 — three planes ─────────────────────────────────────────
c1, c2, c3 = st.columns(3)

with c1:
    plane_card(
        " Management Plane — Policy authoring, governance",
        "Management",
        [
            ("Policy Engine", "", f"{len(platform.policy_engine.policies)} policies"),
            ("RBAC Manager", "🔐", f"{len(platform.rbac.users)} users · {len(platform.rbac.roles)} roles"),
            ("Audit Logger", "", f"{len(platform.audit)} entries · hash-chained"),
            ("Policy VCS", "🗂️", "Git-style commit chain"),
        ],
    )

with c2:
    plane_card(
        " Control Plane — Brains of SDSec",
        "Control",
        [
            ("SDSec Controller", "🎯", "ZT enabled" if platform.controller.zero_trust_enabled else "ZT disabled"),
            ("ML / UEBA Engine", "", f"{len(platform.ml.user_baselines)} baselines · IF model"),
            ("Threat Correlator", "🔗", "Sliding-window rules"),
            ("SOAR Engine", "⚡", f"{len(platform.soar.runs)} playbook runs"),
            ("Threat Intel DB", "🗃️", f"{platform.intel.stats()['total_iocs']} IOCs · {platform.intel.stats()['ttps']} TTPs"),
        ],
    )

with c3:
    plane_card(
        " Data Plane — Virtual Security Functions",
        "Data",
        [
            ("vFirewall", "🔥", f"{platform.vfw.stats()['rules']} rules · {platform.vfw.stats()['drops']} drops"),
            ("vIDS / vIPS", "👁️", f"{platform.vids.stats()['signatures']} sigs · {platform.vids.stats()['matches']} hits"),
            ("vWAF", "🌐", f"{platform.vwaf.stats()['attacks_blocked']} attacks blocked"),
            ("vDLP", "📤", f"{platform.vdlp.stats()['violations']} violations"),
            ("vNAC", "🚦", f"{platform.vnac.stats()['quarantined']} quarantined"),
        ],
    )

st.markdown("&nbsp;")

# ─── Row 2 — SIEM + Network ───────────────────────────────────────
c4, c5 = st.columns(2)

with c4:
    plane_card(
        " SIEM & Analytics",
        "SIEM",
        [
            ("Log Aggregator", "📥", f"{len(platform.aggregator.events)} events buffered"),
            ("Event Correlator", "🔍", "Multi-rule correlation engine"),
            ("Alert Manager", "🚨", f"{len(platform.alert_mgr.notifications)} notifications sent"),
            ("Forensic Store", "🔬", f"{len(platform.forensic.snapshots)} snapshots"),
        ],
    )

with c5:
    plane_card(
        "🏦 Protected Network",
        "Network",
        [
            ("Core Banking System", "💰", f"{platform.cbs.stats()['total_customers']:,} customers"),
            ("IAM / AD / PAM", "🔑", f"{platform.iam.stats()['accounts']} accts · {platform.iam.stats()['mfa_enabled']} MFA · {platform.iam.stats()['suspended']} suspended"),
            ("Internet Banking Portal", "🌐", "Behind vWAF + vFW"),
            ("Mobile Banking API", "📱", "mTLS · WAF-protected"),
            ("ATM / POS Network", "🏧", "HSM-secured"),
            ("SWIFT Gateway", "🏦", "ISO 20022 messaging"),
        ],
    )

st.markdown("---")

# ─── Data flow ─────────────────────────────────────────────────────
st.markdown("### Data flow (top-down)")

st.markdown(
    """
```
   👮 Operator                                      🛰️ Threat Intel feeds
        │                                                    │
        ▼                                                    ▼
 ┌──────────────────────┐  Northbound API   ┌────────────────────────────┐
 │  Management Plane    │ ───────────────►  │       Control Plane        │
 │  (Policy / RBAC /    │                   │ (Controller · ML · SOAR ·  │
 │   Audit / VCS)       │ ◄───── Audit ──── │  Threat Intel · ZT)        │
 └──────────────────────┘                   └─────────────┬──────────────┘
                                                          │ Southbound API
                                                          ▼
                                         ┌─────────────────────────────────┐
                                         │       Data Plane (VSFs)         │
                                         │ vFW · vIDS · vWAF · vDLP · vNAC │
                                         └─────────────┬───────────────────┘
                                                       │ Logs / Telemetry
                                                       ▼
                                         ┌─────────────────────────────────┐
                                         │           SIEM Layer            │
                                         │ Aggregate → Correlate → Alert   │
                                         │     → Forensic Preserve         │
                                         └─────────────────────────────────┘
```
"""
)

st.info(
    "📐 The full architecture diagram lives at **Docs/project/01_sdsec_architecture.mmd** "
    "(rendered in the report). This page reflects the *live* state of the running simulation."
)
