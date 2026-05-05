"""Shared helpers for the Streamlit pages."""
from __future__ import annotations

import time

import pandas as pd
import streamlit as st

from sdsec.events import Event, Severity
from sdsec.orchestrator import SDSecPlatform

PLANE_COLORS = {
    "Management": "#1e3a8a",
    "Control": "#065f46",
    "Data": "#7c2d12",
    "SIEM": "#581c87",
    "Network": "#1e293b",
    "External": "#78350f",
}

SEVERITY_COLORS = {
    "INFO": "#6b7280",
    "LOW": "#0891b2",
    "MEDIUM": "#d97706",
    "HIGH": "#dc2626",
    "CRITICAL": "#7f1d1d",
}

SEVERITY_BG = {
    "INFO": "rgba(243, 244, 246, 0.1)",
    "LOW": "rgba(8, 145, 178, 0.15)",
    "MEDIUM": "rgba(217, 119, 6, 0.15)",
    "HIGH": "rgba(220, 38, 38, 0.15)",
    "CRITICAL": "rgba(127, 29, 29, 0.2)",
}


def get_platform() -> SDSecPlatform:
    """Singleton SDSec platform instance shared across pages."""
    if "platform" not in st.session_state:
        st.session_state.platform = SDSecPlatform()
        st.session_state.scenarios_run = []
    return st.session_state.platform


def reset_platform() -> SDSecPlatform:
    st.session_state.platform = SDSecPlatform()
    st.session_state.scenarios_run = []
    return st.session_state.platform


def events_to_df(events: list[Event]) -> pd.DataFrame:
    if not events:
        return pd.DataFrame(
            columns=["time", "severity", "source", "type", "message", "data"]
        )
    rows = []
    for e in events:
        rows.append(
            {
                "time": time.strftime("%H:%M:%S", time.localtime(e.ts)),
                "severity": e.severity.value,
                "source": e.source,
                "type": e.type.value,
                "message": e.message,
                "data": e.data,
            }
        )
    return pd.DataFrame(rows)


def severity_badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "#6b7280")
    bg = SEVERITY_BG.get(severity, "#f3f4f6")
    return (
        f"<span style='background:{bg};color:{color};padding:2px 8px;"
        f"border-radius:4px;font-size:0.85em;font-weight:bold;"
        f"border:1px solid {color}'>{severity}</span>"
    )


def inject_custom_css():
    st.markdown(
        """
        <style>
        /* Dark Theme Cyber Aesthetic */
        .stApp {
            background-color: #0b0f19;
            color: #e2e8f0;
        }
        /* Headers */
        h1, h2, h3 {
            color: #38bdf8 !important;
            font-family: 'Consolas', 'Courier New', monospace;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        /* Glassmorphism containers */
        .cyber-card {
            background: rgba(15, 23, 42, 0.6);
            backdrop-filter: blur(8px);
            border: 1px solid rgba(56, 189, 248, 0.2);
            border-radius: 4px;
            padding: 16px;
            height: 100%;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.5), 0 2px 4px -1px rgba(0, 0, 0, 0.4);
            transition: all 0.2s ease-in-out;
        }
        .cyber-card:hover {
            border-color: rgba(56, 189, 248, 0.5);
            box-shadow: 0 0 12px rgba(56, 189, 248, 0.2);
        }
        .metric-label {
            color: #94a3b8;
            font-size: 0.85em;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 4px;
        }
        .metric-value {
            font-size: 2em;
            font-weight: bold;
            color: #f8fafc;
            font-family: 'Consolas', 'Courier New', monospace;
            text-shadow: 0 0 10px rgba(248, 250, 252, 0.3);
        }
        /* Matrix/Terminal Feed */
        .terminal-feed {
            font-family: 'Consolas', 'Courier New', monospace;
            background-color: #020617;
            border: 1px solid #1e293b;
            border-radius: 4px;
            padding: 12px;
            box-shadow: inset 0 0 10px rgba(0,0,0,0.8);
        }
        .terminal-row {
            padding: 4px 8px;
            border-left: 2px solid transparent;
            margin-bottom: 2px;
            background: rgba(15, 23, 42, 0.4);
        }
        .terminal-row:hover {
            background: rgba(30, 41, 59, 0.6);
        }
        .terminal-time {
            color: #64748b;
            margin-right: 8px;
        }
        
        /* Modern Buttons */
        div.stButton > button:first-child {
            background-color: transparent;
            border: 1px solid #38bdf8;
            color: #38bdf8;
            text-transform: uppercase;
            letter-spacing: 1px;
            transition: all 0.2s;
        }
        div.stButton > button:first-child:hover {
            background-color: rgba(56, 189, 248, 0.1);
            color: #bae6fd;
            box-shadow: 0 0 10px rgba(56, 189, 248, 0.4);
        }
        </style>
        """,
        unsafe_allow_html=True
    )


def page_header(title: str, subtitle: str = "") -> None:
    inject_custom_css()
    st.markdown(
        f"""
        <div style='padding:24px 32px;background:linear-gradient(135deg,rgba(15,23,42,0.9),rgba(2,6,23,0.95));
                   border-left:4px solid #38bdf8;border-radius:4px;color:white;margin-bottom:32px;
                   box-shadow:0 4px 12px rgba(0,0,0,0.5);border-top:1px solid rgba(255,255,255,0.05);'>
          <div style='font-family:"Consolas","Courier New",monospace;color:#38bdf8;font-size:0.85em;letter-spacing:2px;margin-bottom:8px'>
            > SYSTEM STATUS: SECURE
          </div>
          <div style='font-size:1.8em;font-weight:bold;letter-spacing:1px;text-transform:uppercase;text-shadow:0 0 15px rgba(56,189,248,0.4)'>{title}</div>
          <div style='color:#94a3b8;margin-top:8px;font-size:1em;letter-spacing:0.5px'>{subtitle}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def metric_card(label: str, value: str | int, delta: str | None = None) -> str:
    delta_html = (
        f"<div style='color:#0ea5e9;font-size:0.85em;margin-top:8px;font-family:\"Consolas\",\"Courier New\",monospace;'>+ {delta}</div>"
        if delta else ""
    )
    return (
        f"<div class='cyber-card'>"
        f"<div class='metric-label'>{label}</div>"
        f"<div class='metric-value'>{value}</div>"
        f"{delta_html}"
        f"</div>"
    )


def severity_filter(default: list[str] | None = None) -> list[str]:
    return st.multiselect(
        "Severity filter",
        options=[s.value for s in Severity],
        default=default or [Severity.MEDIUM.value, Severity.HIGH.value, Severity.CRITICAL.value],
    )
