"""Custom dark cybersecurity CSS and reusable UI components for SafeX."""

from __future__ import annotations

import streamlit as st


CUSTOM_CSS = """
<style>
/* Global dark SOC aesthetic */
.stApp {
    background-color: #0A0E17;
    color: #E5E7EB;
}
[data-testid="stSidebar"] {
    background-color: #0D1321;
    border-right: 1px solid #1E293B;
}
.safex-header {
    background: linear-gradient(135deg, #0F172A 0%, #111827 60%, #0C1A2E 100%);
    border: 1px solid #1E293B;
    border-left: 4px solid #00E5FF;
    border-radius: 10px;
    padding: 18px 22px;
    margin-bottom: 18px;
}
.safex-header h1 {
    margin: 0;
    font-size: 1.65rem;
    font-weight: 700;
    color: #F8FAFC;
    letter-spacing: 0.3px;
}
.safex-header p {
    margin: 4px 0 0 0;
    color: #94A3B8;
    font-size: 0.92rem;
}
.kpi-card {
    background-color: #111827;
    border: 1px solid #1F2937;
    border-radius: 10px;
    padding: 16px 18px;
    margin-bottom: 10px;
    transition: border-color 0.2s ease;
}
.kpi-card:hover {
    border-color: #00E5FF;
}
.kpi-label {
    font-size: 0.78rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #94A3B8;
    margin-bottom: 6px;
}
.kpi-value {
    font-size: 1.85rem;
    font-weight: 700;
    color: #F8FAFC;
    line-height: 1.1;
}
.kpi-sub {
    font-size: 0.78rem;
    color: #64748B;
    margin-top: 6px;
}
.badge {
    display: inline-block;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 0.73rem;
    font-weight: 600;
    letter-spacing: 0.04em;
}
.badge-critical { background: rgba(239,68,68,0.18); color: #FCA5A5; border: 1px solid #EF4444; }
.badge-high { background: rgba(249,115,22,0.18); color: #FDBA74; border: 1px solid #F97316; }
.badge-medium { background: rgba(234,179,8,0.18); color: #FDE047; border: 1px solid #EAB308; }
.badge-low { background: rgba(56,189,248,0.18); color: #7DD3FC; border: 1px solid #38BDF8; }
.badge-info { background: rgba(148,163,184,0.16); color: #CBD5E1; border: 1px solid #475569; }
.badge-ok { background: rgba(16,185,129,0.18); color: #6EE7B7; border: 1px solid #10B981; }
.status-pill-active {
    background: rgba(16, 185, 129, 0.16);
    color: #34D399;
    border: 1px solid #10B981;
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    display: inline-block;
}
.status-pill-idle {
    background: rgba(100, 116, 139, 0.2);
    color: #94A3B8;
    border: 1px solid #475569;
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
    display: inline-block;
}
</style>
"""


def inject_styles() -> None:
    """Inject global dark theme CSS into the active Streamlit page."""
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def render_page_header(title: str, subtitle: str) -> None:
    """Render a consistent cybersecurity header banner."""
    st.markdown(
        f"""
        <div class="safex-header">
            <h1>{title}</h1>
            <p>{subtitle}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(label: str, value: str | int, sub: str = "", accent: str = "#F8FAFC") -> None:
    """Render a dark KPI card."""
    st.markdown(
        f"""
        <div class="kpi-card">
            <div class="kpi-label">{label}</div>
            <div class="kpi-value" style="color: {accent};">{value}</div>
            <div class="kpi-sub">{sub}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def severity_badge(severity: str) -> str:
    """Return an HTML badge span for a severity level."""
    sev = (severity or "INFO").upper()
    cls_map = {
        "CRITICAL": "badge-critical",
        "HIGH": "badge-high",
        "MEDIUM": "badge-medium",
        "LOW": "badge-low",
        "INFO": "badge-info",
        "VERIFIED": "badge-ok",
    }
    cls = cls_map.get(sev, "badge-info")
    return f'<span class="badge {cls}">{sev}</span>'
