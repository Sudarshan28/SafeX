"""Overview page for SafeX cybersecurity dashboard."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from core.database import DatabaseManager
from core.file_monitor import FileMonitorService
from forensic.investigation import InvestigationEngine
from ui.styles import render_kpi_card, render_page_header


def render_overview(db: DatabaseManager, monitor: FileMonitorService) -> None:
    """Render the Overview SOC dashboard page."""
    render_page_header(
        "SafeX Security Operations Overview",
        "Real-time filesystem integrity, tampering detection, and forensic attribution telemetry.",
    )

    engine = InvestigationEngine(db)
    case = engine.build_case_summary(limit=300)
    stats = case["stats"]
    risk = case["risk"]
    events = case["events"]
    alerts = case["alerts"]

    risk_color = {
        "CRITICAL": "#EF4444",
        "HIGH": "#F97316",
        "MEDIUM": "#EAB308",
        "LOW": "#10B981",
    }.get(risk["level"], "#00E5FF")

    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_kpi_card(
            "Total Events",
            stats["total_events"],
            "Recorded filesystem actions",
            "#00E5FF",
        )
    with c2:
        render_kpi_card(
            "Suspicious Events",
            stats["suspicious_events"],
            "Flagged by audit rules",
            "#F97316" if stats["suspicious_events"] else "#10B981",
        )
    with c3:
        render_kpi_card(
            "Open Alerts",
            stats["open_alerts"],
            "Pending analyst review",
            "#EF4444" if stats["open_alerts"] else "#10B981",
        )
    with c4:
        render_kpi_card(
            "Baselined Files",
            stats["baseline_count"],
            "SHA-256 tracked assets",
            "#38BDF8",
        )
    with c5:
        render_kpi_card(
            "Risk Score",
            f"{risk['score']}/100",
            f"Level: {risk['level']}",
            risk_color,
        )

    st.markdown("---")

    col_left, col_right = st.columns([1.2, 1])

    with col_left:
        st.subheader("Event Activity by Type")
        by_type = stats.get("by_type", {})
        if by_type:
            df_type = pd.DataFrame(
                {"Event Type": list(by_type.keys()), "Count": list(by_type.values())}
            )
            fig = px.bar(
                df_type,
                x="Event Type",
                y="Count",
                color="Event Type",
                color_discrete_map={
                    "CREATED": "#10B981",
                    "MODIFIED": "#F59E0B",
                    "DELETED": "#EF4444",
                    "RENAMED": "#38BDF8",
                },
                template="plotly_dark",
            )
            fig.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#111827",
                showlegend=False,
                height=310,
                margin=dict(l=20, r=20, t=20, b=20),
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No events recorded yet. Start Live Monitoring or run the demo script to populate telemetry.")

    with col_right:
        st.subheader("Severity Distribution")
        by_sev = stats.get("by_severity", {})
        if by_sev:
            fig_pie = go.Figure(
                data=[
                    go.Pie(
                        labels=list(by_sev.keys()),
                        values=list(by_sev.values()),
                        hole=0.55,
                        marker=dict(
                            colors=[
                                {
                                    "CRITICAL": "#EF4444",
                                    "HIGH": "#F97316",
                                    "MEDIUM": "#EAB308",
                                    "LOW": "#38BDF8",
                                    "INFO": "#64748B",
                                }.get(k, "#64748B")
                                for k in by_sev.keys()
                            ]
                        ),
                    )
                ]
            )
            fig_pie.update_layout(
                template="plotly_dark",
                paper_bgcolor="#111827",
                plot_bgcolor="#111827",
                height=310,
                margin=dict(l=20, r=20, t=20, b=20),
            )
            st.plotly_chart(fig_pie, use_container_width=True)
        else:
            st.info("Severity breakdown will appear once filesystem events are captured.")

    col_a, col_b = st.columns([1.3, 1])

    with col_a:
        st.subheader("Recent Security Events")
        if events:
            df_recent = pd.DataFrame(events[:10])[
                [
                    "timestamp",
                    "event_type",
                    "file_name",
                    "integrity_status",
                    "username",
                    "process_name",
                    "severity",
                ]
            ]
            st.dataframe(df_recent, use_container_width=True, hide_index=True)
        else:
            st.caption("No events captured yet.")

    with col_b:
        st.subheader("Active Alerts & Monitor Status")
        status_text = "ACTIVE" if monitor.is_running else "STANDBY"
        st.markdown(
            f"**Watchdog Engine:** `{status_text}` &nbsp;|&nbsp; "
            f"**Active Paths:** `{len(monitor.active_paths)}`"
        )
        if alerts:
            for al in alerts[:5]:
                st.warning(
                    f"**[{al['severity']}]** {al['title']} — {al['description']}"
                )
        else:
            st.success("No active suspicious alerts.")
