"""Investigation Centre page for forensic timeline, attribution, and alert triage."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from core.database import DatabaseManager
from forensic.investigation import InvestigationEngine
from ui.styles import render_page_header


def render_investigation_centre(db: DatabaseManager) -> None:
    """Render the Investigation Centre page."""
    render_page_header(
        "Digital Forensics Investigation Centre",
        "Correlate timeline events, inspect OS user/process attribution, and triage suspicious tampering alerts.",
    )

    engine = InvestigationEngine(db)

    # Filter bar
    f1, f2, f3, f4 = st.columns([1.2, 1.2, 1, 2])
    with f1:
        ev_type = st.selectbox("Event Type", ["ALL", "CREATED", "MODIFIED", "DELETED", "RENAMED"])
    with f2:
        sev = st.selectbox("Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
    with f3:
        susp_only = st.checkbox("Suspicious Only", value=False)
    with f4:
        query = st.text_input("Search file, user, process, or reason", placeholder="e.g. confidential")

    events = db.get_events(
        limit=300,
        event_type=ev_type,
        severity=sev,
        suspicious_only=susp_only,
        search_query=query.strip() or None,
    )

    st.subheader("Forensic Activity Timeline")
    if events:
        df = pd.DataFrame(events)
        df["timestamp_dt"] = pd.to_datetime(df["timestamp"], errors="coerce")
        fig = px.scatter(
            df,
            x="timestamp_dt",
            y="file_name",
            color="severity",
            symbol="event_type",
            hover_data=[
                "event_id",
                "integrity_status",
                "username",
                "process_name",
                "process_pid",
                "alert_reason",
            ],
            color_discrete_map={
                "CRITICAL": "#EF4444",
                "HIGH": "#F97316",
                "MEDIUM": "#EAB308",
                "LOW": "#38BDF8",
                "INFO": "#94A3B8",
            },
            template="plotly_dark",
            height=340,
        )
        fig.update_traces(marker=dict(size=11))
        fig.update_layout(
            paper_bgcolor="#111827",
            plot_bgcolor="#111827",
            xaxis_title="Event Timestamp (UTC)",
            yaxis_title="Target File",
            margin=dict(l=20, r=20, t=20, b=20),
        )
        st.plotly_chart(fig, use_container_width=True)

        st.subheader("Event & Attribution Ledger")
        st.caption(
            "Forensic Integrity Policy: Acting user and process are recorded as `UNKNOWN` "
            "whenever live open-handle or OS kernel audit evidence is unavailable."
        )
        ledger_cols = [
            "timestamp",
            "event_id",
            "event_type",
            "file_name",
            "integrity_status",
            "username",
            "file_owner",
            "process_name",
            "process_pid",
            "attribution_confidence",
            "severity",
            "alert_reason",
        ]
        st.dataframe(df[ledger_cols], use_container_width=True, hide_index=True)

        with st.expander("Inspect Detailed Attribution & Hash Evidence"):
            selected_id = st.selectbox("Select Event ID", df["event_id"].tolist())
            selected_row = df[df["event_id"] == selected_id].iloc[0].to_dict()
            c_left, c_right = st.columns(2)
            with c_left:
                st.markdown(f"**File Path:** `{selected_row['file_path']}`")
                if selected_row.get("dest_path"):
                    st.markdown(f"**Destination Path:** `{selected_row['dest_path']}`")
                st.markdown(f"**SHA-256 Before:** `{selected_row.get('sha256_before') or 'N/A'}`")
                st.markdown(f"**SHA-256 After:** `{selected_row.get('sha256_after') or 'N/A'}`")
            with c_right:
                st.markdown(f"**Acting User:** `{selected_row['username']}`")
                st.markdown(f"**File Owner (stat):** `{selected_row['file_owner']}`")
                st.markdown(
                    f"**Process:** `{selected_row['process_name']}` "
                    f"(PID: `{selected_row.get('process_pid') or 'N/A'}`)"
                )
                st.markdown(f"**Attribution Confidence:** `{selected_row['attribution_confidence']}`")
                st.info(selected_row.get("attribution_note") or "No attribution note.")
    else:
        st.info("No matching events found for the selected filters.")

    st.markdown("---")
    st.subheader("Suspicious Activity Alerts & Triage")
    alerts = db.get_alerts(limit=50)
    if alerts:
        for al in alerts:
            a1, a2, a3 = st.columns([3.5, 1.2, 1])
            with a1:
                st.markdown(
                    f"**[{al['severity']}] {al['title']}** (`{al['rule_id']}`)  \n"
                    f"{al['description']}  \n"
                    f"*Time:* `{al['timestamp']}` | *Status:* `{al['status']}`"
                )
            with a2:
                new_status = st.selectbox(
                    "Status",
                    ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"],
                    index=["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].index(
                        al["status"]
                    ),
                    key=f"alert_status_{al['id']}",
                    label_visibility="collapsed",
                )
            with a3:
                if st.button("Update", key=f"alert_btn_{al['id']}"):
                    db.update_alert_status(al["id"], new_status)
                    st.toast(f"Alert #{al['id']} updated to {new_status}")
                    st.rerun()
    else:
        st.success("No suspicious alerts in queue.")
