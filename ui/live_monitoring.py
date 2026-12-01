"""Live Monitoring page for controlling Watchdog and viewing real-time events."""

from __future__ import annotations

import time
from pathlib import Path

import pandas as pd
import streamlit as st

from config.settings import Settings
from core.database import DatabaseManager
from core.event_collector import EventCollector
from core.file_monitor import FileMonitorService
from forensic.simulator import reset_sample_environment, run_fast_simulation
from ui.styles import render_page_header


def render_live_monitoring(
    db: DatabaseManager,
    monitor: FileMonitorService,
    settings: Settings,
    collector: EventCollector | None = None,
) -> None:
    """Render the Live Monitoring control and real-time feed page."""
    render_page_header(
        "Live Filesystem Monitoring",
        "Manage Watchdog directory watchers and inspect incoming file creation, modification, deletion, and rename events.",
    )

    col_ctrl, col_paths = st.columns([1, 1.4])

    with col_ctrl:
        st.subheader("Monitor Engine Control")
        if monitor.is_running:
            st.success("Watchdog Observer is RUNNING")
            if st.button("Stop Monitoring", type="primary", use_container_width=True):
                monitor.stop()
                st.rerun()
        else:
            st.warning("Watchdog Observer is STOPPED")
            if st.button("Start Monitoring", type="primary", use_container_width=True):
                paths = [p["path"] for p in db.get_monitored_paths(enabled_only=True)]
                if not paths:
                    paths = settings.default_watch_paths
                    for p in paths:
                        db.add_monitored_path(p)
                started = monitor.start(paths, recursive=True)
                if started:
                    st.toast(f"Monitoring started on {len(started)} path(s).")
                else:
                    st.error("No valid directories found to monitor.")
                st.rerun()

        auto_refresh = st.checkbox("Auto-refresh feed every 2s", value=False)

        st.markdown("**Quick Demo Controls**")
        sim_col, rst_col = st.columns(2)
        with sim_col:
            if st.button("Simulate Tamper Attack", use_container_width=True):
                active_collector = collector or EventCollector(db=db, settings=settings)
                res = run_fast_simulation(
                    db=db,
                    collector=active_collector,
                    settings=settings,
                    monitor=monitor,
                )
                st.toast(
                    f"Simulated attack! Total events: {res['total_events']}, "
                    f"Suspicious: {res['suspicious_events']}"
                )
                st.rerun()
        with rst_col:
            if st.button("Reset Demo State", use_container_width=True):
                reset_sample_environment(db=db, settings=settings)
                st.toast("Sample data and baseline reset cleanly.")
                st.rerun()

    with col_paths:
        st.subheader("Monitored Directories")
        new_dir = st.text_input(
            "Add directory path to monitor",
            value=str(settings.sample_data_dir),
            placeholder="/path/to/sensitive/folder",
        )
        add_col, reset_col = st.columns(2)
        with add_col:
            if st.button("Add Directory", use_container_width=True):
                candidate = Path(new_dir).expanduser().resolve()
                if candidate.exists() and candidate.is_dir():
                    db.add_monitored_path(str(candidate))
                    if monitor.is_running:
                        monitor.stop()
                        monitor.start(
                            [p["path"] for p in db.get_monitored_paths(enabled_only=True)]
                        )
                    st.success(f"Added: {candidate}")
                    st.rerun()
                else:
                    st.error("Directory does not exist.")
        with reset_col:
            if st.button("Clear Event History", use_container_width=True):
                db.clear_events()
                st.toast("Cleared recorded events and alerts.")
                st.rerun()

        monitored = db.get_monitored_paths(enabled_only=True)
        for row in monitored:
            p_col, rm_col = st.columns([4, 1])
            p_col.code(row["path"], language=None)
            if rm_col.button("Remove", key=f"rm_{row['id']}"):
                db.remove_monitored_path(row["path"])
                st.rerun()

    st.markdown("---")
    st.subheader("Real-Time Event Stream")

    events = db.get_events(limit=100)
    if events:
        df = pd.DataFrame(events)[
            [
                "timestamp",
                "event_id",
                "event_type",
                "file_name",
                "integrity_status",
                "username",
                "file_owner",
                "process_name",
                "process_pid",
                "severity",
                "alert_reason",
            ]
        ]
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info(
            "No events recorded yet. Start monitoring above and modify or create a file in "
            f"`{settings.sample_data_dir}`, or run `python scripts/demo_tamper.py`."
        )

    if auto_refresh and monitor.is_running:
        time.sleep(2)
        st.rerun()
