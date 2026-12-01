"""SafeX – Digital File Access & Tampering Attribution System (Streamlit Dashboard)."""

from __future__ import annotations

import streamlit as st

from config.settings import Settings, get_settings
from core.database import DatabaseManager
from core.event_collector import EventCollector
from core.file_monitor import FileMonitorService
from forensic.simulator import run_fast_simulation
from ui.file_integrity import render_file_integrity
from ui.investigation_centre import render_investigation_centre
from ui.live_monitoring import render_live_monitoring
from ui.overview import render_overview
from ui.reports_page import render_reports_page
from ui.styles import inject_styles

st.set_page_config(
    page_title="SafeX | Digital File Access & Tampering Attribution",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def init_services() -> tuple[Settings, DatabaseManager, EventCollector, FileMonitorService]:
    """Initialize singleton backend services for the Streamlit session."""
    settings = get_settings()
    db = DatabaseManager(settings.database_path)
    if not db.get_monitored_paths(enabled_only=False):
        for p in settings.default_watch_paths:
            db.add_monitored_path(p)
    collector = EventCollector(db=db, settings=settings)
    monitor = FileMonitorService(
        collector=collector,
        ignored_patterns=settings.ignored_patterns,
    )
    # Auto-seed initial telemetry on fresh deployments (e.g. Render) if empty
    if db.get_event_stats()["total_events"] == 0:
        run_fast_simulation(db=db, collector=collector, settings=settings, monitor=None)
    return settings, db, collector, monitor


def main() -> None:
    inject_styles()
    settings, db, _collector, monitor = init_services()

    with st.sidebar:
        st.markdown("## 🛡️ SafeX")
        st.caption("Digital File Access & Tampering Attribution")
        if monitor.is_running:
            st.markdown(
                '<span class="status-pill-active">● MONITORING ACTIVE</span>',
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                '<span class="status-pill-idle">○ STANDBY</span>',
                unsafe_allow_html=True,
            )

        st.markdown("---")
        page = st.radio(
            "Navigation",
            [
                "Overview",
                "Live Monitoring",
                "File Integrity",
                "Investigation Centre",
                "Reports",
            ],
            label_visibility="collapsed",
        )
        st.markdown("---")
        st.caption(f"Version {settings.version} | Apple Silicon Ready")
        st.caption("Attribution Policy: Never fabricates user/process; records UNKNOWN when unavailable.")

    if page == "Overview":
        render_overview(db=db, monitor=monitor)
    elif page == "Live Monitoring":
        render_live_monitoring(db=db, monitor=monitor, settings=settings, collector=_collector)
    elif page == "File Integrity":
        render_file_integrity(db=db, settings=settings)
    elif page == "Investigation Centre":
        render_investigation_centre(db=db)
    elif page == "Reports":
        render_reports_page(db=db, settings=settings)


if __name__ == "__main__":
    main()
