"""Reports page for generating and downloading PDF, CSV, and JSON investigation reports."""

from __future__ import annotations

from datetime import datetime, timezone

import streamlit as st

from config.settings import Settings
from core.database import DatabaseManager
from forensic.investigation import InvestigationEngine
from forensic.report_generator import (
    generate_csv_report,
    generate_json_report,
    generate_pdf_report,
)
from ui.styles import render_page_header


def render_reports_page(db: DatabaseManager, settings: Settings) -> None:
    """Render the Investigation Reports generation and export page."""
    render_page_header(
        "Forensic Investigation Reports",
        "Export structured incident evidence and integrity audit summaries in PDF, CSV, and JSON formats.",
    )

    investigator = st.text_input("Investigator / Analyst Name", value="Sudarshan Gupta")

    engine = InvestigationEngine(db)
    case_summary = engine.build_case_summary(limit=500)
    stats = case_summary["stats"]
    risk = case_summary["risk"]

    st.markdown(
        f"**Case Snapshot:** `{stats['total_events']}` total events | "
        f"`{stats['suspicious_events']}` suspicious | "
        f"`{stats['open_alerts']}` open alerts | "
        f"Risk Score: `{risk['score']}/100 ({risk['level']})`"
    )

    timestamp_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    pdf_bytes = generate_pdf_report(case_summary, investigator=investigator)
    csv_text = generate_csv_report(case_summary["events"])
    json_text = generate_json_report(case_summary, investigator=investigator)

    c1, c2, c3 = st.columns(3)
    with c1:
        st.download_button(
            label="Download PDF Report",
            data=pdf_bytes,
            file_name=f"safex_investigation_report_{timestamp_tag}.pdf",
            mime="application/pdf",
            use_container_width=True,
            type="primary",
        )
    with c2:
        st.download_button(
            label="Download CSV Evidence",
            data=csv_text.encode("utf-8"),
            file_name=f"safex_events_{timestamp_tag}.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with c3:
        st.download_button(
            label="Download JSON Report",
            data=json_text.encode("utf-8"),
            file_name=f"safex_report_{timestamp_tag}.json",
            mime="application/json",
            use_container_width=True,
        )

    if st.button("Save All Formats to `reports/` Directory"):
        settings.reports_dir.mkdir(parents=True, exist_ok=True)
        (settings.reports_dir / "investigation_report.pdf").write_bytes(pdf_bytes)
        (settings.reports_dir / "investigation_report.csv").write_text(csv_text, encoding="utf-8")
        (settings.reports_dir / "investigation_report.json").write_text(json_text, encoding="utf-8")
        st.success(f"Saved PDF, CSV, and JSON reports to `{settings.reports_dir}`.")

    with st.expander("Preview JSON Report Payload"):
        st.code(json_text[:4000], language="json")
