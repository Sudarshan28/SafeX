"""File Integrity page for SHA-256 baseline creation and tampering verification."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from config.settings import Settings
from core.database import DatabaseManager
from core.integrity_checker import IntegrityChecker
from ui.styles import render_kpi_card, render_page_header


def render_file_integrity(db: DatabaseManager, settings: Settings) -> None:
    """Render the File Integrity & SHA-256 baseline comparison page."""
    render_page_header(
        "File Integrity & SHA-256 Verification",
        "Establish cryptographic file baselines and detect unauthorized modifications, deletions, or untracked files.",
    )

    checker = IntegrityChecker(
        db=db,
        ignored_patterns=settings.ignored_patterns,
        max_size_mb=settings.max_hash_file_size_mb,
    )

    monitored = [p["path"] for p in db.get_monitored_paths(enabled_only=True)]
    if not monitored:
        monitored = settings.default_watch_paths

    col1, col2, col3 = st.columns([1.2, 1.2, 2])
    with col1:
        if st.button("Create / Refresh Baseline", type="primary", use_container_width=True):
            res = checker.create_baseline(monitored)
            st.success(
                f"Baseline updated: {res['indexed']} file(s) hashed, {res['skipped']} skipped."
            )
    with col2:
        run_verify = st.button("Run Integrity Verification", use_container_width=True)
    with col3:
        st.caption(
            f"Target directories: {', '.join(monitored)}"
        )

    verification_results = checker.verify_all(monitored) if (run_verify or db.get_all_baselines()) else []

    if verification_results:
        verified_cnt = sum(1 for r in verification_results if r["status"] == "VERIFIED")
        tampered_cnt = sum(1 for r in verification_results if r["status"] == "TAMPERED")
        missing_cnt = sum(1 for r in verification_results if r["status"] == "MISSING")
        new_cnt = sum(1 for r in verification_results if r["status"] == "NEW_UNTRACKED")

        k1, k2, k3, k4 = st.columns(4)
        with k1:
            render_kpi_card("Verified", verified_cnt, "Matches SHA-256 baseline", "#10B981")
        with k2:
            render_kpi_card(
                "Tampered",
                tampered_cnt,
                "SHA-256 mismatch detected",
                "#EF4444" if tampered_cnt else "#10B981",
            )
        with k3:
            render_kpi_card(
                "Missing",
                missing_cnt,
                "Baselined files deleted/moved",
                "#F97316" if missing_cnt else "#10B981",
            )
        with k4:
            render_kpi_card(
                "New Untracked",
                new_cnt,
                "Files not yet in baseline",
                "#38BDF8",
            )

        st.subheader("SHA-256 Baseline Comparison Table")
        df = pd.DataFrame(verification_results)
        display_cols = [
            "file_name",
            "status",
            "file_owner",
            "baseline_size",
            "current_size",
            "baseline_hash",
            "current_hash",
            "file_path",
        ]
        st.dataframe(df[display_cols], use_container_width=True, hide_index=True)
    else:
        st.info("No baseline exists yet. Click **Create / Refresh Baseline** to snapshot monitored files.")
