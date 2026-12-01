"""SafeX Live Demonstration Script.

Creates a SHA-256 baseline on sample_data/, launches the real Watchdog
FileMonitorService, simulates file creation, modification, renaming, and
deletion, and generates sample PDF/CSV/JSON investigation reports.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from config.settings import get_settings
from core.database import DatabaseManager
from core.event_collector import EventCollector
from core.file_monitor import FileMonitorService
from core.integrity_checker import IntegrityChecker
from forensic.investigation import InvestigationEngine
from forensic.report_generator import (
    generate_csv_report,
    generate_json_report,
    generate_pdf_report,
)


def run_demo(reset_only: bool = False) -> None:
    settings = get_settings()
    sample_dir = settings.sample_data_dir
    conf_file = sample_dir / "confidential_report.txt"

    original_conf_text = (
        "CONFIDENTIAL CORPORATE REPORT — Q4 SECURITY AUDIT\n"
        "Classification: INTERNAL / RESTRICTED\n"
        "Author: Information Security Team\n"
        "Summary: All production endpoints passed baseline vulnerability assessment.\n"
        "No unauthorized outbound transfers were observed during the audit window.\n"
    )

    if reset_only:
        conf_file.write_text(original_conf_text, encoding="utf-8")
        for extra in ("exfil_staging.csv", "exfil_staging.enc", "temp_note.txt"):
            p = sample_dir / extra
            if p.exists():
                p.unlink()
        db = DatabaseManager(settings.database_path)
        db.clear_events()
        db.clear_baselines()
        print("[SafeX Demo] Sample data and database reset cleanly.")
        return

    # Ensure clean starting state
    conf_file.write_text(original_conf_text, encoding="utf-8")
    db = DatabaseManager(settings.database_path)
    db.clear_events()
    db.clear_baselines()
    db.add_monitored_path(str(sample_dir))

    checker = IntegrityChecker(db=db, ignored_patterns=settings.ignored_patterns)
    baseline_res = checker.create_baseline([sample_dir])
    print(f"[SafeX Demo] Baseline created: {baseline_res['indexed']} files indexed.")

    collector = EventCollector(db=db, settings=settings)
    monitor = FileMonitorService(collector=collector, ignored_patterns=settings.ignored_patterns)
    monitor.start([sample_dir], recursive=True)
    time.sleep(0.8)

    try:
        # 1. Create a suspicious sensitive file
        staging_file = sample_dir / "exfil_staging.csv"
        staging_file.write_text("user_id,account_tier\n1001,ADMIN\n", encoding="utf-8")
        print("[SafeX Demo] Created exfil_staging.csv")
        time.sleep(0.8)

        # 2. Tamper with baselined confidential_report.txt
        with conf_file.open("a", encoding="utf-8") as fh:
            fh.write("\n[UNAUTHORIZED EDIT] External transfer approved for batch #99.\n")
        print("[SafeX Demo] Modified confidential_report.txt (SHA-256 tamper)")
        time.sleep(0.8)

        # 3. Rename file with extension change
        renamed_file = sample_dir / "exfil_staging.enc"
        staging_file.rename(renamed_file)
        print("[SafeX Demo] Renamed exfil_staging.csv -> exfil_staging.enc")
        time.sleep(0.8)

        # 4. Create & delete a temporary file
        temp_file = sample_dir / "temp_note.txt"
        temp_file.write_text("temporary scratch note\n", encoding="utf-8")
        time.sleep(0.6)
        temp_file.unlink()
        print("[SafeX Demo] Created and deleted temp_note.txt")
        time.sleep(1.0)
    finally:
        monitor.stop()

    # Run verification & generate sample reports
    checker.verify_all([sample_dir])
    engine = InvestigationEngine(db)
    case = engine.build_case_summary()

    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    generate_pdf_report(
        case,
        investigator="Sudarshan Gupta",
        output_path=settings.reports_dir / "sample_investigation_report.pdf",
    )
    (settings.reports_dir / "sample_investigation_report.csv").write_text(
        generate_csv_report(case["events"]), encoding="utf-8"
    )
    (settings.reports_dir / "sample_investigation_report.json").write_text(
        generate_json_report(case, investigator="Sudarshan Gupta"), encoding="utf-8"
    )

    stats = case["stats"]
    print(
        f"[SafeX Demo] Complete! Events={stats['total_events']}, "
        f"Suspicious={stats['suspicious_events']}, "
        f"Alerts={stats['open_alerts']}, "
        f"Risk={case['risk']['score']}/100 ({case['risk']['level']})"
    )
    print(f"[SafeX Demo] Sample reports saved in {settings.reports_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SafeX Live Tampering Demonstration")
    parser.add_argument("--reset", action="store_true", help="Reset sample_data and database")
    args = parser.parse_args()
    run_demo(reset_only=args.reset)
