"""Fast, safe tampering simulation helper for live browser demos and Render cold starts."""

from __future__ import annotations

import time
from pathlib import Path

from config.settings import Settings
from core.database import DatabaseManager
from core.event_collector import EventCollector
from core.file_monitor import FileMonitorService
from core.integrity_checker import IntegrityChecker

ORIGINAL_CONF_TEXT = (
    "CONFIDENTIAL CORPORATE REPORT — Q4 SECURITY AUDIT\n"
    "Classification: INTERNAL / RESTRICTED\n"
    "Author: Information Security Team\n"
    "Summary: All production endpoints passed baseline vulnerability assessment.\n"
    "No unauthorized outbound transfers were observed during the audit window.\n"
)


def reset_sample_environment(db: DatabaseManager, settings: Settings) -> None:
    """Restore sample_data/ to clean baseline state and clear events/baselines."""
    sample_dir = settings.sample_data_dir
    sample_dir.mkdir(parents=True, exist_ok=True)
    conf_file = sample_dir / "confidential_report.txt"
    conf_file.write_text(ORIGINAL_CONF_TEXT, encoding="utf-8")

    for extra in ("exfil_staging.csv", "exfil_staging.enc", "temp_note.txt"):
        p = sample_dir / extra
        if p.exists():
            p.unlink()

    db.clear_events()
    db.clear_baselines()
    db.add_monitored_path(str(sample_dir))
    checker = IntegrityChecker(db=db, ignored_patterns=settings.ignored_patterns)
    checker.create_baseline([sample_dir])


def run_fast_simulation(
    db: DatabaseManager,
    collector: EventCollector,
    settings: Settings,
    monitor: FileMonitorService | None = None,
) -> dict[str, int]:
    """Execute a fast, realistic create/modify/rename/delete sequence on sample_data/.

    If the Watchdog monitor is not currently running, events are processed
    directly through EventCollector after performing the actual filesystem
    operations so startup and browser demos remain sub-second.
    """
    sample_dir = settings.sample_data_dir
    conf_file = sample_dir / "confidential_report.txt"

    # Ensure baseline exists before tampering
    if not db.get_all_baselines():
        conf_file.write_text(ORIGINAL_CONF_TEXT, encoding="utf-8")
        checker = IntegrityChecker(db=db, ignored_patterns=settings.ignored_patterns)
        checker.create_baseline([sample_dir])

    use_direct = monitor is None or not monitor.is_running

    # 1. Create suspicious CSV file
    staging = sample_dir / "exfil_staging.csv"
    staging.write_text("user_id,account_tier\n1001,ADMIN\n", encoding="utf-8")
    if use_direct:
        collector.process_event("CREATED", str(staging))
    else:
        time.sleep(0.35)

    # 2. Tamper with baselined confidential_report.txt
    conf_file.write_text(
        ORIGINAL_CONF_TEXT + "\n[UNAUTHORIZED EDIT] External transfer approved for batch #99.\n",
        encoding="utf-8",
    )
    if use_direct:
        collector.process_event("MODIFIED", str(conf_file))
    else:
        time.sleep(0.35)

    # 3. Rename with extension alteration (.csv -> .enc)
    renamed = sample_dir / "exfil_staging.enc"
    staging.rename(renamed)
    if use_direct:
        collector.process_event("RENAMED", str(staging), dest_path=str(renamed))
    else:
        time.sleep(0.35)

    # 4. Create & delete temporary scratch file
    temp_file = sample_dir / "temp_note.txt"
    temp_file.write_text("temporary scratch note\n", encoding="utf-8")
    if use_direct:
        collector.process_event("CREATED", str(temp_file))
    else:
        time.sleep(0.35)

    temp_file.unlink()
    if use_direct:
        collector.process_event("DELETED", str(temp_file))
    else:
        time.sleep(0.5)

    stats = db.get_event_stats()
    return {
        "total_events": stats["total_events"],
        "suspicious_events": stats["suspicious_events"],
    }
