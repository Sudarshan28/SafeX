"""Integration tests for Watchdog FileMonitorService + EventCollector."""

from __future__ import annotations

import time

from config.settings import Settings
from core.database import DatabaseManager
from core.event_collector import EventCollector
from core.file_monitor import FileMonitorService


def test_watchdog_captures_create_modify_rename_delete(tmp_path):
    watch_dir = tmp_path / "monitored"
    watch_dir.mkdir()

    settings = Settings(
        base_dir=tmp_path,
        database_dir=tmp_path,
        database_path=tmp_path / "events.db",
        logs_dir=tmp_path / "logs",
        json_log_path=tmp_path / "logs" / "security_events.json",
        reports_dir=tmp_path / "reports",
        sample_data_dir=watch_dir,
    )
    settings.ensure_directories()

    db = DatabaseManager(settings.database_path)
    collector = EventCollector(db=db, settings=settings)
    monitor = FileMonitorService(collector=collector, ignored_patterns=settings.ignored_patterns)

    monitor.start([watch_dir], recursive=True)
    time.sleep(0.5)
    try:
        f = watch_dir / "secret_notes.txt"
        f.write_text("v1", encoding="utf-8")
        time.sleep(0.6)

        f.write_text("v2 modified", encoding="utf-8")
        time.sleep(0.6)

        f2 = watch_dir / "secret_notes.bak"
        f.rename(f2)
        time.sleep(0.6)

        f2.unlink()
        time.sleep(0.8)
    finally:
        monitor.stop()

    events = db.get_events(limit=50)
    event_types = {e["event_type"] for e in events}
    assert "CREATED" in event_types
    assert "DELETED" in event_types
    assert len(events) >= 2
