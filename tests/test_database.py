"""Unit tests for SQLite DatabaseManager."""

from __future__ import annotations

from datetime import datetime, timezone

from core.database import DatabaseManager


def test_insert_and_query_events(tmp_path):
    db = DatabaseManager(tmp_path / "test.db")
    now = datetime.now(timezone.utc).isoformat()

    db.insert_event(
        {
            "event_id": "EVT-TEST001",
            "timestamp": now,
            "event_type": "MODIFIED",
            "file_path": "/tmp/secret.txt",
            "file_name": "secret.txt",
            "file_size": 128,
            "sha256_before": "abc",
            "sha256_after": "def",
            "username": "UNKNOWN",
            "file_owner": "tester",
            "process_name": "UNKNOWN",
            "process_pid": None,
            "attribution_confidence": "NONE",
            "severity": "HIGH",
            "is_suspicious": True,
            "alert_reason": "SHA-256 mismatch",
            "integrity_status": "MODIFIED",
        }
    )

    events = db.get_events(limit=10)
    assert len(events) == 1
    assert events[0]["event_id"] == "EVT-TEST001"
    assert events[0]["username"] == "UNKNOWN"
    assert events[0]["is_suspicious"] == 1

    stats = db.get_event_stats()
    assert stats["total_events"] == 1
    assert stats["suspicious_events"] == 1


def test_monitored_paths_and_alerts(tmp_path):
    db = DatabaseManager(tmp_path / "test.db")
    db.add_monitored_path("/tmp/watch_me")
    paths = db.get_monitored_paths()
    assert len(paths) == 1
    assert paths[0]["path"] == "/tmp/watch_me"

    alert_id = db.insert_alert(
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "rule_id": "SAFEX-MODIFIED",
            "title": "Tamper alert",
            "description": "Hash mismatch",
            "severity": "HIGH",
            "file_path": "/tmp/watch_me/a.txt",
            "event_id": "EVT-1",
        }
    )
    assert alert_id > 0
    db.update_alert_status(alert_id, "RESOLVED")
    alerts = db.get_alerts(status="RESOLVED")
    assert len(alerts) == 1
    assert alerts[0]["status"] == "RESOLVED"
