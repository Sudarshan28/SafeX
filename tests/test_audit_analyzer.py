"""Unit tests for AuditAnalyzer suspicious activity detection."""

from __future__ import annotations

from core.database import DatabaseManager
from forensic.audit_analyzer import AuditAnalyzer


def test_detects_sensitive_hash_tampering(tmp_path):
    db = DatabaseManager(tmp_path / "test.db")
    analyzer = AuditAnalyzer(db)

    res = analyzer.evaluate_event(
        {
            "event_type": "MODIFIED",
            "file_name": "confidential_report.txt",
            "file_path": str(tmp_path / "confidential_report.txt"),
            "integrity_status": "MODIFIED",
        }
    )
    assert res["severity"] == "HIGH"
    assert res["is_suspicious"] is True
    assert "SHA-256 hash mismatch" in (res["alert_reason"] or "")


def test_detects_extension_altering_rename(tmp_path):
    db = DatabaseManager(tmp_path / "test.db")
    analyzer = AuditAnalyzer(db)

    res = analyzer.evaluate_event(
        {
            "event_type": "RENAMED",
            "file_name": "data.enc",
            "file_path": str(tmp_path / "data.csv"),
            "dest_path": str(tmp_path / "data.enc"),
            "integrity_status": "RENAMED",
        }
    )
    assert res["severity"] == "HIGH"
    assert res["is_suspicious"] is True
    assert "extension altered" in (res["alert_reason"] or "").lower()
