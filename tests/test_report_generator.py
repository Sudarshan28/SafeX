"""Unit tests for PDF, CSV, and JSON report generation."""

from __future__ import annotations

import json

from core.database import DatabaseManager
from forensic.investigation import InvestigationEngine
from forensic.report_generator import (
    generate_csv_report,
    generate_json_report,
    generate_pdf_report,
)


def test_generate_all_report_formats(tmp_path):
    db = DatabaseManager(tmp_path / "test.db")
    db.insert_event(
        {
            "event_id": "EVT-RPT01",
            "timestamp": "2026-12-01T12:00:00+00:00",
            "event_type": "MODIFIED",
            "file_path": "/tmp/confidential.txt",
            "file_name": "confidential.txt",
            "file_size": 512,
            "sha256_before": "aaa",
            "sha256_after": "bbb",
            "username": "UNKNOWN",
            "file_owner": "sudarshan",
            "process_name": "UNKNOWN",
            "process_pid": None,
            "attribution_confidence": "NONE",
            "severity": "HIGH",
            "is_suspicious": True,
            "alert_reason": "SHA-256 hash mismatch",
            "integrity_status": "MODIFIED",
        }
    )

    engine = InvestigationEngine(db)
    case = engine.build_case_summary()

    json_str = generate_json_report(case, investigator="Test Analyst")
    parsed = json.loads(json_str)
    assert parsed["investigator"] == "Test Analyst"
    assert len(parsed["events"]) == 1

    csv_str = generate_csv_report(case["events"])
    assert "EVT-RPT01" in csv_str
    assert "confidential.txt" in csv_str

    pdf_path = tmp_path / "report.pdf"
    pdf_bytes = generate_pdf_report(case, investigator="Test Analyst", output_path=pdf_path)
    assert pdf_bytes.startswith(b"%PDF")
    assert pdf_path.exists()
    assert pdf_path.stat().st_size > 1000
