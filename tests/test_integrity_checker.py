"""Unit tests for SHA-256 IntegrityChecker."""

from __future__ import annotations

from core.database import DatabaseManager
from core.integrity_checker import IntegrityChecker, compute_sha256


def test_compute_sha256_and_baseline_verification(tmp_path):
    watch_dir = tmp_path / "data"
    watch_dir.mkdir()
    doc = watch_dir / "report.txt"
    doc.write_text("original content", encoding="utf-8")

    db = DatabaseManager(tmp_path / "test.db")
    checker = IntegrityChecker(db)

    res = checker.create_baseline([watch_dir])
    assert res["indexed"] == 1

    # Initially verified
    ver1 = checker.verify_all([watch_dir])
    assert len(ver1) == 1
    assert ver1[0]["status"] == "VERIFIED"
    assert ver1[0]["baseline_hash"] == compute_sha256(doc)

    # Modify file -> TAMPERED
    doc.write_text("tampered content", encoding="utf-8")
    ver2 = checker.verify_all([watch_dir])
    assert ver2[0]["status"] == "TAMPERED"
    assert ver2[0]["current_hash"] != ver2[0]["baseline_hash"]

    # Add untracked file -> NEW_UNTRACKED
    extra = watch_dir / "new_file.txt"
    extra.write_text("hello", encoding="utf-8")
    ver3 = checker.verify_all([watch_dir])
    statuses = {r["file_name"]: r["status"] for r in ver3}
    assert statuses["new_file.txt"] == "NEW_UNTRACKED"

    # Delete baselined file -> MISSING
    doc.unlink()
    ver4 = checker.verify_all([watch_dir])
    statuses_after = {r["file_name"]: r["status"] for r in ver4}
    assert statuses_after["report.txt"] == "MISSING"
