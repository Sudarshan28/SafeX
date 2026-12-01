"""Event collector orchestrating hashing, attribution, rule evaluation, and persistence."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config.settings import Settings
from core.database import DatabaseManager
from core.integrity_checker import compute_sha256, get_file_metadata
from core.process_tracker import ProcessTracker
from forensic.audit_analyzer import AuditAnalyzer
from forensic.hash_analyzer import classify_integrity


class EventCollector:
    """Processes raw filesystem events into enriched, persisted security records."""

    def __init__(self, db: DatabaseManager, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.process_tracker = ProcessTracker(
            timeout_sec=settings.process_attribution_timeout_sec
        )
        self.audit_analyzer = AuditAnalyzer(
            db=db,
            burst_window_seconds=settings.burst_window_seconds,
            burst_threshold=settings.burst_event_threshold,
        )
        self._json_lock = threading.Lock()

    def process_event(
        self,
        event_type: str,
        file_path: str,
        dest_path: str | None = None,
    ) -> dict[str, Any]:
        """Enrich a filesystem event with SHA-256, attribution, and anomaly analysis."""
        now_iso = datetime.now(timezone.utc).isoformat()
        target_path = str(Path(dest_path or file_path).resolve())
        src_path = str(Path(file_path).resolve())
        file_name = Path(target_path).name

        # Lookup prior baseline hash if any
        baseline = self.db.get_baseline(src_path)
        sha_before = baseline["sha256_hash"] if baseline else None

        # Compute current hash if file still exists
        sha_after: str | None = None
        file_size = 0
        if event_type != "DELETED" and Path(target_path).is_file():
            sha_after = compute_sha256(target_path, self.settings.max_hash_file_size_mb)
            file_size = get_file_metadata(target_path)["file_size"]

        integrity_status, _ = classify_integrity(event_type, sha_before, sha_after)

        # Honest OS attribution (UNKNOWN if no reliable process handle)
        attribution = self.process_tracker.attribute_file_event(target_path)

        event_record: dict[str, Any] = {
            "event_id": f"EVT-{uuid.uuid4().hex[:10].upper()}",
            "timestamp": now_iso,
            "event_type": event_type,
            "file_path": src_path,
            "dest_path": str(Path(dest_path).resolve()) if dest_path else None,
            "file_name": file_name,
            "file_size": file_size,
            "sha256_before": sha_before,
            "sha256_after": sha_after,
            "username": attribution.username,
            "file_owner": attribution.file_owner,
            "process_name": attribution.process_name,
            "process_pid": attribution.process_pid,
            "attribution_confidence": attribution.confidence,
            "attribution_note": attribution.note,
            "integrity_status": integrity_status,
        }

        analysis = self.audit_analyzer.evaluate_event(event_record)
        event_record.update(analysis)

        self.db.insert_event(event_record)

        # Update baseline status if a baselined file was modified or deleted
        if baseline:
            if event_type == "DELETED":
                self.db.update_baseline_status(src_path, "MISSING")
            elif integrity_status == "MODIFIED":
                self.db.update_baseline_status(src_path, "TAMPERED")

        # Create suspicious alert record when warranted
        if event_record["is_suspicious"]:
            self.db.insert_alert(
                {
                    "timestamp": now_iso,
                    "rule_id": f"SAFEX-{event_type}",
                    "title": f"{event_type} detected on {file_name}",
                    "description": event_record.get("alert_reason") or "Suspicious file activity",
                    "severity": event_record["severity"],
                    "file_path": src_path,
                    "event_id": event_record["event_id"],
                    "status": "OPEN",
                }
            )

        self._append_json_log(event_record)
        return event_record

    def _append_json_log(self, event: dict[str, Any]) -> None:
        """Append event record as JSON line to logs/security_events.json."""
        try:
            self.settings.json_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self._json_lock:
                with self.settings.json_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event, default=str) + "\n")
        except OSError:
            pass
