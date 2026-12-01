"""Suspicious activity detection and rule-based forensic audit analyzer."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from core.database import DatabaseManager


SENSITIVE_NAME_KEYWORDS = (
    "confidential",
    "secret",
    "credential",
    "password",
    "token",
    "private",
    "financial",
    "salary",
    "audit",
    "key",
)

SENSITIVE_EXTENSIONS = (
    ".key",
    ".pem",
    ".env",
    ".db",
    ".sql",
    ".ini",
    ".json",
    ".csv",
)


class AuditAnalyzer:
    """Evaluates security events against forensic detection rules."""

    def __init__(
        self,
        db: DatabaseManager,
        burst_window_seconds: int = 10,
        burst_threshold: int = 5,
    ) -> None:
        self.db = db
        self.burst_window_seconds = burst_window_seconds
        self.burst_threshold = burst_threshold

    def evaluate_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Analyze a single event and return severity, suspicious flag, and reasons."""
        reasons: list[str] = []
        severity = "INFO"

        event_type = event.get("event_type", "")
        file_name = (event.get("file_name") or "").lower()
        file_path = event.get("file_path") or ""
        ext = Path(file_name).suffix.lower()
        integrity_status = event.get("integrity_status", "UNKNOWN")

        is_sensitive_name = any(kw in file_name for kw in SENSITIVE_NAME_KEYWORDS)
        is_sensitive_ext = ext in SENSITIVE_EXTENSIONS

        # Rule 1: Baseline tampering (hash mismatch on baselined file)
        if event_type == "MODIFIED" and integrity_status == "MODIFIED":
            reasons.append("SHA-256 hash mismatch against baseline")
            severity = "HIGH" if (is_sensitive_name or is_sensitive_ext) else "MEDIUM"

        # Rule 2: Deletion of monitored / baselined file
        if event_type == "DELETED":
            if event.get("sha256_before"):
                reasons.append("Baselined file deleted")
                severity = "HIGH" if is_sensitive_name else "MEDIUM"
            elif is_sensitive_name or is_sensitive_ext:
                reasons.append("Sensitive file deleted")
                severity = "MEDIUM"

        # Rule 3: Suspicious rename (especially extension change or sensitive file)
        if event_type == "RENAMED":
            dest_path = event.get("dest_path") or ""
            src_ext = Path(file_path).suffix.lower()
            dst_ext = Path(dest_path).suffix.lower()
            if src_ext and dst_ext and src_ext != dst_ext:
                reasons.append(f"File extension altered ({src_ext} -> {dst_ext})")
                severity = "HIGH"
            elif is_sensitive_name:
                reasons.append("Sensitive file renamed")
                severity = "MEDIUM"

        # Rule 4: Rapid burst activity (potential ransomware / bulk exfiltration / mass tampering)
        since_dt = datetime.now(timezone.utc) - timedelta(seconds=self.burst_window_seconds)
        recent = self.db.get_recent_events_since(since_dt.isoformat())
        if len(recent) + 1 >= self.burst_threshold:
            reasons.append(
                f"High-frequency burst: {len(recent) + 1} events within {self.burst_window_seconds}s"
            )
            if severity in ("INFO", "LOW", "MEDIUM"):
                severity = "HIGH"

        # Rule 5: Sensitive file created
        if event_type == "CREATED" and (is_sensitive_name or is_sensitive_ext):
            reasons.append("New sensitive/configuration file created")
            if severity == "INFO":
                severity = "LOW"

        is_suspicious = len(reasons) > 0 and severity in ("MEDIUM", "HIGH", "CRITICAL")
        return {
            "severity": severity,
            "is_suspicious": is_suspicious,
            "alert_reason": "; ".join(reasons) if reasons else None,
        }

    def calculate_risk_score(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Compute an overall 0-100 environment risk score from recorded events."""
        if not events:
            return {"score": 0, "level": "LOW", "summary": "No security events recorded."}

        weights = {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 3, "INFO": 0}
        raw = sum(weights.get(ev.get("severity", "INFO"), 0) for ev in events)
        score = min(100, raw)
        if score >= 70:
            level = "CRITICAL"
        elif score >= 40:
            level = "HIGH"
        elif score >= 15:
            level = "MEDIUM"
        else:
            level = "LOW"
        return {
            "score": score,
            "level": level,
            "summary": f"Risk score {score}/100 ({level}) across {len(events)} recorded events.",
        }
