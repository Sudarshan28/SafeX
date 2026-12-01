"""Forensic investigation timeline builder and event correlation engine."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from core.database import DatabaseManager
from forensic.audit_analyzer import AuditAnalyzer
from forensic.hash_analyzer import summarize_hash_changes


class InvestigationEngine:
    """Correlates security events, baselines, and alerts into an investigation case."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db
        self.analyzer = AuditAnalyzer(db)

    def build_case_summary(self, limit: int = 500) -> dict[str, Any]:
        """Assemble a complete forensic investigation summary."""
        events = self.db.get_events(limit=limit)
        alerts = self.db.get_alerts(limit=limit)
        baselines = self.db.get_all_baselines()
        stats = self.db.get_event_stats()
        risk = self.analyzer.calculate_risk_score(events)
        integrity_summary = summarize_hash_changes(events)

        # Group events by target file for per-file forensic trail
        by_file: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for ev in events:
            by_file[ev["file_path"]].append(ev)

        hot_files = sorted(
            (
                {
                    "file_path": path,
                    "file_name": evs[0]["file_name"],
                    "event_count": len(evs),
                    "suspicious_count": sum(1 for e in evs if e.get("is_suspicious")),
                    "latest_event": evs[0]["event_type"],
                    "latest_timestamp": evs[0]["timestamp"],
                }
                for path, evs in by_file.items()
            ),
            key=lambda x: (x["suspicious_count"], x["event_count"]),
            reverse=True,
        )

        return {
            "stats": stats,
            "risk": risk,
            "integrity_summary": integrity_summary,
            "events": events,
            "alerts": alerts,
            "baselines": baselines,
            "hot_files": hot_files[:20],
        }

    def get_file_timeline(self, file_path: str) -> list[dict[str, Any]]:
        """Return chronological events for a specific file."""
        events = self.db.get_events(limit=500, search_query=file_path)
        exact = [
            e
            for e in events
            if e["file_path"] == file_path or e.get("dest_path") == file_path
        ]
        return list(reversed(exact))
