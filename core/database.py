"""Thread-safe SQLite database manager for SafeX security events, baselines, and alerts."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


class DatabaseManager:
    """Manages SQLite persistence for SafeX with thread-safe WAL-mode connections."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = sqlite3.connect(
                str(self.db_path),
                timeout=30.0,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA foreign_keys=ON;")
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    dest_path TEXT,
                    file_name TEXT NOT NULL,
                    file_size INTEGER,
                    sha256_before TEXT,
                    sha256_after TEXT,
                    username TEXT NOT NULL DEFAULT 'UNKNOWN',
                    file_owner TEXT NOT NULL DEFAULT 'UNKNOWN',
                    process_name TEXT NOT NULL DEFAULT 'UNKNOWN',
                    process_pid INTEGER,
                    attribution_confidence TEXT NOT NULL DEFAULT 'NONE',
                    attribution_note TEXT,
                    severity TEXT NOT NULL DEFAULT 'INFO',
                    is_suspicious INTEGER NOT NULL DEFAULT 0,
                    alert_reason TEXT,
                    integrity_status TEXT NOT NULL DEFAULT 'UNKNOWN'
                );

                CREATE INDEX IF NOT EXISTS idx_events_timestamp
                    ON security_events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_events_type
                    ON security_events(event_type);
                CREATE INDEX IF NOT EXISTS idx_events_file_path
                    ON security_events(file_path);
                CREATE INDEX IF NOT EXISTS idx_events_suspicious
                    ON security_events(is_suspicious);

                CREATE TABLE IF NOT EXISTS file_baselines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_path TEXT UNIQUE NOT NULL,
                    file_name TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    file_owner TEXT NOT NULL DEFAULT 'UNKNOWN',
                    permissions TEXT,
                    last_modified TEXT,
                    baseline_created_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'VERIFIED'
                );

                CREATE TABLE IF NOT EXISTS monitored_paths (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    path TEXT UNIQUE NOT NULL,
                    added_at TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS suspicious_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    file_path TEXT,
                    event_id TEXT,
                    status TEXT NOT NULL DEFAULT 'OPEN'
                );
                """
            )

    # ------------------------------------------------------------------
    # Security Events
    # ------------------------------------------------------------------
    def insert_event(self, event: dict[str, Any]) -> int:
        """Insert a security event record and return its row ID."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO security_events (
                    event_id, timestamp, event_type, file_path, dest_path,
                    file_name, file_size, sha256_before, sha256_after,
                    username, file_owner, process_name, process_pid,
                    attribution_confidence, attribution_note, severity,
                    is_suspicious, alert_reason, integrity_status
                ) VALUES (
                    :event_id, :timestamp, :event_type, :file_path, :dest_path,
                    :file_name, :file_size, :sha256_before, :sha256_after,
                    :username, :file_owner, :process_name, :process_pid,
                    :attribution_confidence, :attribution_note, :severity,
                    :is_suspicious, :alert_reason, :integrity_status
                )
                """,
                {
                    "event_id": event["event_id"],
                    "timestamp": event["timestamp"],
                    "event_type": event["event_type"],
                    "file_path": event["file_path"],
                    "dest_path": event.get("dest_path"),
                    "file_name": event["file_name"],
                    "file_size": event.get("file_size"),
                    "sha256_before": event.get("sha256_before"),
                    "sha256_after": event.get("sha256_after"),
                    "username": event.get("username") or "UNKNOWN",
                    "file_owner": event.get("file_owner") or "UNKNOWN",
                    "process_name": event.get("process_name") or "UNKNOWN",
                    "process_pid": event.get("process_pid"),
                    "attribution_confidence": event.get("attribution_confidence") or "NONE",
                    "attribution_note": event.get("attribution_note") or "",
                    "severity": event.get("severity") or "INFO",
                    "is_suspicious": 1 if event.get("is_suspicious") else 0,
                    "alert_reason": event.get("alert_reason"),
                    "integrity_status": event.get("integrity_status") or "UNKNOWN",
                },
            )
            return int(cursor.lastrowid)

    def get_events(
        self,
        limit: int = 200,
        event_type: str | None = None,
        severity: str | None = None,
        suspicious_only: bool = False,
        search_query: str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve filtered security events ordered newest first."""
        clauses: list[str] = []
        params: list[Any] = []

        if event_type and event_type != "ALL":
            clauses.append("event_type = ?")
            params.append(event_type)
        if severity and severity != "ALL":
            clauses.append("severity = ?")
            params.append(severity)
        if suspicious_only:
            clauses.append("is_suspicious = 1")
        if search_query:
            clauses.append(
                "(file_path LIKE ? OR file_name LIKE ? OR username LIKE ? OR process_name LIKE ? OR alert_reason LIKE ?)"
            )
            like = f"%{search_query}%"
            params.extend([like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM security_events {where_sql} ORDER BY timestamp DESC, id DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def get_recent_events_since(self, since_iso: str) -> list[dict[str, Any]]:
        """Fetch events recorded at or after the given ISO timestamp."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events WHERE timestamp >= ? ORDER BY timestamp DESC",
                (since_iso,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_event_stats(self) -> dict[str, Any]:
        """Return aggregate counts for dashboard KPIs and charts."""
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
            suspicious = conn.execute(
                "SELECT COUNT(*) FROM security_events WHERE is_suspicious = 1"
            ).fetchone()[0]
            by_type = {
                row["event_type"]: row["cnt"]
                for row in conn.execute(
                    "SELECT event_type, COUNT(*) AS cnt FROM security_events GROUP BY event_type"
                ).fetchall()
            }
            by_severity = {
                row["severity"]: row["cnt"]
                for row in conn.execute(
                    "SELECT severity, COUNT(*) AS cnt FROM security_events GROUP BY severity"
                ).fetchall()
            }
            attributed = conn.execute(
                "SELECT COUNT(*) FROM security_events WHERE process_name != 'UNKNOWN'"
            ).fetchone()[0]
            baselines = conn.execute("SELECT COUNT(*) FROM file_baselines").fetchone()[0]
            open_alerts = conn.execute(
                "SELECT COUNT(*) FROM suspicious_alerts WHERE status = 'OPEN'"
            ).fetchone()[0]

        return {
            "total_events": total,
            "suspicious_events": suspicious,
            "by_type": by_type,
            "by_severity": by_severity,
            "attributed_events": attributed,
            "baseline_count": baselines,
            "open_alerts": open_alerts,
        }

    def clear_events(self) -> None:
        """Delete all security events and alerts (used for demo reset)."""
        with self._connect() as conn:
            conn.execute("DELETE FROM security_events")
            conn.execute("DELETE FROM suspicious_alerts")

    # ------------------------------------------------------------------
    # File Baselines
    # ------------------------------------------------------------------
    def upsert_baseline(self, record: dict[str, Any]) -> None:
        """Insert or update a file integrity baseline record."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO file_baselines (
                    file_path, file_name, sha256_hash, file_size,
                    file_owner, permissions, last_modified, baseline_created_at, status
                ) VALUES (
                    :file_path, :file_name, :sha256_hash, :file_size,
                    :file_owner, :permissions, :last_modified, :baseline_created_at, :status
                )
                ON CONFLICT(file_path) DO UPDATE SET
                    file_name = excluded.file_name,
                    sha256_hash = excluded.sha256_hash,
                    file_size = excluded.file_size,
                    file_owner = excluded.file_owner,
                    permissions = excluded.permissions,
                    last_modified = excluded.last_modified,
                    baseline_created_at = excluded.baseline_created_at,
                    status = excluded.status
                """,
                record,
            )

    def get_baseline(self, file_path: str) -> dict[str, Any] | None:
        """Fetch the baseline record for a given file path."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM file_baselines WHERE file_path = ?",
                (file_path,),
            ).fetchone()
            return dict(row) if row else None

    def get_all_baselines(self) -> list[dict[str, Any]]:
        """Return all stored file baseline records."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM file_baselines ORDER BY file_name ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def update_baseline_status(self, file_path: str, status: str) -> None:
        """Update integrity status on an existing baseline entry."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE file_baselines SET status = ? WHERE file_path = ?",
                (status, file_path),
            )

    def clear_baselines(self) -> None:
        """Remove all baseline entries."""
        with self._connect() as conn:
            conn.execute("DELETE FROM file_baselines")

    # ------------------------------------------------------------------
    # Monitored Paths
    # ------------------------------------------------------------------
    def add_monitored_path(self, path: str) -> None:
        """Register a directory path for monitoring."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO monitored_paths (path, added_at, enabled)
                VALUES (?, ?, 1)
                ON CONFLICT(path) DO UPDATE SET enabled = 1
                """,
                (path, now),
            )

    def remove_monitored_path(self, path: str) -> None:
        """Remove a directory path from monitoring."""
        with self._connect() as conn:
            conn.execute("DELETE FROM monitored_paths WHERE path = ?", (path,))

    def get_monitored_paths(self, enabled_only: bool = True) -> list[dict[str, Any]]:
        """List configured monitored directories."""
        sql = "SELECT * FROM monitored_paths"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY id ASC"
        with self._connect() as conn:
            rows = conn.execute(sql).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Suspicious Alerts
    # ------------------------------------------------------------------
    def insert_alert(self, alert: dict[str, Any]) -> int:
        """Insert a suspicious activity alert."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO suspicious_alerts (
                    timestamp, rule_id, title, description,
                    severity, file_path, event_id, status
                ) VALUES (
                    :timestamp, :rule_id, :title, :description,
                    :severity, :file_path, :event_id, :status
                )
                """,
                {
                    "timestamp": alert["timestamp"],
                    "rule_id": alert["rule_id"],
                    "title": alert["title"],
                    "description": alert["description"],
                    "severity": alert["severity"],
                    "file_path": alert.get("file_path"),
                    "event_id": alert.get("event_id"),
                    "status": alert.get("status", "OPEN"),
                },
            )
            return int(cursor.lastrowid)

    def get_alerts(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        """Retrieve suspicious alerts."""
        clauses = []
        params: list[Any] = []
        if status and status != "ALL":
            clauses.append("status = ?")
            params.append(status)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM suspicious_alerts {where_sql} ORDER BY timestamp DESC, id DESC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def update_alert_status(self, alert_id: int, status: str) -> None:
        """Update the investigation status of an alert."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE suspicious_alerts SET status = ? WHERE id = ?",
                (status, alert_id),
            )
