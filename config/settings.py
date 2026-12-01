"""Centralized configuration for SafeX – Digital File Access & Tampering Attribution System."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent


@dataclass
class Settings:
    """Application settings and directory paths."""

    app_name: str = "SafeX"
    app_subtitle: str = "Digital File Access & Tampering Attribution System"
    version: str = "1.0.0"

    base_dir: Path = BASE_DIR
    database_dir: Path = field(default_factory=lambda: BASE_DIR / "database")
    database_path: Path = field(default_factory=lambda: BASE_DIR / "database" / "events.db")
    logs_dir: Path = field(default_factory=lambda: BASE_DIR / "logs")
    json_log_path: Path = field(default_factory=lambda: BASE_DIR / "logs" / "security_events.json")
    reports_dir: Path = field(default_factory=lambda: BASE_DIR / "reports")
    sample_data_dir: Path = field(default_factory=lambda: BASE_DIR / "sample_data")

    # Monitoring & detection thresholds
    default_watch_paths: list[str] = field(
        default_factory=lambda: [str(BASE_DIR / "sample_data")]
    )
    ignored_patterns: tuple[str, ...] = (
        ".DS_Store",
        "__pycache__",
        ".git",
        ".venv",
        ".swp",
        ".tmp",
        "~$",
    )
    sensitive_extensions: tuple[str, ...] = (
        ".txt",
        ".csv",
        ".json",
        ".ini",
        ".env",
        ".key",
        ".pem",
        ".db",
        ".sql",
        ".pdf",
        ".docx",
        ".xlsx",
        ".py",
        ".sh",
    )
    burst_window_seconds: int = 10
    burst_event_threshold: int = 5
    max_hash_file_size_mb: int = 256
    process_attribution_timeout_sec: float = 0.25

    def ensure_directories(self) -> None:
        """Create required runtime directories if they do not exist."""
        for directory in (
            self.database_dir,
            self.logs_dir,
            self.reports_dir,
            self.sample_data_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)


def get_settings() -> Settings:
    """Return initialized Settings with environment overrides applied."""
    settings = Settings()
    db_override = os.environ.get("SAFEX_DB_PATH")
    if db_override:
        settings.database_path = Path(db_override)
        settings.database_dir = settings.database_path.parent
    settings.ensure_directories()
    return settings
