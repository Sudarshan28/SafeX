"""SafeX launcher entrypoint (launches Streamlit dashboard or headless monitor)."""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

from config.settings import get_settings
from core.database import DatabaseManager
from core.event_collector import EventCollector
from core.file_monitor import FileMonitorService
from core.integrity_checker import IntegrityChecker


def run_headless(watch_dir: str | None = None) -> None:
    """Run SafeX in headless CLI monitoring mode."""
    settings = get_settings()
    db = DatabaseManager(settings.database_path)
    target_dirs = [watch_dir] if watch_dir else settings.default_watch_paths

    checker = IntegrityChecker(db, ignored_patterns=settings.ignored_patterns)
    baseline_res = checker.create_baseline(target_dirs)
    print(f"[SafeX] Baseline indexed {baseline_res['indexed']} files.")

    collector = EventCollector(db=db, settings=settings)
    monitor = FileMonitorService(collector=collector, ignored_patterns=settings.ignored_patterns)
    active = monitor.start(target_dirs, recursive=True)
    print(f"[SafeX] Monitoring active on: {active}. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[SafeX] Stopping monitor...")
        monitor.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="SafeX Digital File Access & Tampering Attribution")
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Run filesystem monitor in CLI mode without launching Streamlit.",
    )
    parser.add_argument(
        "--watch",
        type=str,
        default=None,
        help="Directory to watch in headless mode.",
    )
    args = parser.parse_args()

    if args.headless:
        run_headless(args.watch)
    else:
        app_path = Path(__file__).resolve().parent / "app.py"
        subprocess.run(
            [sys.executable, "-m", "streamlit", "run", str(app_path)],
            check=False,
        )


if __name__ == "__main__":
    main()
