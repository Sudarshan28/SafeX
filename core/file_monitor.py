"""Real-time Watchdog filesystem monitor with event debouncing."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Iterable

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from core.event_collector import EventCollector


class SafeXEventHandler(FileSystemEventHandler):
    """Watchdog event handler that filters, debounces, and forwards file events."""

    def __init__(
        self,
        collector: EventCollector,
        ignored_patterns: tuple[str, ...] = (".DS_Store", "__pycache__", ".git", ".venv"),
        debounce_seconds: float = 0.4,
    ) -> None:
        super().__init__()
        self.collector = collector
        self.ignored_patterns = ignored_patterns
        self.debounce_seconds = debounce_seconds
        self._last_seen: dict[tuple[str, str], float] = {}
        self._lock = threading.Lock()

    def _should_ignore(self, path: str) -> bool:
        return any(pat in path for pat in self.ignored_patterns)

    def _is_debounced(self, event_type: str, path: str) -> bool:
        now = time.monotonic()
        key = (event_type, path)
        with self._lock:
            prev = self._last_seen.get(key)
            if prev is not None and (now - prev) < self.debounce_seconds:
                return True
            self._last_seen[key] = now
            return False

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        if not self._is_debounced("CREATED", event.src_path):
            self.collector.process_event("CREATED", event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        if not self._is_debounced("MODIFIED", event.src_path):
            self.collector.process_event("MODIFIED", event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory or self._should_ignore(event.src_path):
            return
        if not self._is_debounced("DELETED", event.src_path):
            self.collector.process_event("DELETED", event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        dest = getattr(event, "dest_path", None)
        if self._should_ignore(event.src_path) or (dest and self._should_ignore(dest)):
            return
        if not self._is_debounced("RENAMED", event.src_path):
            self.collector.process_event("RENAMED", event.src_path, dest_path=dest)


class FileMonitorService:
    """Manages the Watchdog Observer lifecycle across one or more directories."""

    def __init__(
        self,
        collector: EventCollector,
        ignored_patterns: tuple[str, ...] = (".DS_Store", "__pycache__", ".git", ".venv"),
    ) -> None:
        self.collector = collector
        self.ignored_patterns = ignored_patterns
        self._observer: Observer | None = None
        self._lock = threading.Lock()
        self._active_paths: list[str] = []

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._observer is not None and self._observer.is_alive()

    @property
    def active_paths(self) -> list[str]:
        with self._lock:
            return list(self._active_paths)

    def start(self, directories: Iterable[str | Path], recursive: bool = True) -> list[str]:
        """Start monitoring the given directories."""
        with self._lock:
            if self._observer is not None and self._observer.is_alive():
                return list(self._active_paths)

            observer = Observer()
            handler = SafeXEventHandler(
                collector=self.collector,
                ignored_patterns=self.ignored_patterns,
            )
            scheduled: list[str] = []
            for raw in directories:
                path = Path(raw).resolve()
                if path.exists() and path.is_dir():
                    observer.schedule(handler, str(path), recursive=recursive)
                    scheduled.append(str(path))

            observer.start()
            self._observer = observer
            self._active_paths = scheduled
            return scheduled

    def stop(self) -> None:
        """Stop the active Watchdog observer cleanly."""
        with self._lock:
            if self._observer is not None:
                self._observer.stop()
                self._observer.join(timeout=3.0)
                self._observer = None
                self._active_paths = []
