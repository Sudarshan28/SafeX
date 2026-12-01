"""Honest OS user and process attribution tracker.

CRITICAL FORENSIC RULE:
SafeX never fabricates or guesses attribution. On macOS/Linux/Windows without
kernel-level audit subsystems (e.g. OpenBSM / EndpointSecurity / auditd),
filesystem events from Watchdog do not carry an authoritative PID or UID.
This module checks live open file descriptors via psutil; if an active process
explicitly holds an open handle to the target file, it records that process and
user with HIGH/MEDIUM confidence. Otherwise, it explicitly returns 'UNKNOWN'.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

import psutil

from core.integrity_checker import get_file_metadata


@dataclass(frozen=True)
class AttributionResult:
    """Structured attribution outcome with explicit confidence and forensic note."""

    username: str
    file_owner: str
    process_name: str
    process_pid: int | None
    confidence: str  # HIGH | MEDIUM | LOW | NONE
    note: str


class ProcessTracker:
    """Attempts live open-handle process attribution without ever fabricating data."""

    def __init__(self, timeout_sec: float = 0.25) -> None:
        self.timeout_sec = timeout_sec

    def attribute_file_event(self, file_path: str | Path) -> AttributionResult:
        """Inspect active processes for open handles to file_path.

        Returns UNKNOWN for username and process_name whenever reliable
        process-level evidence is unavailable.
        """
        target = str(Path(file_path).resolve())
        meta = get_file_metadata(target)
        file_owner = meta["file_owner"]

        deadline = time.monotonic() + self.timeout_sec
        matched_proc: tuple[int, str, str] | None = None

        try:
            for proc in psutil.process_iter(["pid", "name", "username"]):
                if time.monotonic() > deadline:
                    break
                try:
                    open_files = proc.open_files()
                    for of in open_files:
                        if of.path == target:
                            pid = proc.info.get("pid")
                            name = proc.info.get("name") or "UNKNOWN"
                            user = proc.info.get("username") or "UNKNOWN"
                            matched_proc = (int(pid), str(name), str(user))
                            break
                    if matched_proc:
                        break
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
        except Exception:
            matched_proc = None

        if matched_proc is not None:
            pid, proc_name, proc_user = matched_proc
            return AttributionResult(
                username=proc_user,
                file_owner=file_owner,
                process_name=proc_name,
                process_pid=pid,
                confidence="HIGH",
                note=(
                    f"Matched active process '{proc_name}' (PID {pid}) holding open "
                    f"file descriptor to target path."
                ),
            )

        return AttributionResult(
            username="UNKNOWN",
            file_owner=file_owner,
            process_name="UNKNOWN",
            process_pid=None,
            confidence="NONE",
            note=(
                "No active process held an open file handle at capture time, and OS "
                "kernel audit (EndpointSecurity/auditd) is not attached. Acting user "
                "and process recorded as UNKNOWN to preserve forensic integrity."
            ),
        )
