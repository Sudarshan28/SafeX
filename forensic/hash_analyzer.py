"""Hash comparison and tampering classification utilities."""

from __future__ import annotations

from typing import Any


def classify_integrity(
    event_type: str,
    sha256_before: str | None,
    sha256_after: str | None,
) -> tuple[str, str]:
    """Classify integrity status and tamper summary from before/after SHA-256 hashes.

    Returns:
        (integrity_status, summary_message)
    """
    if event_type == "DELETED":
        return "MISSING", "File deleted; post-event hash unavailable."

    if event_type == "CREATED":
        if sha256_after:
            return "NEW_FILE", f"New file created with SHA-256 {sha256_after[:16]}..."
        return "NEW_FILE", "New file created (hash pending or unreadable)."

    if event_type == "RENAMED":
        if sha256_before and sha256_after and sha256_before != sha256_after:
            return "MODIFIED", "File renamed AND content hash changed."
        return "RENAMED", "File path renamed; content hash unchanged or unbaselined."

    # MODIFIED
    if sha256_before and sha256_after:
        if sha256_before == sha256_after:
            return "VERIFIED", "File metadata touched; SHA-256 content hash unchanged."
        return (
            "MODIFIED",
            f"SHA-256 mismatch: {sha256_before[:12]}... -> {sha256_after[:12]}...",
        )
    if sha256_after and not sha256_before:
        return "UNBASELINED", "Modified file had no prior baseline hash."
    return "UNKNOWN", "Unable to compute SHA-256 hash."


def summarize_hash_changes(events: list[dict[str, Any]]) -> dict[str, int]:
    """Count integrity outcomes across a list of security events."""
    summary = {
        "VERIFIED": 0,
        "MODIFIED": 0,
        "NEW_FILE": 0,
        "MISSING": 0,
        "RENAMED": 0,
        "UNBASELINED": 0,
        "UNKNOWN": 0,
    }
    for ev in events:
        status = ev.get("integrity_status", "UNKNOWN")
        summary[status] = summary.get(status, 0) + 1
    return summary
