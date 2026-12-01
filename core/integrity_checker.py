"""SHA-256 cryptographic file integrity checker and baseline manager."""

from __future__ import annotations

import hashlib
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.database import DatabaseManager

try:
    import pwd
except ImportError:  # pragma: no cover - Windows fallback
    pwd = None  # type: ignore[assignment]


CHUNK_SIZE = 65536


def compute_sha256(file_path: str | Path, max_size_mb: int = 256) -> str | None:
    """Compute the SHA-256 hex digest of a file, or return None if unreadable/too large."""
    path = Path(file_path)
    if not path.is_file():
        return None
    try:
        size_mb = path.stat().st_size / (1024 * 1024)
        if size_mb > max_size_mb:
            return None
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(CHUNK_SIZE):
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, PermissionError):
        return None


def get_file_metadata(file_path: str | Path) -> dict[str, Any]:
    """Collect safe filesystem metadata (size, owner, permissions, mtime)."""
    path = Path(file_path)
    if not path.exists():
        return {
            "file_size": 0,
            "file_owner": "UNKNOWN",
            "permissions": "UNKNOWN",
            "last_modified": None,
        }
    try:
        st = path.stat()
        owner = "UNKNOWN"
        if pwd is not None:
            try:
                owner = pwd.getpwuid(st.st_uid).pw_name
            except KeyError:
                owner = str(st.st_uid)
        perms = stat.filemode(st.st_mode)
        mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
        return {
            "file_size": st.st_size,
            "file_owner": owner,
            "permissions": perms,
            "last_modified": mtime,
        }
    except (OSError, PermissionError):
        return {
            "file_size": 0,
            "file_owner": "UNKNOWN",
            "permissions": "UNKNOWN",
            "last_modified": None,
        }


class IntegrityChecker:
    """Creates SHA-256 baselines and verifies directory contents against them."""

    def __init__(
        self,
        db: DatabaseManager,
        ignored_patterns: tuple[str, ...] = (".DS_Store", "__pycache__", ".git", ".venv"),
        max_size_mb: int = 256,
    ) -> None:
        self.db = db
        self.ignored_patterns = ignored_patterns
        self.max_size_mb = max_size_mb

    def _is_ignored(self, path: Path) -> bool:
        path_str = str(path)
        return any(pattern in path_str for pattern in self.ignored_patterns)

    def create_baseline(self, directories: list[str | Path]) -> dict[str, Any]:
        """Scan directories and store SHA-256 baselines in SQLite."""
        now = datetime.now(timezone.utc).isoformat()
        indexed = 0
        skipped = 0

        for raw_dir in directories:
            root = Path(raw_dir).resolve()
            if not root.exists() or not root.is_dir():
                continue
            for dirpath, _, filenames in os.walk(root):
                current_dir = Path(dirpath)
                if self._is_ignored(current_dir):
                    continue
                for fname in filenames:
                    fpath = current_dir / fname
                    if self._is_ignored(fpath):
                        skipped += 1
                        continue
                    sha256 = compute_sha256(fpath, self.max_size_mb)
                    if sha256 is None:
                        skipped += 1
                        continue
                    meta = get_file_metadata(fpath)
                    self.db.upsert_baseline(
                        {
                            "file_path": str(fpath),
                            "file_name": fpath.name,
                            "sha256_hash": sha256,
                            "file_size": meta["file_size"],
                            "file_owner": meta["file_owner"],
                            "permissions": meta["permissions"],
                            "last_modified": meta["last_modified"],
                            "baseline_created_at": now,
                            "status": "VERIFIED",
                        }
                    )
                    indexed += 1

        return {"indexed": indexed, "skipped": skipped, "timestamp": now}

    def verify_all(self, directories: list[str | Path] | None = None) -> list[dict[str, Any]]:
        """Compare all baselined files (and optionally new untracked files) against current disk state."""
        results: list[dict[str, Any]] = []
        baselines = self.db.get_all_baselines()
        seen_paths: set[str] = set()

        for base in baselines:
            fpath = Path(base["file_path"])
            seen_paths.add(str(fpath))
            if not fpath.exists():
                status = "MISSING"
                current_hash = None
                current_size = 0
            else:
                current_hash = compute_sha256(fpath, self.max_size_mb)
                current_size = fpath.stat().st_size if fpath.exists() else 0
                if current_hash is None:
                    status = "UNREADABLE"
                elif current_hash == base["sha256_hash"]:
                    status = "VERIFIED"
                else:
                    status = "TAMPERED"

            self.db.update_baseline_status(str(fpath), status)
            results.append(
                {
                    "file_name": base["file_name"],
                    "file_path": base["file_path"],
                    "baseline_hash": base["sha256_hash"],
                    "current_hash": current_hash,
                    "baseline_size": base["file_size"],
                    "current_size": current_size,
                    "file_owner": base["file_owner"],
                    "status": status,
                    "baseline_created_at": base["baseline_created_at"],
                }
            )

        if directories:
            for raw_dir in directories:
                root = Path(raw_dir).resolve()
                if not root.exists():
                    continue
                for dirpath, _, filenames in os.walk(root):
                    current_dir = Path(dirpath)
                    if self._is_ignored(current_dir):
                        continue
                    for fname in filenames:
                        fpath = current_dir / fname
                        if self._is_ignored(fpath) or str(fpath) in seen_paths:
                            continue
                        current_hash = compute_sha256(fpath, self.max_size_mb)
                        meta = get_file_metadata(fpath)
                        results.append(
                            {
                                "file_name": fpath.name,
                                "file_path": str(fpath),
                                "baseline_hash": None,
                                "current_hash": current_hash,
                                "baseline_size": 0,
                                "current_size": meta["file_size"],
                                "file_owner": meta["file_owner"],
                                "status": "NEW_UNTRACKED",
                                "baseline_created_at": None,
                            }
                        )

        return results
