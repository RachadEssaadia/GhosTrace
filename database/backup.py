"""Safe snapshot / restore helpers that protect analysts from accidental data loss.

The pipeline replaces the analysis tables of the active database. Before any
destructive run the UI (and scripts) can call :func:`snapshot_database` to keep
a consistent copy created with SQLite's online backup API.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from config.settings import settings
from src.utils.logger import get_logger

logger = get_logger(__name__)

MAX_SNAPSHOTS = 10


def backups_dir() -> Path:
    d = settings.data_dir / "backups"
    d.mkdir(parents=True, exist_ok=True)
    return d


def database_has_data(db_path: Optional[str] = None) -> bool:
    """Return True if the database already holds analysed events."""
    path = Path(db_path or settings.ghosttrace_db_path)
    if not path.exists():
        return False
    try:
        with sqlite3.connect(str(path)) as con:
            row = con.execute("SELECT COUNT(*) FROM events").fetchone()
        return bool(row and row[0] > 0)
    except sqlite3.Error:
        return False


def snapshot_database(label: str = "auto", db_path: Optional[str] = None) -> Optional[Path]:
    """Create a consistent snapshot of the database. Returns the snapshot path (or None if nothing to save)."""
    src = Path(db_path or settings.ghosttrace_db_path)
    if not src.exists() or not database_has_data(str(src)):
        return None
    safe_label = "".join(ch for ch in label if ch.isalnum() or ch in "-_")[:32] or "auto"
    dst = backups_dir() / f"ghosttrace_{datetime.utcnow():%Y%m%d_%H%M%S}_{safe_label}.db"
    with sqlite3.connect(str(src)) as s_con, sqlite3.connect(str(dst)) as d_con:
        s_con.backup(d_con)
    _prune()
    logger.info("Database snapshot written to %s", dst)
    return dst


def list_snapshots() -> List[Dict[str, object]]:
    """List available snapshots, newest first."""
    items = sorted(backups_dir().glob("ghosttrace_*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
    return [
        {"name": p.name, "size_mb": round(p.stat().st_size / 1e6, 2), "modified": datetime.fromtimestamp(p.stat().st_mtime)}
        for p in items
    ]


def restore_snapshot(name: str, db_path: Optional[str] = None) -> Path:
    """Restore a named snapshot (the current DB is snapshotted first). Name is validated against path traversal."""
    candidate = (backups_dir() / name).resolve()
    if candidate.parent != backups_dir().resolve() or not candidate.exists() or candidate.suffix != ".db":
        raise ValueError("Unknown snapshot.")
    target = Path(db_path or settings.ghosttrace_db_path)
    snapshot_database(label="pre-restore", db_path=str(target))
    with sqlite3.connect(str(candidate)) as s_con, sqlite3.connect(str(target)) as d_con:
        s_con.backup(d_con)
    logger.info("Restored snapshot %s", candidate.name)
    return target


def _prune() -> None:
    items = sorted(backups_dir().glob("ghosttrace_*.db"), key=lambda p: p.stat().st_mtime, reverse=True)
    for old in items[MAX_SNAPSHOTS:]:
        try:
            old.unlink()
        except OSError:  # pragma: no cover
            logger.warning("Could not prune snapshot %s", old)
