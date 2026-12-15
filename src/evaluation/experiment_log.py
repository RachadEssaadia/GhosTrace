"""Append-only experiment log for reproducibility (one JSON object per line)."""

from __future__ import annotations

import json
import platform
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from config.settings import settings

LOG_NAME = "experiment_log.jsonl"


def _git_commit() -> Optional[str]:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], cwd=str(settings.base_dir),
            capture_output=True, text=True, timeout=5, check=False,
        )
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def log_experiment(name: str, params: Dict[str, Any], outputs: List[str], seconds: float, notes: str = "") -> Dict[str, Any]:
    """Record an experiment run (parameters, outputs, environment) and return the entry."""
    import networkx
    import numpy
    import pandas
    import sklearn

    entry = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "experiment": name,
        "params": params,
        "outputs": outputs,
        "runtime_seconds": round(seconds, 2),
        "git_commit": _git_commit(),
        "environment": {
            "python": platform.python_version(),
            "pandas": pandas.__version__,
            "numpy": numpy.__version__,
            "scikit-learn": sklearn.__version__,
            "networkx": networkx.__version__,
        },
        "notes": notes,
    }
    settings.ensure_directories()
    with open(settings.results_dir / LOG_NAME, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, default=str) + "\n")
    return entry


def read_experiment_log(limit: int = 100) -> List[Dict[str, Any]]:
    """Return log entries, newest first."""
    path = settings.results_dir / LOG_NAME
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows[::-1][:limit]
