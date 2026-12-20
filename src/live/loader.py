"""Load GhostTrace Live modules from a portable bundled root or an explicit override.

Never executes any Live module's ``main()``.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

from config.settings import settings
from src.live.errors import LiveEngineUnavailable, LivePathError

_CACHE: dict[str, tuple[int, ModuleType]] = {}

BUNDLED_LIVE_ROOT = settings.base_dir / "vendor" / "ghosttrace_live"

MODULES = {
    "detector": ("src/live_monitoring/detector.py", "ghosttrace_live_detector"),
    "correlation": ("src/correlation/correlation_engine.py", "ghosttrace_live_correlation"),
    "evidence": ("src/evidence/evidence_engine.py", "ghosttrace_live_evidence"),
    "reconstruction": ("src/reconstruction/incident_reconstruction.py", "ghosttrace_live_reconstruction"),
    "intelligence": ("src/intelligence/investigation_engine.py", "ghosttrace_live_intelligence"),
}


def live_root_source() -> tuple[Path, str]:
    """Return ``(resolved_root, source_kind)`` where ``source_kind`` is ``'external'`` or ``'bundled'``.

    If ``GHOSTTRACE_LIVE_ROOT`` is explicitly set (non-empty), it is used strictly
    with no fallback, so misconfigured overrides fail loudly.
    """
    raw = str(settings.ghosttrace_live_root or "").strip()
    if raw:
        return Path(raw).expanduser().resolve(), "external"
    return BUNDLED_LIVE_ROOT.resolve(), "bundled"


def live_root() -> Path:
    root, _kind = live_root_source()
    return root


def engine_available() -> bool:
    root = live_root()
    return root.is_dir() and all((root / rel).is_file() for rel, _alias in MODULES.values())


def load_module(name: str) -> ModuleType:
    """Import one known Live module by file path. ``name`` must be a key of ``MODULES``."""
    if name not in MODULES:
        raise LiveEngineUnavailable(f"Unknown Live module '{name}'.")
    relative, alias = MODULES[name]
    root = live_root()
    if not root.is_dir():
        raise LiveEngineUnavailable(f"GhostTrace Live root is not a directory: {root}")
    path = (root / relative).resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise LivePathError("Live module path escaped the configured root.") from exc
    if not path.is_file():
        raise LiveEngineUnavailable(f"Missing Live module: {relative}")

    mtime = path.stat().st_mtime_ns
    cached = _CACHE.get(str(path))
    if cached and cached[0] == mtime:
        return cached[1]

    spec = importlib.util.spec_from_file_location(alias, path)
    if spec is None or spec.loader is None:
        raise LiveEngineUnavailable(f"Cannot load Live module: {relative}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    spec.loader.exec_module(module)
    _CACHE[str(path)] = (mtime, module)
    return module
