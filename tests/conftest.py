"""Test isolation: never touch the analyst's real database, models or exports.

Environment variables are set BEFORE any GhostTrace module is imported, so the
pydantic settings object points every path at a throw-away temp directory.
"""

import os
import sys
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="ghosttrace_tests_"))
for _name, _sub in {
    "DATA_DIR": "data",
    "RAW_DIR": "data/raw",
    "PROCESSED_DIR": "data/processed",
    "GENERATED_DIR": "data/generated",
    "EXPORTS_DIR": "data/exports",
    "RESULTS_DIR": "data/results",
    "MODELS_DIR": "models",
}.items():
    (_TMP / _sub).mkdir(parents=True, exist_ok=True)
    os.environ[_name] = str(_TMP / _sub)
os.environ["GHOSTTRACE_DB_PATH"] = str(_TMP / "data" / "test.db")
os.environ["OPENAI_API_KEY"] = ""  # tests must run the deterministic engine

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
