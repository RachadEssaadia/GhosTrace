"""Data ingestion module supporting CSV, JSON, and JSONL formats."""

import json
from pathlib import Path
from typing import IO, Union

import pandas as pd

from src.utils.logger import get_logger

logger = get_logger(__name__)


def load_events_file(file_source: Union[str, Path, IO], filename: str | None = None) -> pd.DataFrame:
    """Load cybersecurity events from CSV, JSON, or JSONL."""
    name = filename or (str(file_source) if isinstance(file_source, (str, Path)) else "uploaded.csv")
    ext = Path(name).suffix.lower()

    if ext == ".csv":
        df = pd.read_csv(file_source)
    elif ext == ".json":
        if isinstance(file_source, (str, Path)):
            with open(file_source, "r", encoding="utf-8") as f:
                data = json.load(f)
        else:
            data = json.load(file_source)
        df = pd.DataFrame(data)
    elif ext == ".jsonl":
        if isinstance(file_source, (str, Path)):
            df = pd.read_json(file_source, lines=True)
        else:
            lines = [json.loads(line) for line in file_source if line.strip()]
            df = pd.DataFrame(lines)
    else:
        raise ValueError(f"Unsupported file format: {ext}. Supported: .csv, .json, .jsonl")

    logger.info("Loaded %d raw records from %s", len(df), name)
    return df


# ---------------------------------------------------------------------------
# Safe ingestion for user-supplied files
# ---------------------------------------------------------------------------
ALLOWED_EXTENSIONS = {".csv", ".json", ".jsonl"}
MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_UPLOAD_ROWS = 200_000
REQUIRED_COLUMNS = ("timestamp", "event_type")


class UnsafeUploadError(ValueError):
    """Raised when an uploaded file fails a safety or schema check."""


def load_events_file_safe(
    data: bytes,
    filename: str,
    max_bytes: int = MAX_UPLOAD_BYTES,
    max_rows: int = MAX_UPLOAD_ROWS,
) -> pd.DataFrame:
    """Parse an uploaded events file defensively.

    * Only ``.csv`` / ``.json`` / ``.jsonl`` are accepted (extension of the sanitised base name).
    * Content is parsed as *data only* (pandas / json); nothing is ever executed.
    * Size and row limits stop memory-exhaustion uploads.
    * Cells are never evaluated; spreadsheet-formula neutralisation happens on export.
    """
    import io

    base = Path(str(filename)).name  # strips any directory components (path traversal)
    ext = Path(base).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise UnsafeUploadError(f"Unsupported file type '{ext}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}.")
    if len(data) == 0:
        raise UnsafeUploadError("The uploaded file is empty.")
    if len(data) > max_bytes:
        raise UnsafeUploadError(f"File is {len(data) / 1e6:.1f} MB; the limit is {max_bytes / 1e6:.0f} MB.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UnsafeUploadError("File is not valid UTF-8 text.") from exc

    try:
        if ext == ".csv":
            df = pd.read_csv(io.StringIO(text), nrows=max_rows + 1, dtype=str, keep_default_na=False, na_values=[""])
        elif ext == ".json":
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                parsed = parsed.get("events", [parsed])
            if not isinstance(parsed, list):
                raise UnsafeUploadError("JSON must be a list of event objects.")
            df = pd.DataFrame(parsed)
        else:
            rows = [json.loads(line) for line in text.splitlines() if line.strip()]
            df = pd.DataFrame(rows)
    except UnsafeUploadError:
        raise
    except (ValueError, json.JSONDecodeError, pd.errors.ParserError) as exc:
        raise UnsafeUploadError(f"Could not parse file: {exc}") from exc

    if len(df) > max_rows:
        raise UnsafeUploadError(f"File has more than {max_rows:,} rows.")
    df.columns = [str(c).strip() for c in df.columns]
    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise UnsafeUploadError(
            f"Missing required column(s): {', '.join(missing)}. Found: {', '.join(df.columns[:12]) or 'none'}."
        )
    logger.info("Safely loaded %d rows from upload '%s'", len(df), base)
    return df
