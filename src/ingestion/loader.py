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
