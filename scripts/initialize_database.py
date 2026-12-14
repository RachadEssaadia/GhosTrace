"""CLI script to initialize the GhostTrace SQLite database."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database.db import init_db


def main() -> None:
    init_db()
    print("GhostTrace SQLite database initialized successfully.")


if __name__ == "__main__":
    main()
