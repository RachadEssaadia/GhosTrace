"""Run the offline GhostTrace Live demonstration and persist it through the main pipeline.

Does not open a network interface and does not generate traffic.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.live.service import OFFLINE_SCENARIOS, ingest_offline


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest GhostTrace Live laboratory captures.")
    parser.add_argument(
        "--scenarios",
        default="",
        help="Comma-separated subset of PORT_SCAN,SYN_BURST,NORMAL. Defaults to all available captures.",
    )
    parser.add_argument("--dataset-name", default="ghosttrace_live_offline")
    parser.add_argument("--snapshot", action="store_true", help="Snapshot the database before replacing analysis tables.")
    args = parser.parse_args()
    names = [item.strip() for item in args.scenarios.split(",") if item.strip()] or None
    result = ingest_offline(names, dataset_name=args.dataset_name, snapshot_before=args.snapshot)
    summary = result["session"]["summary"]
    print("GhostTrace Live offline ingest")
    for key, value in summary.items():
        print(f"  {key}: {value}")
    print(f"  pipeline_run: {result['pipeline'].get('run_id')}")
    print(f"  campaigns: {len(result['pipeline'].get('campaigns') or [])}")


if __name__ == "__main__":
    main()
