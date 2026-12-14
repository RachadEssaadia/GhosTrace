"""CLI script to generate the synthetic GhostTrace demonstration dataset."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.data_generator.generator import SyntheticDatasetGenerator


def main() -> None:
    gen = SyntheticDatasetGenerator(seed=42)
    df = gen.generate(num_events=10000, num_campaigns=2)
    csv_path, json_path = gen.export_dataset(df, name="ghosttrace_demo")
    print(f"Generated {len(df)} events -> {csv_path} and {json_path}")


if __name__ == "__main__":
    main()
