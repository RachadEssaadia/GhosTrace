"""CLI script to run the full GhostTrace intelligence pipeline."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.settings import settings
from src.data_generator.generator import SyntheticDatasetGenerator
from src.ingestion.loader import load_events_file
from src.pipeline import run_full_pipeline


def main() -> None:
    demo_csv = settings.generated_dir / "ghosttrace_demo.csv"
    if not demo_csv.exists():
        gen = SyntheticDatasetGenerator(seed=42)
        df = gen.generate(num_events=10000, num_campaigns=2)
        gen.export_dataset(df, name="ghosttrace_demo")
    else:
        df = load_events_file(demo_csv)

    res = run_full_pipeline(df, dataset_name="ghosttrace_demo", source_type="generated")
    print(f"Pipeline complete:")
    print(f"  Valid events: {res['preprocessing_report'].valid_records}")
    print(f"  Graph nodes:  {res['knowledge_graph'].graph.number_of_nodes()}")
    print(f"  Graph edges:  {res['knowledge_graph'].graph.number_of_edges()}")
    print(f"  Alerts:       {len(res['alerts'])}")
    print(f"  Campaigns:    {len(res['campaigns'])}")


if __name__ == "__main__":
    main()
