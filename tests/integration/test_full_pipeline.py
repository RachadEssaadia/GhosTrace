"""End-to-end integration test for the GhostTrace pipeline."""

from src.data_generator.generator import SyntheticDatasetGenerator
from src.pipeline import run_full_pipeline
from src.ai_agent.investigator import InvestigationAgent
from src.reporting.exporter import (
    export_alerts_csv,
    export_campaigns_json,
    export_investigation_pdf,
)


def test_end_to_end_pipeline_and_reporting():
    gen = SyntheticDatasetGenerator(seed=42)
    raw_df = gen.generate(num_events=600, num_campaigns=2)

    res = run_full_pipeline(raw_df, dataset_name="integration_test", source_type="generated")

    assert res["preprocessing_report"].valid_records == 600
    assert res["knowledge_graph"].graph.number_of_nodes() > 20
    assert res["knowledge_graph"].graph.number_of_edges() > 20
    assert len(res["alerts"]) > 0
    assert len(res["campaigns"]) >= 1
    assert res["evaluation"]["evaluated"] is True

    top_camp = res["campaigns"][0]
    camp_events = res["events_df"][res["events_df"]["event_id"].isin(top_camp["event_ids"])]
    agent = InvestigationAgent()
    inv = agent.investigate_campaign(top_camp, camp_events, res["alerts"])

    assert inv["mode"] == "deterministic"
    assert top_camp["campaign_id"] in inv["report_markdown"]

    pdf_path = export_investigation_pdf(top_camp["campaign_id"], inv["report_markdown"])
    json_path = export_campaigns_json(res["campaigns"])
    csv_path = export_alerts_csv(res["alerts"])

    assert pdf_path.exists()
    assert json_path.exists()
    assert csv_path.exists()
