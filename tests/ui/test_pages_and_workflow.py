"""UI tests with Streamlit AppTest (real widget interaction, isolated temp database)."""

import pytest
from streamlit.testing.v1 import AppTest

from database.backup import list_snapshots
from database.db import get_session
from database.models import CampaignRecord, EventRecord, PipelineRunRecord
from src.data_generator.generator import SyntheticDatasetGenerator
from src.pipeline import run_full_pipeline

VIEWS = ["command_center", "pipeline_mgmt", "event_explorer", "threat_graph", "campaigns", "evidence", "assistant", "model_lab", "reports"]


def _app(view: str) -> AppTest:
    code = f"import sys; sys.path.insert(0, '.')\nfrom dashboard.views import {view}\n{view}.render()\n"
    return AppTest.from_string(code, default_timeout=120)


@pytest.fixture(scope="module")
def populated():
    df = SyntheticDatasetGenerator(seed=42).generate(num_events=1500, num_campaigns=2)
    run_full_pipeline(df, dataset_name="ui_fixture")
    from dashboard import data_access
    data_access.clear_caches()


@pytest.mark.parametrize("view", VIEWS)
def test_every_page_renders_without_exception(populated, view):
    at = _app(view).run()
    assert not at.exception, [e.value for e in at.exception]


def test_campaign_pages_share_selection_and_triage_signals(populated):
    at = _app("evidence").run()
    assert not at.exception
    assert any("Candidate campaign" in m.value for m in at.markdown)
    labels = " ".join(m.label for m in at.metric)
    assert "Benign checks supported" in labels and "Rule alerts" in labels


def test_assistant_answers_a_question_from_evidence(populated):
    at = _app("assistant").run()
    at.chat_input[0].set_value("What are the alternative benign explanations?").run()
    assert not at.exception
    body = " ".join(m.value for m in at.markdown)
    assert "benign explanations" in body.lower()


def test_guided_flow_generate_inspect_attacks_then_detect_with_overwrite_guard(populated):
    # fresh app on an EXISTING database: guard must be shown
    at = _app("pipeline_mgmt").run()
    assert not at.exception
    at.number_input[0].set_value(800)          # events
    at.number_input[1].set_value(1)            # campaigns
    gen = next(b for b in at.button if b.label == "Generate dataset")
    gen.click().run()
    assert not at.exception
    staged = at.session_state["staged"]
    assert len(staged["df"]) > 0 and staged["source"] == "generated"
    assert (staged["df"]["ground_truth_label"] == "coordinated_campaign").any()
    # attack tab must describe the injected campaign
    assert any("SIM-CAMP" in e.label or "CAMP" in e.label for e in at.expander)

    run_btn = next(b for b in at.button if b.label == "Run detection pipeline")
    assert run_btn.disabled, "must not allow overwriting existing data without confirmation"
    for cb in at.checkbox:
        if "understand" in cb.label:
            cb.check()
    at.run()
    run_btn = next(b for b in at.button if b.label == "Run detection pipeline")
    assert not run_btn.disabled
    run_btn.click().run()
    assert not at.exception
    with get_session() as s:
        assert s.query(EventRecord).count() > 0
        assert s.query(CampaignRecord).count() >= 1
        assert s.query(PipelineRunRecord).filter_by(status="success").count() >= 2
    assert list_snapshots(), "a snapshot of the replaced database must exist"
    assert "last_run" in at.session_state


def test_command_center_onboarding_on_empty_database():
    from database.models import AlertRecord, CampaignEventRecord, EntityRecord, RelationshipRecord, DatasetRecord
    from dashboard import data_access
    with get_session() as s:
        for m in (CampaignEventRecord, CampaignRecord, AlertRecord, RelationshipRecord, EntityRecord, EventRecord, DatasetRecord):
            s.query(m).delete()
    data_access.clear_caches()
    at = _app("command_center").run()
    assert not at.exception
    assert any("Load demo" in b.label for b in at.button)
