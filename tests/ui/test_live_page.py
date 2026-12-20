"""Dashboard tests for Network Monitoring and cross-page Live dataset compatibility."""

import pytest
from streamlit.testing.v1 import AppTest

from dashboard import data_access
from src.live.service import ingest_offline, session_path


def _app(view: str) -> AppTest:
    code = f"import sys; sys.path.insert(0, '.')\nfrom dashboard.views import {view}\n{view}.render()\n"
    return AppTest.from_string(code, default_timeout=120)


def test_live_page_renders_empty_state_and_refuses_capture():
    sess = session_path()
    if sess.exists():
        sess.unlink()
    at = _app("live_monitor").run()
    assert not at.exception, [e.value for e in at.exception]
    labels = [b.label for b in at.button]
    assert "Analyse captures and run detection" in labels
    assert "Start interface capture" in labels
    body = " ".join(m.value for m in at.markdown)
    assert "Interface capture stays closed" in body or "no interface is opened" in body.lower() or "DISABLED" in body
    cap_btn = next(b for b in at.button if b.label == "Start interface capture")
    cap_btn.click().run()
    assert not at.exception
    assert any("disabled" in e.value.lower() or "missing" in e.value.lower() for e in at.error)


@pytest.mark.parametrize("view", ["live_monitor", "command_center", "event_explorer", "threat_graph", "campaigns", "evidence", "reports"])
def test_pages_render_cleanly_after_live_offline_ingest(view):
    ingest_offline(None, dataset_name="live_ui_fixture")
    data_access.clear_caches()
    at = _app(view).run()
    assert not at.exception, [e.value for e in at.exception]
    if view == "live_monitor":
        tab_labels = [t.label for t in at.tabs]
        assert "Detection alerts" in tab_labels
        assert "Network events" in tab_labels
        assert "Correlations & campaigns" in tab_labels
        assert "Evidence" in tab_labels
        assert "Incident timelines" in tab_labels
        assert "Investigation & export" in tab_labels
