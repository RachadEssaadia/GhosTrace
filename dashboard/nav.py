"""Cross-page navigation and shared selection state."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import streamlit as st


def register(pages: Dict[str, Any]) -> None:
    st.session_state["_gt_pages"] = pages


def go(page_key: str, **state: Any) -> None:
    """Set shared state, then switch page. Example: ``go("events", ev_entity="IP:1.2.3.4")``."""
    for k, v in state.items():
        st.session_state[k] = v
    st.switch_page(st.session_state["_gt_pages"][page_key])


def campaign_selector(campaigns: List[Dict[str, Any]], key: str, label: str = "Campaign") -> Optional[Dict[str, Any]]:
    """Campaign picker whose choice is shared across pages."""
    if not campaigns:
        return None
    ids = [c["campaign_id"] for c in campaigns]
    cur = st.session_state.get("selected_campaign")
    idx = ids.index(cur) if cur in ids else 0
    by_id = {c["campaign_id"]: c for c in campaigns}
    sel = st.selectbox(
        label, ids, index=idx, key=key,
        format_func=lambda i: f"{i} - risk {by_id[i]['risk_score']:.1f} ({by_id[i]['risk_level']}) - {by_id[i]['event_count']} events",
    )
    st.session_state["selected_campaign"] = sel
    return by_id[sel]
