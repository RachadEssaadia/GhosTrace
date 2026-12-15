"""Bidirectional Streamlit component wrapping Cytoscape.js (vendored, works offline).

Python -> JS : graph elements (from the real NetworkX graph), highlight set, selected entity.
JS -> Python : the entity the analyst clicked (``{"selected": "IP:1.2.3.4", "ts": 1712...}``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, Optional

import streamlit.components.v1 as components

_FRONTEND = Path(__file__).parent / "threat_graph_frontend"
_component = components.declare_component("ghosttrace_threat_graph", path=str(_FRONTEND))


def threat_graph(
    elements: Dict[str, Any],
    key: str,
    height: int = 620,
    selected: Optional[str] = None,
    highlight: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Render the interactive graph and return the latest selection event (or ``{}``)."""
    result = _component(
        elements=elements, height=int(height), selected=selected,
        highlight=list(highlight or []), key=key, default={},
    )
    return result or {}
