"""Reusable SOC UI components (design-system primitives) for GhostTrace pages."""

from __future__ import annotations

import html
from typing import Any, Dict, Iterable, Optional

import plotly.graph_objects as go
import streamlit as st

from dashboard.styles.theme import COLORS, RISK_COLORS


def esc(value: Any) -> str:
    """HTML-escape any value for safe injection into markup (event data is untrusted)."""
    return html.escape(str(value), quote=True)


def page_header(title: str, subtitle: str = "", chips: Iterable[str] = (), synthetic: bool = True) -> None:
    """Consistent page header with optional chips and the synthetic-data marker."""
    chip_html = "".join(f'<span class="gt-chip">{esc(c)}</span>' for c in chips)
    if synthetic:
        chip_html += '<span class="gt-chip syn" title="All telemetry is simulated">SYNTHETIC DATASET</span>'
    st.markdown(
        f'<div class="gt-page-head"><div><div class="gt-page-title">{esc(title)}</div>'
        f'<div class="gt-page-sub">{esc(subtitle)}</div></div><div style="display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end">{chip_html}</div></div>',
        unsafe_allow_html=True,
    )


def kpi_card(label: str, value: Any, sub: str = "", accent: str = COLORS["cyan"]) -> None:
    """Compact KPI tile."""
    sub_html = f'<div class="gt-kpi-sub">{esc(sub)}</div>' if sub else ""
    st.markdown(
        f'<div class="gt-kpi" style="--accent:{accent}"><div class="gt-kpi-label">{esc(label)}</div>'
        f'<div class="gt-kpi-value">{esc(value)}</div>{sub_html}</div>',
        unsafe_allow_html=True,
    )


def panel_title(text: str) -> None:
    st.markdown(f'<div class="gt-panel-title">{esc(text)}</div>', unsafe_allow_html=True)


def note(text: str, kind: str = "info") -> None:
    """Callout. kind: info | warn | crit | ok. Text is escaped; use ``**`` free plain text."""
    cls = {"info": "", "warn": "warn", "crit": "crit", "ok": "ok"}.get(kind, "")
    st.markdown(f'<div class="gt-note {cls}">{esc(text)}</div>', unsafe_allow_html=True)


def badge(text: str, kind: str = "info") -> str:
    """Return badge HTML (kind: critical|high|medium|low|ok|candidate|confirmed|dismissed|info)."""
    return f'<span class="gt-badge {esc(kind)}">{esc(text)}</span>'


def risk_badge(level: str) -> str:
    return badge(level, str(level).lower() if str(level).lower() in ("critical", "high", "medium", "low") else "info")


def status_badge(status: str) -> str:
    """Map analyst disposition to the candidate / confirmed distinction."""
    s = (status or "New").lower()
    if s.startswith("confirmed"):
        return badge("Confirmed attack (analyst)", "confirmed")
    if s.startswith("false") or s.startswith("dismiss"):
        return badge("Dismissed - false positive", "dismissed")
    if s.startswith("under"):
        return badge("Candidate - under investigation", "candidate")
    return badge("Candidate - unconfirmed", "candidate")


def score_bar(score: float, color: str = COLORS["cyan"]) -> str:
    pct = max(0.0, min(100.0, float(score)))
    return f'<div class="gt-score-bar"><span style="width:{pct}%;background:{color}"></span></div>'


def empty_state(title: str, body: str, icon: str = "🛰️") -> None:
    st.markdown(
        f'<div class="gt-empty"><div style="font-size:2rem">{icon}</div><h3>{esc(title)}</h3><p>{esc(body)}</p></div>',
        unsafe_allow_html=True,
    )


def key_values(pairs: Dict[str, Any]) -> None:
    rows = "".join(f'<div class="k">{esc(k)}</div><div class="v">{esc(v)}</div>' for k, v in pairs.items())
    st.markdown(f'<div class="gt-kv">{rows}</div>', unsafe_allow_html=True)


def style_fig(fig: go.Figure, height: int = 300, legend: bool = True) -> go.Figure:
    """Apply the SOC chart theme to a Plotly figure."""
    light = st._config.get_option("theme.base") == "light"
    ink, grid = ("#14213a", "#d3dce9") if light else ("#edf3fc", "#2c3e5a")
    fig.update_layout(
        height=height, margin=dict(l=8, r=8, t=28, b=8),
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif", color=ink, size=11),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="left", x=0, bgcolor="rgba(0,0,0,0)", font=dict(size=10)),
        legend_title_text="", showlegend=legend, hoverlabel=dict(bgcolor="#ffffff" if light else "#203047", bordercolor=grid, font_color=ink),
        colorway=["#22d3ee", "#3b82f6", "#a78bfa", "#f59e0b", "#ef4444", "#22c55e", "#f472b6"],
    )
    fig.update_xaxes(gridcolor=grid, zerolinecolor=grid, linecolor=grid)
    fig.update_yaxes(gridcolor=grid, zerolinecolor=grid, linecolor=grid)
    return fig


def render_kpi_card(label: str, value: str, subtitle: str = "", accent: str = "#22d3ee") -> None:
    """Backwards-compatible wrapper for the original API."""
    kpi_card(label, value, subtitle, accent)


def render_section_header(title: str, icon: str = "") -> None:
    """Backwards-compatible wrapper for the original API."""
    panel_title(title)


def render_threat_badge(level: str) -> str:
    """Backwards-compatible wrapper for the original API."""
    return risk_badge(level)


def render_soc_header(title: str, subtitle: str = "") -> None:
    """Alias kept for the earlier UI redesign API."""
    page_header(title, subtitle)
