"""Reusable SOC UI components for GhostTrace Streamlit pages."""

import streamlit as st


def render_kpi_card(label: str, value: str, subtitle: str = "", accent: str = "#00e5ff") -> None:
    """Render a glassmorphic SOC KPI card."""
    sub_html = f'<div class="soc-kpi-sub">{subtitle}</div>' if subtitle else ""
    st.markdown(
        f"""
        <div class="soc-kpi-card" style="border-top-color: {accent};">
            <div class="soc-kpi-label">{label}</div>
            <div class="soc-kpi-value">{value}</div>
            {sub_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_section_header(title: str, icon: str = "🔹") -> None:
    """Render a consistent SOC section header."""
    st.markdown(
        f'<div class="soc-section-header"><span>{icon}</span><span>{title}</span></div>',
        unsafe_allow_html=True,
    )


def render_threat_badge(level: str) -> str:
    """Return HTML for a color-coded threat level badge."""
    lvl = level.strip().lower()
    cls = {
        "critical": "badge-critical",
        "high": "badge-high",
        "medium": "badge-medium",
        "low": "badge-low",
    }.get(lvl, "badge-low")
    return f'<span class="soc-badge {cls}">{level.upper()}</span>'
