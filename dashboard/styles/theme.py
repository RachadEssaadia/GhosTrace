"""Professional SOC Dark Mode Theme CSS for GhostTrace."""

DARK_CYBER_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
    }

    .stApp {
        background: radial-gradient(circle at 15% 10%, #0d192b 0%, #060b14 55%, #04070d 100%);
        color: #e2e8f0;
    }

    /* Sidebar */
    section[data-testid="stSidebar"] {
        background-color: #090f1d;
        border-right: 1px solid rgba(0, 229, 255, 0.14);
    }

    /* Glassmorphic KPI Cards */
    .soc-kpi-card {
        background: linear-gradient(145deg, rgba(15, 23, 42, 0.92), rgba(10, 15, 28, 0.96));
        border: 1px solid rgba(56, 189, 248, 0.18);
        border-top: 2px solid #00e5ff;
        border-radius: 10px;
        padding: 14px 16px;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.35);
        transition: transform 0.18s ease, border-color 0.18s ease, box-shadow 0.18s ease;
    }
    .soc-kpi-card:hover {
        transform: translateY(-2px);
        border-color: rgba(0, 229, 255, 0.45);
        box-shadow: 0 6px 24px rgba(0, 229, 255, 0.12);
    }
    .soc-kpi-label {
        font-size: 0.75rem;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: #94a3b8;
        margin-bottom: 6px;
    }
    .soc-kpi-value {
        font-size: 1.65rem;
        font-weight: 700;
        color: #f8fafc;
        font-family: 'JetBrains Mono', monospace;
    }
    .soc-kpi-sub {
        font-size: 0.72rem;
        color: #38bdf8;
        margin-top: 4px;
    }

    /* Section Headers */
    .soc-section-header {
        display: flex;
        align-items: center;
        gap: 10px;
        border-bottom: 1px solid rgba(148, 163, 184, 0.15);
        padding-bottom: 8px;
        margin: 18px 0 12px 0;
        font-size: 1.05rem;
        font-weight: 600;
        color: #f1f5f9;
    }

    /* Threat Badges */
    .soc-badge {
        display: inline-block;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 0.75rem;
        font-weight: 600;
        letter-spacing: 0.04em;
    }
    .badge-critical { background: rgba(255, 75, 75, 0.18); color: #ff4b4b; border: 1px solid rgba(255, 75, 75, 0.45); }
    .badge-high { background: rgba(255, 167, 38, 0.18); color: #ffa726; border: 1px solid rgba(255, 167, 38, 0.45); }
    .badge-medium { background: rgba(255, 213, 79, 0.15); color: #ffd54f; border: 1px solid rgba(255, 213, 79, 0.4); }
    .badge-low { background: rgba(0, 230, 118, 0.15); color: #00e676; border: 1px solid rgba(0, 230, 118, 0.4); }

    /* Streamlit native metric fallback styling */
    div[data-testid="stMetric"] {
        background: rgba(15, 23, 42, 0.85);
        border: 1px solid rgba(56, 189, 248, 0.18);
        border-left: 3px solid #00e5ff;
        padding: 12px 16px;
        border-radius: 8px;
    }
</style>
"""
