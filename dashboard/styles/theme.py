"""GhostTrace SOC design system: tokens + global CSS.

Palette
  background  #060d1a   panels #0b1628 / #0f1d33   borders #1c2d4a
  accent      cyan #22d3ee, blue #3b82f6
  semantic    critical #ef4444, suspicious #f59e0b, normal #22c55e
"""

COLORS = {
    "bg": "#060d1a", "panel": "#0b1628", "panel2": "#0f1d33", "border": "#1c2d4a",
    "text": "#e6edf7", "muted": "#8aa0bf", "cyan": "#22d3ee", "blue": "#3b82f6",
    "critical": "#ef4444", "suspicious": "#f59e0b", "normal": "#22c55e", "violet": "#a78bfa",
}
RISK_COLORS = {"Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308", "Low": "#22c55e"}
SEVERITY_COLORS = {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308", "low": "#22c55e", "info": "#60a5fa"}

SOC_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');
:root{
  --bg:#060d1a; --panel:#0b1628; --panel2:#0f1d33; --border:#1c2d4a; --border2:#27406a;
  --text:#e6edf7; --muted:#8aa0bf; --cyan:#22d3ee; --blue:#3b82f6;
  --red:#ef4444; --orange:#f59e0b; --green:#22c55e; --violet:#a78bfa;
}
html, body, [class*="css"], .stApp, .stMarkdown, button, input, textarea, select{
  font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif !important;
}
.stApp{ background: radial-gradient(1200px 600px at 12% -10%, #0e1f3a 0%, #060d1a 55%, #040914 100%); color:var(--text); }
.block-container{ padding-top:1.1rem !important; padding-bottom:2rem; max-width:1500px; }
header[data-testid="stHeader"]{ background:transparent; height:2.2rem; }
#MainMenu, footer, [data-testid="stDecoration"]{ visibility:hidden; height:0; }
h1,h2,h3{ letter-spacing:-0.01em; color:var(--text); }
h1{ font-size:1.55rem !important; font-weight:700 !important; margin:0 0 .2rem 0 !important; padding:0 !important; }
h2{ font-size:1.15rem !important; } h3{ font-size:1rem !important; }
hr{ border-color:var(--border) !important; margin:.8rem 0 !important; }
::-webkit-scrollbar{ width:8px; height:8px; } ::-webkit-scrollbar-thumb{ background:#223656; border-radius:8px; }

/* ---------- Sidebar ---------- */
section[data-testid="stSidebar"]{ background:linear-gradient(180deg,#081224 0%,#060d1a 100%); border-right:1px solid var(--border); min-width:268px !important; max-width:268px !important; }
section[data-testid="stSidebar"] .block-container, section[data-testid="stSidebar"] > div{ padding-top:.6rem; }
.gt-brand{ display:flex; align-items:center; gap:10px; padding:.4rem .2rem .9rem .2rem; border-bottom:1px solid var(--border); margin-bottom:.7rem; }
.gt-logo{ width:34px; height:34px; border-radius:9px; display:grid; place-items:center; font-size:19px;
  background:linear-gradient(135deg,#0ea5e9,#22d3ee); color:#04101f; box-shadow:0 0 18px rgba(34,211,238,.35); }
.gt-brand-name{ font-weight:700; font-size:1.08rem; letter-spacing:.01em; line-height:1.1; }
.gt-brand-sub{ font-size:.66rem; color:var(--muted); letter-spacing:.09em; text-transform:uppercase; }
[data-testid="stSidebarNav"] a, [data-testid="stSidebarNavLink"]{ border-radius:8px !important; margin:1px 0 !important; padding:.42rem .65rem !important; color:#b7c6dd !important; font-size:.86rem !important; }
[data-testid="stSidebarNavLink"]:hover{ background:#0f2038 !important; color:#fff !important; }
[data-testid="stSidebarNavLink"][aria-current="page"]{ background:linear-gradient(90deg,rgba(34,211,238,.16),rgba(34,211,238,.03)) !important; color:#e9fbff !important; border-left:2px solid var(--cyan); font-weight:600; }
[data-testid="stSidebarNavSeparator"], [data-testid="stNavSectionHeader"]{ color:var(--muted) !important; font-size:.66rem !important; letter-spacing:.12em; text-transform:uppercase; }
.gt-side-card{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:.6rem .75rem; margin:.5rem 0; font-size:.76rem; color:var(--muted); }
.gt-side-card b{ color:var(--text); font-weight:600; }
.gt-dot{ display:inline-block; width:7px; height:7px; border-radius:50%; margin-right:6px; background:var(--green); box-shadow:0 0 8px var(--green); }
.gt-dot.off{ background:#64748b; box-shadow:none; }

/* ---------- Page header ---------- */
.gt-page-head{ display:flex; align-items:flex-end; justify-content:space-between; gap:1rem; margin:0 0 .7rem 0; padding-bottom:.65rem; border-bottom:1px solid var(--border); }
.gt-page-title{ font-size:1.5rem; font-weight:700; line-height:1.15; }
.gt-page-sub{ color:var(--muted); font-size:.84rem; margin-top:.2rem; }
.gt-chip{ display:inline-flex; align-items:center; gap:6px; padding:2px 10px; border-radius:999px; font-size:.7rem; font-weight:600; letter-spacing:.04em; border:1px solid var(--border2); color:#b7c6dd; background:#0b1a30; }
.gt-chip.syn{ color:#fbbf24; border-color:rgba(251,191,36,.4); background:rgba(251,191,36,.08); }

/* ---------- KPI ---------- */
.gt-kpi{ position:relative; background:linear-gradient(160deg,var(--panel2),var(--panel)); border:1px solid var(--border); border-radius:12px; padding:.7rem .85rem .65rem .95rem; min-height:92px; overflow:hidden; transition:border-color .2s, transform .2s; }
.gt-kpi:before{ content:""; position:absolute; left:0; top:0; bottom:0; width:3px; background:var(--accent,#22d3ee); box-shadow:0 0 12px var(--accent,#22d3ee); }
.gt-kpi:hover{ border-color:var(--border2); transform:translateY(-1px); }
.gt-kpi-label{ font-size:.66rem; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); font-weight:600; }
.gt-kpi-value{ font-family:'JetBrains Mono',monospace; font-size:1.65rem; font-weight:600; color:#f4f8ff; line-height:1.25; margin-top:.15rem; }
.gt-kpi-sub{ font-size:.72rem; color:var(--muted); margin-top:.1rem; }

/* ---------- Panels ---------- */
.gt-panel-title{ display:flex; align-items:center; gap:.5rem; font-size:.78rem; font-weight:700; letter-spacing:.09em; text-transform:uppercase; color:#c9d7ec; margin:1.0rem 0 .45rem 0; }
.gt-panel-title:before{ content:""; width:3px; height:13px; background:var(--cyan); border-radius:2px; box-shadow:0 0 8px var(--cyan); }
.gt-card{ background:linear-gradient(160deg,var(--panel2),var(--panel)); border:1px solid var(--border); border-radius:12px; padding:.8rem 1rem; }
.gt-note{ border:1px solid var(--border); border-left:3px solid var(--cyan); background:rgba(34,211,238,.05); border-radius:8px; padding:.55rem .8rem; font-size:.82rem; color:#c9d7ec; }
.gt-note.warn{ border-left-color:var(--orange); background:rgba(245,158,11,.07); }
.gt-note.crit{ border-left-color:var(--red); background:rgba(239,68,68,.07); }
.gt-note.ok{ border-left-color:var(--green); background:rgba(34,197,94,.06); }
.gt-empty{ text-align:center; padding:2.2rem 1rem; border:1px dashed var(--border2); border-radius:14px; background:rgba(15,29,51,.5); }
.gt-empty h3{ margin:.3rem 0 .2rem 0; }
.gt-empty p{ color:var(--muted); margin:0; font-size:.88rem; }

/* ---------- Badges ---------- */
.gt-badge{ display:inline-block; padding:2px 9px; border-radius:6px; font-size:.68rem; font-weight:700; letter-spacing:.06em; text-transform:uppercase; border:1px solid; }
.gt-badge.critical{ color:#fca5a5; background:rgba(239,68,68,.14); border-color:rgba(239,68,68,.5); }
.gt-badge.high{ color:#fdba74; background:rgba(249,115,22,.14); border-color:rgba(249,115,22,.5); }
.gt-badge.medium{ color:#fde047; background:rgba(234,179,8,.13); border-color:rgba(234,179,8,.45); }
.gt-badge.low, .gt-badge.ok{ color:#86efac; background:rgba(34,197,94,.12); border-color:rgba(34,197,94,.4); }
.gt-badge.candidate{ color:#fcd34d; background:rgba(245,158,11,.1); border-color:rgba(245,158,11,.5); }
.gt-badge.confirmed{ color:#fecaca; background:rgba(239,68,68,.2); border-color:#ef4444; }
.gt-badge.dismissed{ color:#cbd5e1; background:rgba(100,116,139,.18); border-color:#64748b; }
.gt-badge.info{ color:#7dd3fc; background:rgba(14,165,233,.12); border-color:rgba(14,165,233,.45); }

/* ---------- Native widgets ---------- */
div[data-testid="stMetric"]{ background:linear-gradient(160deg,var(--panel2),var(--panel)); border:1px solid var(--border); border-radius:10px; padding:.55rem .8rem; }
div[data-testid="stMetricLabel"] p{ font-size:.68rem !important; letter-spacing:.08em; text-transform:uppercase; color:var(--muted) !important; }
div[data-testid="stMetricValue"]{ font-family:'JetBrains Mono',monospace; font-size:1.35rem !important; }
[role="tablist"]{ gap:2px; border-bottom:1px solid var(--border); }
[role="tab"]{ height:38px; padding:0 14px; color:var(--muted); font-size:.84rem; font-weight:500; border-radius:8px 8px 0 0; }
[role="tab"]:hover{ color:#fff; }
[role="tab"][aria-selected="true"]{ color:#e9fbff !important; background:rgba(34,211,238,.08); border-bottom:2px solid var(--cyan); }
[data-baseweb="tab-highlight"]{ background:var(--cyan) !important; }
.stButton > button, .stDownloadButton > button{ border-radius:8px; border:1px solid var(--border2); background:#0d1c33; color:#dbe7fb; font-weight:600; font-size:.84rem; padding:.35rem .9rem; transition:all .15s; }
.stButton > button:hover, .stDownloadButton > button:hover{ border-color:var(--cyan); color:#fff; background:#102545; box-shadow:0 0 0 1px rgba(34,211,238,.25); }
.stButton > button[kind="primary"], .stDownloadButton > button[kind="primary"]{ background:linear-gradient(135deg,#0891b2,#0ea5e9); border-color:#22d3ee; color:#03121f; }
.stButton > button[kind="primary"]:hover{ filter:brightness(1.1); color:#03121f; }
[data-testid="stDataFrame"]{ border:1px solid var(--border); border-radius:10px; overflow:hidden; }
div[data-baseweb="select"] > div, .stTextInput input, .stNumberInput input, .stDateInput input, .stTextArea textarea{ background:#0a1730 !important; border-color:var(--border) !important; border-radius:8px !important; }
[data-testid="stExpander"]{ border:1px solid var(--border) !important; border-radius:10px !important; background:rgba(11,22,40,.6); }
[data-testid="stAlert"]{ border-radius:10px; }
.stProgress > div > div > div{ background:linear-gradient(90deg,#0ea5e9,#22d3ee) !important; }
.modebar-container{ opacity:0; transition:opacity .2s; } .js-plotly-plot:hover .modebar-container{ opacity:1; }
code{ color:#7dd3fc; background:rgba(14,165,233,.1); padding:1px 5px; border-radius:4px; font-family:'JetBrains Mono',monospace !important; font-size:.82em; }
.gt-mono{ font-family:'JetBrains Mono',monospace; }
.gt-score-bar{ height:8px; border-radius:6px; background:#12233f; overflow:hidden; }
.gt-score-bar > span{ display:block; height:100%; border-radius:6px; }
.gt-kv{ display:grid; grid-template-columns:130px 1fr; gap:.25rem .8rem; font-size:.82rem; }
.gt-kv .k{ color:var(--muted); } .gt-kv .v{ color:var(--text); word-break:break-all; }
</style>
"""

# Backwards-compatible alias for the original module API
DARK_CYBER_CSS = SOC_CSS
