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

_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');
__ROOT__
html, body, [class*="css"], .stApp, .stMarkdown, button, input, textarea, select{
  font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif !important;
}
.stApp{ background:var(--bg); color:var(--text); }
.block-container{ padding-top:1.1rem !important; padding-bottom:2rem; max-width:1500px; }
header[data-testid="stHeader"]{ background:transparent; }
#MainMenu, footer, [data-testid="stDecoration"]{ visibility:hidden; height:0; }
h1,h2,h3{ letter-spacing:-0.01em; color:var(--text); }
h1{ font-size:1.55rem !important; font-weight:700 !important; margin:0 0 .2rem 0 !important; padding:0 !important; }
h2{ font-size:1.15rem !important; } h3{ font-size:1rem !important; }
hr{ border-color:var(--border) !important; margin:.8rem 0 !important; }
::-webkit-scrollbar{ width:8px; height:8px; } ::-webkit-scrollbar-thumb{ background:var(--border2); border-radius:8px; }

/* ---------- Sidebar ---------- */
section[data-testid="stSidebar"]{ background:var(--panel); border-right:1px solid var(--border); }
section[data-testid="stSidebar"][aria-expanded="true"]{ min-width:268px !important; max-width:268px !important; }
section[data-testid="stSidebar"] .block-container, section[data-testid="stSidebar"] > div{ padding-top:.6rem; }
.gt-brand{ display:flex; align-items:center; gap:10px; padding:.4rem .2rem .9rem .2rem; border-bottom:1px solid var(--border); margin-bottom:.7rem; }
.gt-logo{ width:34px; height:34px; border-radius:9px; display:grid; place-items:center; font-size:19px;
  background:linear-gradient(135deg,#0ea5e9,#22d3ee); color:#04101f; box-shadow:0 0 18px rgba(34,211,238,.35); }
.gt-brand-name{ font-weight:700; font-size:1.08rem; letter-spacing:.01em; line-height:1.1; }
.gt-brand-sub{ font-size:.66rem; color:var(--muted); letter-spacing:.09em; text-transform:uppercase; }
[data-testid="stSidebarNav"] a, [data-testid="stSidebarNavLink"]{ border-radius:8px !important; margin:1px 0 !important; padding:.42rem .65rem !important; color:var(--text) !important; font-size:.86rem !important; }
[data-testid="stSidebarNavLink"]:hover{ background:var(--panel2) !important; color:var(--text) !important; }
[data-testid="stSidebarNavLink"][aria-current="page"]{ background:linear-gradient(90deg,rgba(34,211,238,.16),rgba(34,211,238,.03)) !important; color:var(--text) !important; border-left:2px solid var(--cyan); font-weight:600; }
[data-testid="stSidebarNavSeparator"], [data-testid="stNavSectionHeader"]{ color:var(--muted) !important; font-size:.66rem !important; letter-spacing:.12em; text-transform:uppercase; }
.gt-side-card{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:.6rem .75rem; margin:.5rem 0; font-size:.76rem; color:var(--muted); }
.gt-side-card b{ color:var(--text); font-weight:600; }
.gt-dot{ display:inline-block; width:7px; height:7px; border-radius:50%; margin-right:6px; background:var(--green); box-shadow:0 0 8px var(--green); }
.gt-dot.off{ background:#64748b; box-shadow:none; }

/* ---------- Page header ---------- */
.gt-page-head{ display:flex; align-items:flex-end; justify-content:space-between; gap:1rem; margin:0 0 .7rem 0; padding-bottom:.65rem; border-bottom:1px solid var(--border); }
.gt-page-title{ font-size:1.5rem; font-weight:700; line-height:1.15; }
.gt-page-sub{ color:var(--muted); font-size:.84rem; margin-top:.2rem; }
.gt-chip{ display:inline-flex; align-items:center; gap:6px; padding:2px 10px; border-radius:999px; font-size:.7rem; font-weight:600; letter-spacing:.04em; border:1px solid var(--border2); color:var(--text); background:var(--panel2); }
.gt-chip.syn{ color:#fbbf24; border-color:rgba(251,191,36,.4); background:rgba(251,191,36,.08); }

/* ---------- KPI ---------- */
.gt-kpi{ position:relative; background:linear-gradient(160deg,var(--panel2),var(--panel)); border:1px solid var(--border); border-radius:12px; padding:.7rem .85rem .65rem .95rem; min-height:92px; overflow:hidden; transition:border-color .2s, transform .2s; }
.gt-kpi:before{ content:""; position:absolute; left:0; top:0; bottom:0; width:3px; background:var(--accent,#22d3ee); box-shadow:0 0 12px var(--accent,#22d3ee); }
.gt-kpi:hover{ border-color:var(--border2); transform:translateY(-1px); }
.gt-kpi-label{ font-size:.66rem; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); font-weight:600; }
.gt-kpi-value{ font-family:'JetBrains Mono',monospace; font-size:1.65rem; font-weight:600; color:var(--text); line-height:1.25; margin-top:.15rem; }
.gt-kpi-sub{ font-size:.72rem; color:var(--muted); margin-top:.1rem; }

/* ---------- Panels ---------- */
.gt-panel-title{ display:flex; align-items:center; gap:.5rem; font-size:.78rem; font-weight:700; letter-spacing:.09em; text-transform:uppercase; color:var(--text); margin:1.0rem 0 .45rem 0; }
.gt-panel-title:before{ content:""; width:3px; height:13px; background:var(--cyan); border-radius:2px; box-shadow:0 0 8px var(--cyan); }
.gt-card{ background:linear-gradient(160deg,var(--panel2),var(--panel)); border:1px solid var(--border); border-radius:12px; padding:.8rem 1rem; }
.gt-note{ border:1px solid var(--border); border-left:3px solid var(--cyan); background:rgba(34,211,238,.05); border-radius:8px; padding:.55rem .8rem; font-size:.82rem; color:var(--text); }
.gt-note.warn{ border-left-color:var(--orange); background:rgba(245,158,11,.07); }
.gt-note.crit{ border-left-color:var(--red); background:rgba(239,68,68,.07); }
.gt-note.ok{ border-left-color:var(--green); background:rgba(34,197,94,.06); }
.gt-empty{ text-align:center; padding:2.2rem 1rem; border:1px dashed var(--border2); border-radius:14px; background:var(--panel); }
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
[role="tab"]:hover{ color:var(--text); }
[role="tab"][aria-selected="true"]{ color:var(--text) !important; background:rgba(34,211,238,.08); border-bottom:2px solid var(--cyan); }
[data-baseweb="tab-highlight"]{ background:var(--cyan) !important; }
.stButton > button, .stDownloadButton > button{ border-radius:8px; border:1px solid var(--border2); background:var(--panel); color:var(--text); font-weight:600; font-size:.84rem; padding:.35rem .9rem; transition:all .15s; }
.stButton > button:hover, .stDownloadButton > button:hover{ border-color:var(--cyan); color:var(--text); background:var(--panel2); box-shadow:0 0 0 1px rgba(34,211,238,.25); }
.stButton > button[kind="primary"], .stDownloadButton > button[kind="primary"]{ background:linear-gradient(135deg,#0891b2,#0ea5e9); border-color:#22d3ee; color:#03121f; }
.stButton > button[kind="primary"]:hover{ filter:brightness(1.1); color:#03121f; }
[data-testid="stDataFrame"]{ border:1px solid var(--border); border-radius:10px; overflow:hidden; }
div[data-baseweb="select"] > div, .stTextInput input, .stNumberInput input, .stDateInput input, .stTextArea textarea{ background:var(--panel) !important; border-color:var(--border) !important; border-radius:8px !important; }
[data-testid="stExpander"]{ border:1px solid var(--border) !important; border-radius:10px !important; background:var(--panel); }
[data-testid="stAlert"]{ border-radius:10px; }
.stProgress > div > div > div{ background:linear-gradient(90deg,#0ea5e9,#22d3ee) !important; }
.modebar-container{ opacity:0; transition:opacity .2s; } .js-plotly-plot:hover .modebar-container{ opacity:1; }
code{ color:#7dd3fc; background:rgba(14,165,233,.1); padding:1px 5px; border-radius:4px; font-family:'JetBrains Mono',monospace !important; font-size:.82em; }
.gt-mono{ font-family:'JetBrains Mono',monospace; }
.gt-score-bar{ height:8px; border-radius:6px; background:var(--panel2); overflow:hidden; }
.gt-score-bar > span{ display:block; height:100%; border-radius:6px; }
.gt-kv{ display:grid; grid-template-columns:130px 1fr; gap:.25rem .8rem; font-size:.82rem; }
.gt-kv .k{ color:var(--muted); } .gt-kv .v{ color:var(--text); word-break:break-all; }

/* ---------- Refinements ---------- */
.block-container{ padding-left:2rem !important; padding-right:2rem !important; }
.gt-page-title{ font-size:1.75rem; letter-spacing:-.02em; }
.gt-kpi{ border-radius:8px; min-height:100px; }
.gt-kpi:before{ box-shadow:none; }
.gt-kpi:hover{ transform:none; }
.gt-panel-title{ text-transform:none; letter-spacing:0; font-size:.98rem; }
.gt-log{ max-height:430px; overflow:auto; border:1px solid var(--border); border-radius:8px; background:var(--panel); }
.gt-log-row{ display:grid; grid-template-columns:130px 82px minmax(0,1fr); gap:.8rem; align-items:start; padding:.5rem .8rem; border-bottom:1px solid var(--border); border-left:3px solid var(--border2); font-size:.84rem; overflow-wrap:anywhere; }
.gt-log-row > span:first-child{ font-family:'JetBrains Mono',monospace; color:var(--muted); font-size:.76rem; }
.gt-log-row .gt-badge{ text-align:center; }
.gt-log-row small{ display:block; color:var(--muted); margin-top:2px; }
.gt-log-row.critical{ border-left-color:var(--red); }
.gt-log-row.high{ border-left-color:#f97316; }
.gt-log-row.medium{ border-left-color:#eab308; }
.gt-log-row.low{ border-left-color:var(--green); }
@media (max-width:700px){ .gt-log-row{ grid-template-columns:1fr; gap:.2rem; } }

/* ---------- Mode-aware look ---------- */
.gt-page-head{ background:var(--panel); border:1px solid var(--border); border-left:6px solid var(--cyan); border-radius:14px; padding:1.1rem 1.3rem; align-items:center; box-shadow:var(--shadow); }
.gt-kpi,.gt-log,div[data-testid="stMetric"]{ background:var(--panel); box-shadow:var(--shadow); }
.gt-kpi:before{ left:0; right:0; bottom:auto; width:auto; height:4px; }
.gt-kpi-value{ font-size:2rem; }
.gt-badge.critical,.gt-badge.confirmed{ color:var(--c-crit); } .gt-badge.high{ color:var(--c-high); }
.gt-badge.medium,.gt-badge.candidate,.gt-chip.syn{ color:var(--c-med); } .gt-badge.low,.gt-badge.ok{ color:var(--c-low); }
.gt-badge.info,code{ color:var(--c-info); } .gt-badge.dismissed{ color:var(--muted); }
.stButton > button[kind="primary"],.stDownloadButton > button[kind="primary"],.stButton > button[kind="primary"]:hover{ background:var(--cyan); border-color:var(--cyan); color:var(--on-accent); }

/* ---------- Header never overlaps content ---------- */
header[data-testid="stHeader"]{ background:var(--bg) !important; border-bottom:1px solid var(--border); height:3.75rem; }
.block-container{ padding-top:5rem !important; max-width:1440px !important; }
/* ---------- Design ---------- */
.gt-page-head{ position:relative; overflow:hidden; border:0; border-radius:18px; padding:1.7rem 1.8rem; margin-bottom:1.3rem;
  background:linear-gradient(115deg,#0b2a5b 0%,#0a62c2 55%,#0891b2 100%); box-shadow:0 12px 30px rgba(10,98,194,.25); }
.gt-page-head:after{ content:""; position:absolute; inset:0; pointer-events:none; opacity:.14;
  background-image:linear-gradient(#fff 1px,transparent 1px),linear-gradient(90deg,#fff 1px,transparent 1px); background-size:28px 28px;
  -webkit-mask-image:linear-gradient(90deg,transparent 35%,#000); mask-image:linear-gradient(90deg,transparent 35%,#000); }
.gt-page-head *{ color:#fff !important; position:relative; z-index:1; }
.gt-page-head .gt-badge{ background:rgba(3,15,35,.45); border-color:rgba(255,255,255,.4); }
.gt-kpi{ border-radius:16px; padding:1.1rem 1.2rem; min-height:122px; transition:transform .15s, border-color .15s; }
.gt-kpi:hover{ transform:translateY(-3px); border-color:var(--cyan); }
.gt-empty{ background:var(--panel); border:1px solid var(--border); border-radius:18px; padding:3.2rem 1.5rem; box-shadow:var(--shadow); }
.stButton > button, .stDownloadButton > button{ border-radius:10px; min-height:2.8rem; font-weight:600; transition:transform .15s; }
.stButton > button:hover{ transform:translateY(-1px); }
div[data-testid="stDataFrame"], .stPlotlyChart, .gt-log{ border-radius:14px; overflow:hidden; }
.gt-log{ overflow:auto; }
.stPlotlyChart{ background:var(--panel); border:1px solid var(--border); padding:6px; box-sizing:border-box; }
[data-testid="stSidebarNav"] a{ border-radius:10px; margin-bottom:2px; }
[data-testid="stSidebarNav"] a[aria-current="page"]{ background:var(--panel2); box-shadow:inset 3px 0 0 var(--cyan); }
[data-testid="stExpander"] details{ border-radius:14px; background:var(--panel); }

.gt-kpi{ container-type:inline-size; padding:1rem .85rem; }
.gt-kpi-value{ font-size:clamp(1.2rem, 23cqw, 2rem) !important; white-space:nowrap; }
.gt-kpi-label{ overflow-wrap:normal; word-break:normal; letter-spacing:.03em !important; }
.gt-page-head span[class]{ background:rgba(3,15,35,.5) !important; border-color:rgba(255,255,255,.4) !important; }
</style>
"""


MODES = {
    "dark": dict(bg="#0d1420", panel="#172235", panel2="#203047", border="#2c3e5a", border2="#42597d", text="#edf3fc",
                 muted="#a3b5d1", cyan="#4cc2ff", **{"on-accent": "#06121f", "shadow": "none", "c-crit": "#ffa0a0",
                 "c-high": "#ffbd80", "c-med": "#f8d96a", "c-low": "#85e6a8", "c-info": "#8fd6ff"}),
    "light": dict(bg="#eef2f8", panel="#ffffff", panel2="#e8eef7", border="#d3dce9", border2="#a9b9d1", text="#14213a",
                  muted="#52627c", cyan="#0a62c2", **{"on-accent": "#ffffff", "shadow": "0 2px 10px rgba(20,33,58,.07)",
                  "c-crit": "#a81818", "c-high": "#9a4100", "c-med": "#765600", "c-low": "#11692f", "c-info": "#075a94"}),
}


def css(mode: str) -> str:
    tokens = dict(MODES[mode], blue="#3b82f6", red="#ef4444", orange="#f59e0b", green="#22c55e", violet="#8b6cf0")
    return _CSS.replace("__ROOT__", ":root{" + "".join(f"--{k}:{v};" for k, v in tokens.items()) + "}")


SOC_CSS = DARK_CYBER_CSS = css("dark")
