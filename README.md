# 👻 GhostTrace

**Explainable Cyber Threat Intelligence & SOC Platform — discover hidden attack campaigns, inspect packet-window alerts, and trace every claim to stored evidence.**

GenHacks 2026 · Track: AI, Agentic Systems, Cybersecurity, and Dev Tools

![Command Center](docs/screenshots/01_command_center.png)

## Problem Solved

SOC analysts face thousands of individually low-risk alerts that hide coordinated attacks across users, hosts, IPs, and domains. GhostTrace combines:
1. **Batch Threat Analytics:** rule-based detection, unsupervised `IsolationForest` anomaly scoring, NetworkX knowledge graph, Louvain community detection, temporal burst analysis, transparent campaign risk scoring, and deterministic evidence-grounded investigations.
2. **GhostTrace Live (Portable Offline Network Monitoring):** five packet-window analysis engines (detector, intra-scenario correlation, evidence quality/deduplication, incident reconstruction, investigation intelligence) bundled under `vendor/ghosttrace_live/` with zero hardcoded machine paths.

## Architecture Overview

- **Thin UI Router:** `app.py` (10-page dark Streamlit SOC dashboard with Cytoscape.js threat graph).
- **Core Pipeline:** `src/pipeline.py` (preprocess → knowledge graph → rules + optional `external_alerts` → Isolation Forest → Louvain → temporal analysis → campaign correlation → atomic SQLite transaction).
- **Live Adapter:** `src/live/` dynamically imports the 5 bundled engines (`vendor/ghosttrace_live/src/`), validates capture paths/sizes, normalizes windows (`LIVE-*`) and alerts (`ALT-LIVE-*`), persists session artifacts atomically (`data/live_sessions/latest.json`, v1.1), and refuses unimplemented live interface capture.
- **Persistence:** SQLite + SQLAlchemy (`database/`), online backup snapshots (`database/backup.py`), cached read-only dashboard access (`dashboard/data_access.py`).
- **Exporters:** `fpdf2` PDF, Markdown, JSON, and CWE-1236-sanitized CSV exports.

See [TECHNICAL_ARCHITECTURE.md](TECHNICAL_ARCHITECTURE.md) and [LIVE_INTEGRATION_GUIDE.md](LIVE_INTEGRATION_GUIDE.md) for Mermaid diagrams and explicit data contracts.

## Installation & Configuration

```powershell
# Windows (PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env   # optional; defaults work offline with no .env
```

```bash
# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # optional; defaults work offline with no .env
```

For pinned tested versions on Python 3.11.9, use `pip install -r requirements-lock.txt`.

Optional environment variables (`.env.example`):
- `GHOSTTRACE_LIVE_ROOT` — leave empty to use bundled `vendor/ghosttrace_live/`; set only to override with an external directory.
- `LIVE_CAPTURES_DIR` — optional directory containing external offline CSV captures (e.g., an anonymized `NORMAL` baseline capture).
- `LIVE_CAPTURE_MODE` — stays `disabled` (live NIC sniffing is not implemented).
- `OPENAI_API_KEY` — optional; without it, GhostTrace runs its deterministic evidence-grounded investigator.

## Quick Start & Reproducible Demos

```bash
# Run the full test suite (69 tests, isolated temp DB, never modifies data/ghosttrace.db)
pytest -v

# Run the portable offline GhostTrace Live demo (bundled loopback PORT_SCAN + SYN_BURST)
python scripts/run_live_offline.py --dataset-name ghosttrace_live_offline --snapshot

# Launch the 10-page SOC dashboard
streamlit run app.py
```

In the dashboard:
- **Synthetic demo:** Open **Command Center** → click **Load demo & run detection** (10,000 events, seed 42).
- **Live offline demo:** Open **Network Monitoring** → select `PORT_SCAN` / `SYN_BURST` → click **Analyse captures and run detection**.

## Understanding the Results (Honesty First)

- **Core synthetic benchmark (10 seeds × 10,000 events):** Graph correlation achieves `1.0000` event recall (`0.9500` campaign recall) but `0.1198` event precision (`0.2033` campaign precision) due to low base rate (`5%`) and Louvain community expansion. See [FINAL_TECHNICAL_AUDIT.md](FINAL_TECHNICAL_AUDIT.md).
- **Bundled Live demo (`PORT_SCAN` + `SYN_BURST` loopback `127.0.0.1`):** Processes `774/774` valid packets across `7` 10-second windows, emitting `4` alerts (`ALT-LIVE-*`), `2` correlations, `4` evidence records (`1` flagged duplicate), `2` reconstructed incidents, `3` leads, `2` gaps, and `0` coordinated external campaigns (expected for loopback).
- **Live interface capture & raw `.pcapng`:** Not implemented in this build (`LiveCaptureDenied` refusal). Only offline enriched CSV captures are supported.
- **Privacy note:** A real local Wi-Fi normal capture from development (`normal_capture_enriched.csv`) is intentionally **not bundled** because it contains real MAC addresses, LAN/public IPs, IPv6, and DNS queries.

## What's Inside (10 Pages)

Command Center · Data & Pipeline · Network Monitoring (GhostTrace Live) · Event Explorer · Threat Graph (Cytoscape.js) · Campaign Discovery · Evidence & Explainability · AI Investigator · Model Laboratory · Reports & Export.

## Documentation

[FINAL_RELEASE_AUDIT.md](FINAL_RELEASE_AUDIT.md) · [LIVE_INTEGRATION_GUIDE.md](LIVE_INTEGRATION_GUIDE.md) · [TECHNICAL_ARCHITECTURE.md](TECHNICAL_ARCHITECTURE.md) · [REPRODUCIBLE_DEMO.md](REPRODUCIBLE_DEMO.md) · [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) · [FINAL_TECHNICAL_AUDIT.md](FINAL_TECHNICAL_AUDIT.md) · [FINAL_PRODUCT_AUDIT.md](FINAL_PRODUCT_AUDIT.md) · [GUIDE_PROJET_FR.md](GUIDE_PROJET_FR.md)
