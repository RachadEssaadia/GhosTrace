# GhostTrace — Reproducible Demo & Installation

## 1. Setup (Windows / Linux / macOS)

```powershell
# Windows PowerShell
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

For exact tested versions on Python 3.11.9:

```bash
pip install -r requirements-lock.txt
```

Optional environment variables:
- `GHOSTTRACE_LIVE_ROOT` — leave empty to use bundled portable engines in `vendor/ghosttrace_live/`.
- `LIVE_CAPTURES_DIR` — optional override directory for external offline CSV captures (e.g., an anonymized `NORMAL` capture).
- `LIVE_CAPTURE_MODE` — must remain `disabled` (interface capture is not implemented in this build).
- `LIVE_ALLOWED_INTERFACES` — empty by default.

## 2. Verify with Automated Tests

```bash
pytest -v
```

Tests run against an isolated temporary SQLite database and never overwrite `data/ghosttrace.db`. Expected result: `69 passed`.

## 3. Reproducible Offline Demo — Core Synthetic Pipeline

```bash
python scripts/generate_dataset.py
python scripts/initialize_database.py
streamlit run app.py
```

In the dashboard, open **Command Center** and click **Load demo & run detection** (10,000 events, seed 42), or open **Data & Pipeline** to customize scenarios.

## 4. Reproducible Offline Demo — GhostTrace Live (Portable)

### Option A: CLI (uses bundled loopback `PORT_SCAN` + `SYN_BURST` CSVs)

```bash
# Safe: snapshots the current database before replacing active analysis tables
python scripts/run_live_offline.py --dataset-name ghosttrace_live_offline --snapshot

# Run a subset of scenarios
python scripts/run_live_offline.py --scenarios PORT_SCAN --snapshot
```

### Option B: Dashboard UI

1. Start GhostTrace: `streamlit run app.py`
2. Open **Network Monitoring** in the sidebar.
3. Verify **Engine: READY** (`bundled` mode) and **Capture: DISABLED**.
4. Select the bundled captures (`PORT_SCAN`, `SYN_BURST`). `NORMAL` is clearly marked optional / not bundled unless `LIVE_CAPTURES_DIR` is set.
5. Keep **Save a snapshot of the current database first** checked, confirm dataset replacement if data is already loaded, and click **Analyse captures and run detection**.
6. Explore all six tabs: **Detection alerts**, **Network events**, **Correlations & campaigns**, **Evidence**, **Incident timelines**, and **Investigation & export** (PDF, Markdown, JSON, and CWE-1236-safe CSV).
7. Click **Open events**, **Open threat graph**, **Open campaigns**, or **Open evidence** to inspect the persisted Live data across the main SOC platform.

No network interface is opened and no network traffic is generated during either demo.
