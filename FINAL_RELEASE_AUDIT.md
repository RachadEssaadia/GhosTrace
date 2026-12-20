# GhostTrace — Final Release Audit

**Date:** 2026-12-20
**Branch:** `feature/soc-transformation` (base commit `8437161`, backup branch `backup/pre-live-integration`)
**Remote:** None configured (no push executed)
**Working Tree:** Preserved uncommitted changes + portability/release fixes; full backup archived outside the repository.

---

## 1. Initial Audit Findings

1. **Hardcoded Windows Path (Portability Blocker):** `config/settings.py` defaulted `ghosttrace_live_root` to `r"C:\GhostTrace_Live"`, and `.env.example` / docs repeated it. The repo could not run Live monitoring on Linux or another Windows machine.
2. **Sensitive Data in External `NORMAL` Capture (Privacy Blocker):** `C:\GhostTrace_Live\dataset\normal\normal_capture_enriched.csv` (and `capture_normal.pcapng` / `normal_capture.csv`) is a real Windows 11 Wi-Fi capture containing **4 hardware MAC addresses**, private LAN IPs (`192.168.11.x`), link-local IPv6 (`fe80::3466:2729:f36a:f3c9`), public IPs (e.g. `41.214.140.4`), and DNS queries (`driver-updater.svc.avast.com`, `settings-win.data.microsoft.com`, etc.). **Action taken:** Excluded pending human decision.
3. **Hardcoded Windows Path in Test:** `tests/unit/test_live_integration.py` tested traversal with `Path(r"C:\Windows\System32\drivers\etc\hosts")`.
4. **Unused Dependency:** `pyvis>=0.3.2` was listed in `requirements.txt` with zero Python imports across the repository (Cytoscape.js replaced it). Legacy static assets remain in `lib/`.
5. **Missing Lockfile & Raw Capture Ignores:** No pinned `requirements-lock.txt` existed, and `.gitignore` did not block `*.pcap`, `*.pcapng`, `*.cap`, `.env.*`, `*.tmp`, or `*.bak`.
6. **Pandas Warning:** `src/preprocessing/preprocessor.py:141` emitted a `UserWarning` on mixed timestamp parsing during negative testing.
7. **Missing `LICENSE` File:** Neither GhostTrace nor the external GhostTrace Live directory contains a `LICENSE` file. **Action required:** Human selection before public release.

---

## 2. Changes Applied

### Portability & Bundled Live Engines
- Bundled the 5 pure stdlib + `pandas` Live engine modules under `vendor/ghosttrace_live/src/` (55 KB total), replacing only `BASE = Path(r"C:\GhostTrace_Live")` with `BASE = Path(__file__).resolve().parents[2]`.
- Bundled only the 2 clean **loopback-only (`127.0.0.1`)** enriched CSV samples under `vendor/ghosttrace_live/dataset/attacks/` (verified 0 MACs, 0 IPv6, 0 DNS, identical SHA-256 to originals):
  - `port_scan_enriched.csv` (`60,662` bytes, SHA-256 `6AC69A4F7DB9F274C31D5FFD59EB8AA582B7856F1B67CEED8AA6AEF8718050F6`)
  - `syn_burst_enriched.csv` (`34,778` bytes, SHA-256 `6337C7F535C03B7DB30DA3E44B5B78CF8971B670EB2E29F4D66276A555B5CBA8`)
- Left `C:\GhostTrace_Live` completely untouched.
- Updated `config/settings.py` and `.env.example` to default `GHOSTTRACE_LIVE_ROOT` to empty (auto-uses bundled `vendor/ghosttrace_live/`).
- Updated `src/live/loader.py` with `live_root_source()` (`bundled` vs `external`); explicit `GHOSTTRACE_LIVE_ROOT` overrides remain strict with no silent fallback.
- Updated `src/live/service.py` so `default_scenario_paths(None)` auto-selects all present captures and `monitoring_status()` reports `engine_source`.
- Updated `scripts/run_live_offline.py` and `dashboard/views/live_monitor.py` for clean handling of optional unbundled `NORMAL`.

### Dependencies, Git, Quality & Security
- Removed unused `pyvis` from `requirements.txt` (kept `python-dotenv` because `pydantic-settings` uses it for `.env` loading).
- Created `requirements-lock.txt` with exact tested Python 3.11.9 versions.
- Hardened `.gitignore` with `*.pcap`, `*.pcapng`, `*.cap`, `.env.*` (`!.env.example`), `*.tmp`, and `*.bak`.
- Fixed mixed-timestamp parsing warning in `src/preprocessing/preprocessor.py` (`format="mixed"`).
- Made path-traversal test cross-platform in `tests/unit/test_live_integration.py` and added portability + RFC-5737 normal-traffic tests.
- Harmonized `README.md`, `TECHNICAL_ARCHITECTURE.md`, `LIVE_INTEGRATION_GUIDE.md`, `REPRODUCIBLE_DEMO.md`, `KNOWN_LIMITATIONS.md`, and `FINAL_TECHNICAL_AUDIT.md` — zero leftover references to `C:\GhostTrace_Live` as a default.

### Security Scan Summary
- `eval(` / `exec(` / `shell=True` / `pickle.` / `yaml.load(`: **0 occurrences** across repository Python files.
- `subprocess.run`: **1 occurrence** (`src/evaluation/experiment_log.py`, list arguments, no `shell=True`).
- `unsafe_allow_html=True`: reviewed; dataset names in `app.py` are HTML-escaped, UI helpers use `html.escape(..., quote=True)`.
- CSV exports: CWE-1236 formula-injection sanitization via `dataframe_to_csv_bytes()`.
- Secrets: no `.env`, no API keys, no personal paths (`C:\GhostTrace_Live`, `\Users\asus`) found in active code or docs.
- Live interface capture: disabled and refused (`LiveCaptureDenied`) without opening sockets or generating traffic.

---

## 3. Verified Execution Results

| Check | Command / Scope | Result |
| :--- | :--- | :--- |
| Full test suite | `pytest tests -v` (isolated temp DB) | **`69 passed, 0 failed, 0 warnings` (`44.20 s`)** |
| Portable CLI demo | `python scripts/run_live_offline.py --dataset-name portable_demo` (no `.env`, no `GHOSTTRACE_LIVE_ROOT`, temp DB) | **`EXIT 0` (`2.541 s` total, `0.096 s` Live pass)** — 774/774 packets, 7 windows, 4 alerts merged, 2 correlations, 4 evidence records (1 duplicate), 2 incidents, 3 leads, 2 gaps, 3 graph entities, 2 edges, 0 IF anomalies, 0 coordinated campaigns |
| Dependency consistency | `pip check` | **`No broken requirements found.`** |
| CWD-independent load | Imported `src.live.service` from outside repo directory | **`AVAILABLE: True SOURCE: bundled VER: 1.3`**, `PORT_SCAN=True`, `SYN_BURST=True`, `NORMAL=False` |
| Database integrity | `data/ghosttrace.db` vs pre-edit backup | **Identical (`6,672,384` bytes, untouched)** |
| Hardcoded path / secret scan | Regex scan across `*.py, *.md, *.yaml, *.toml, *.example` | **0 matches** |

---

## 4. Items Requiring Human Decision

1. **`LICENSE` file:** Choose and add a repository license (e.g., MIT or Apache-2.0) before public publication.
2. **`normal_capture_enriched.csv`:** Decide whether to (a) keep it external via `LIVE_CAPTURES_DIR` (current safe default), (b) generate/supply an anonymized version, or (c) replace it with a documented synthetic baseline CSV.
3. **Legacy `lib/` static assets:** Confirm whether unused PyVis assets (`lib/vis-9.1.2/`, `lib/tom-select/`, `lib/bindings/`) should be removed in a future cleanup commit.
4. **Git commit & push:** Review the working tree and commit/push only when ready (no remote configured yet).

---

## 5. Remaining Limitations & Unverified Checks

- **No clean-venv PyPI install executed:** Network access to PyPI is unavailable in this environment; `pip check` and local imports passed, and `requirements-lock.txt` records exact tested versions.
- **No live interface sniffing or raw `.pcapng` parsing:** `scapy`, `pyshark`, `dpkt`, and `tshark` are not installed.
- **Loopback captures yield 0 coordinated external campaigns** and **0/7 IF anomalies** (expected behavior for homogeneous `127.0.0.1` lab windows).
- Core synthetic benchmark precision (`0.1198` event precision, ~`9.5` Louvain clusters vs `2` GT campaigns) remains honestly documented in `FINAL_TECHNICAL_AUDIT.md`.

---

## 6. Hackathon Readiness Checklist

- [x] Runs portably on Windows/Linux without personal paths or `.env`
- [x] Bundled Live engines (`vendor/ghosttrace_live/`) and loopback-only sample CSVs verified by SHA-256
- [x] Real local Wi-Fi capture & raw `.pcapng` files excluded from repository
- [x] Unified alert & event flow across Live engines, core pipeline, SQLite, Knowledge Graph, and dashboard
- [x] Reproducible CLI demo verified (`EXIT 0`, `2.541 s`)
- [x] Full test suite passing (`69 passed, 0 failed, 0 warnings`)
- [x] `requirements.txt` cleaned and `requirements-lock.txt` created; `pip check` clean
- [x] `.gitignore` blocks captures, secrets, DBs, sessions, models, and temp files
- [x] Documentation harmonized and honest about metrics and limitations
- [ ] Add `LICENSE` file *(human decision)*
- [ ] Decide on public `NORMAL` capture *(human decision)*
- [ ] Run clean-venv `pip install -r requirements.txt` on a networked machine *(before final submission)*
- [ ] Configure GitHub remote, commit, and push *(when approved by owner)*
