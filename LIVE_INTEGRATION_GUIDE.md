# GhostTrace Live Integration Guide

This guide documents the portable integration of **GhostTrace Live** inside **GhostTrace**.

## 1. Architecture & Responsibilities

| Layer | Location | Responsibility |
| :--- | :--- | :--- |
| **Bundled Live Engines** | `vendor/ghosttrace_live/src/` | Packet-window feature extraction & detection (`detector.py`), intra-scenario correlation (`correlation_engine.py`), evidence extraction & quality scoring (`evidence_engine.py`), incident reconstruction (`incident_reconstruction.py`), independence/gaps/leads (`investigation_engine.py`). Pure stdlib + `pandas`, cross-platform paths. |
| **Bundled Sample Captures** | `vendor/ghosttrace_live/dataset/attacks/` | Loopback-only (`127.0.0.1`) enriched CSV captures (`port_scan_enriched.csv`, `syn_burst_enriched.csv`). No MAC addresses, LAN/public IPs, DNS names, or `.pcapng` files. |
| **Dynamic Loader** | `src/live/loader.py` | Imports the five approved Live modules from `vendor/ghosttrace_live/` by default, or from an explicit `GHOSTTRACE_LIVE_ROOT` override (strict, no silent fallback). Enforces path-traversal protection and mtime caching. Never invokes `main()`. |
| **Normalization & Contracts** | `src/live/normalize.py` | Maps Live windows to GhostTrace `EventRecord` dicts (`LIVE-<12HEX>`) and Live alerts to GhostTrace `AlertRecord` dicts (`ALT-LIVE-<12HEX>`). Enforces `action <= 64` chars, FK validity, and honest provenance labels. |
| **Orchestration Service** | `src/live/service.py` | Validates capture paths/sizes, enforces capture refusal policy, executes the 5 Live engines safely (thread-safe `SCENARIOS` swap), bridges events & alerts into `src/pipeline.py`, writes atomic `data/live_sessions/latest.json` (v1.1), and generates grounded Markdown reports. |
| **Core Pipeline** | `src/pipeline.py` | Accepts optional `external_alerts` (default `None`). Merges valid foreign-key-checked Live alerts with GhostTrace rules before risk propagation, community detection, temporal analysis, campaign correlation, and atomic SQLite commit. |
| **CLI Demo** | `scripts/run_live_offline.py` | Runs offline ingest from the command line. Defaults to all available captures (`PORT_SCAN` + `SYN_BURST` out of the box). |
| **Dashboard Page** | `dashboard/views/live_monitor.py` | Exposes **Network Monitoring** inside GhostTrace's sidebar under `Workflow`, reusing existing UI components, theme, navigation, and CWE-1236-safe exporters. |

## 2. Explicit Data Contracts

### 2.1 Normalized Event Contract (`EventRecord` compatible)

| Field | Value / Rule |
| :--- | :--- |
| `event_id` | Deterministic `LIVE-<12-char SHA-256 hex>` of `scenario\|source_ip\|int(window_start)`. |
| `timestamp` | UTC string `YYYY-MM-DD HH:MM:SS` derived from `window_start`. |
| `event_type` | `security_alert` if `PORT_SCAN_CANDIDATE` or `SYN_BURST_CANDIDATE` fired; else `network_connection`. |
| `source_ip` | Validated IPv4/IPv6 source address from the window. |
| `destination_ip` | Single unique destination IP if `len == 1` in extracted evidence; else `None`. |
| `hostname` | Scenario identifier (`PORT_SCAN`, `SYN_BURST`, `NORMAL`). |
| `action` | ` \| `-joined alert/observation types (or `BENIGN_WINDOW`), safely capped at 64 characters. |
| `severity` | Highest severity among triggered rules (`high` for scan/SYN burst, `medium` for volume/DNS, `low` otherwise). |
| `status` | `NEEDS_INVESTIGATION` (attack alert), `REQUIRES_CONTEXT` (observation), or `benign`. |
| `description` | Structured summary with `scenario`, `capture`, packet counts, `triage_confidence`, `evidence_text`, `evidence_ids`, `incident_id`, and observed `ports` (max 4,000 chars). |
| `source_system` | `"ghosttrace_live"`. |
| `ground_truth_label` | `"normal"` for `NORMAL` capture provenance; `None` for unlabelled window-level `PORT_SCAN`/`SYN_BURST`. |

*Extra adapter fields* (`live_confidence`, `live_incident_id`, `live_evidence_ids`) are preserved in `description` and in `event_links` inside `data/live_sessions/latest.json` without breaking the existing SQLite schema.

### 2.2 Normalized Alert Contract (`AlertRecord` compatible)

| Field | Value / Rule |
| :--- | :--- |
| `alert_id` | Deterministic `ALT-LIVE-<12-char SHA-256 hex>` of `scenario\|source_ip\|int(window_start)\|alert_type`. |
| `event_id` | Foreign key to matching `LIVE-<12HEX>` event (orphans dropped). |
| `rule_id` | `LIVE-<ALERT_TYPE>` (e.g., `LIVE-PORT_SCAN_CANDIDATE`, `LIVE-SYN_BURST_CANDIDATE`). |
| `title` | Human-readable title including source IP and scenario. |
| `severity` | `high` for `PORT_SCAN_CANDIDATE` / `SYN_BURST_CANDIDATE`; `medium` for others. |
| `description` | `scenario`, `source_ip`, detector evidence text, SYN counts, port counts, and `evidence_ids`. |
| `entity_id` | `IP:<source_ip>` (propagates risk score `75.0` for `high` severity onto the Knowledge Graph node). |

### 2.3 Session Artifact (`data/live_sessions/latest.json`, Version `1.1`)

Stored atomically via temp-file replace **after** the SQLite transaction commits. Contains:
`version`, `session_id` (`LSESS-*`), `created_at_utc`, `engine_version`, `dataset_name`, `source_system`, `pipeline_run_id`, `pipeline_stats`, `capture_policy`, `summary`, `scenario_stats`, `errors`, `inputs` (SHA-256 fingerprints), `event_links`, `normalized_alerts`, `alerts`, `observations`, `correlations`, `evidence`, `incidents`, `gaps`, `leads`, and `windows`.

## 3. Configuration

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `GHOSTTRACE_LIVE_ROOT` | *(empty → bundled `vendor/ghosttrace_live`)* | Optional external override for Live engine modules (strictly verified). |
| `LIVE_CAPTURES_DIR` | *(empty → `GHOSTTRACE_LIVE_ROOT` or bundled samples)* | Optional capture root for external offline CSV files (such as an anonymized `NORMAL` baseline capture). |
| `LIVE_CAPTURE_MODE` | `disabled` | Capture policy gate. Even `authorized` does not open a socket in this build. |
| `LIVE_ALLOWED_INTERFACES` | *(empty)* | Explicit comma-separated interface allow-list. |

## 4. Security & Reliability Controls

- **Path Traversal Prevention:** Both `loader.py` and `resolve_capture()` resolve paths and enforce `relative_to(root)`.
- **File Bounds:** Only non-empty `.csv` files up to `50 MB` are accepted; `load_latest_session()` enforces a `25 MB` cap and strict version check (`1.0` / `1.1`).
- **Capture Refusal:** `request_interface_capture()` validates interface characters, rejects empty/unauthorized names, and always refuses with `LiveCaptureDenied` without opening sockets or generating traffic.
- **CSV Formula Injection (CWE-1236):** Every CSV download in `live_monitor.py` uses `src/reporting/exporter.py::dataframe_to_csv_bytes()`.
- **XSS Prevention:** `app.py` HTML-escapes dataset names in the sidebar card.
- **Failure Isolation:** Invalid captures are skipped and logged per scenario; if zero usable events result, `ingest_offline()` raises `LiveDataError` without touching SQLite or `latest.json`.
- **Thread Safety:** Mutation of `evidence_mod.SCENARIOS` is serialized with `_EVIDENCE_LOCK` and restored in `try...finally`.
- **Privacy Guard:** Raw `.pcapng` files and the developer's local Wi-Fi normal capture (`normal_capture_enriched.csv`) are excluded from the repository; `.gitignore` blocks `*.pcap`, `*.pcapng`, `*.cap`, and `.env.*`.

## 5. Offline Scenario Results (Measured)

### 5.1 Portable Bundled Demo (`PORT_SCAN` + `SYN_BURST`)
Running `python scripts/run_live_offline.py --dataset-name portable_demo` with no `.env` and no `GHOSTTRACE_LIVE_ROOT`:
- **Packets seen / valid:** 774 / 774 (`PORT_SCAN`: 492/492, `SYN_BURST`: 282/282)
- **Feature windows (10 s):** 7 (`PORT_SCAN`: 6, `SYN_BURST`: 1)
- **Live alerts / merged `ALT-LIVE-*`:** 4 / 4 (`PORT_SCAN`: 2 `PORT_SCAN_CANDIDATE` + 1 `SYN_BURST_CANDIDATE`; `SYN_BURST`: 1 `SYN_BURST_CANDIDATE`)
- **Live correlations:** 2 (1 `CO_OCCURRING_BEHAVIORS`, 1 `TEMPORAL_SAME_SOURCE`, intra-scenario only)
- **Evidence records:** 4 (`EXTRACTED`, quality score 100, 1 flagged `DUPLICATE_OBSERVATION`)
- **Reconstructed incidents:** 2 (`INC-0001` `PORT_SCAN`, `INC-0002` `SYN_BURST`)
- **Investigation leads / gaps:** 3 leads / 2 gaps
- **GhostTrace graph:** 3 entities, 2 relationships; `IP:127.0.0.1` risk score propagated to `75.0`
- **Isolation Forest anomalies:** 0 / 7 (expected: loopback windows with zero variance across user/domain features)
- **Coordinated external campaigns:** 0 (expected: loopback `127.0.0.1` captures)
- **Measured runtime:** Live analysis pass `0.096 s`; full CLI end-to-end `2.541 s`

### 5.2 Extended Lab Run (when `LIVE_CAPTURES_DIR` includes `NORMAL`)
Earlier measurement with the external `NORMAL` capture (823 seen / 821 valid packets, 80 windows): `0` scan/SYN alerts on `NORMAL`, `87` total windows, `33` entities, `31` relationships, `3 / 87` Isolation Forest anomalies, Live pass `1.251 s`.
