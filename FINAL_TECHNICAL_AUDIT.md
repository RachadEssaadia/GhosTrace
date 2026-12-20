# GhostTrace — Final Technical Audit

## 1. Detection Performance Summary (10 Independent Seeds, 10,000 Events Each)
Source: `data/exports/ROBUSTNESS_RESULTS.csv` and `data/exports/FINAL_METRICS.csv`.

| Metric | Mean | Std | Min | Max |
| :--- | :---: | :---: | :---: | :---: |
| Event Precision | `0.1198` | `0.0015` | `0.1175` | `0.1226` |
| Event Recall | `1.0000` | `0.0000` | `1.0000` | `1.0000` |
| Event F1 | `0.2139` | `0.0024` | `0.2103` | `0.2185` |
| False Positive Rate (FPR) | `0.3869` | `0.0054` | `0.3765` | `0.3954` |
| Campaign Precision | `0.2033` | `0.0457` | `0.1111` | `0.2857` |
| Campaign Recall | `0.9500` | `0.1581` | `0.5000` | `1.0000` |
| Campaign F1 | `0.3338` | `0.0683` | `0.1818` | `0.4444` |
| Campaigns Detected (vs 2 GT) | `9.5000` | `1.2693` | `7.0000` | `11.0000` |

## 2. Why Event F1 Remains `0.2139` Despite `100%` Recall
1. **Low Base Rate:** Coordinated campaign events represent `5%` (`500 / 10,000`) of the dataset.
2. **Community-to-Event Expansion:** Louvain community detection groups users with shared infrastructure; any event touching a flagged external IP/domain or an anomalous user in that community is included, sweeping in ~3,646–3,745 normal/isolated events per 10,000-event run.
3. **Campaign Fragmentation:** An average of `9.5` candidate campaigns are surfaced vs `2` ground-truth campaigns, yielding `0.2033` campaign precision.

## 3. Investigator Audit
`src/ai_agent/investigator.py` passes all grounding checks:
- Separates confirmed telemetry facts from hypotheses.
- Provides alternative benign explanations (CDN/cloud updates, scheduled maintenance).
- Works 100% deterministically without an LLM API key.

## 4. GhostTrace Live Integration Audit
- **Architecture:** Adapter/service layer in `src/live/` dynamically loads the 5 bundled portable modules from `vendor/ghosttrace_live/src/` (relative `pathlib` paths, optional external override via `GHOSTTRACE_LIVE_ROOT`). The standalone external folder remains untouched.
- **Pipeline Bridge:** Normalized `LIVE-*` events and `ALT-LIVE-*` alerts (`external_alerts`) flow through `src/pipeline.py` with FK integrity, node risk propagation (`IP:127.0.0.1` → `75.0`), and atomic SQLite persistence.
- **Session Atomicity:** `data/live_sessions/latest.json` (version `1.1`) is written only after SQLite commit and includes `session_id`, `created_at_utc`, `engine_version`, `pipeline_run_id`, SHA-256 input fingerprints, and `event_links`.
- **Portable Bundled Demo (Measured, no `.env`):** `774 / 774` valid packets (`PORT_SCAN` + `SYN_BURST`, pure `127.0.0.1`) → `7` windows (10 s) → `4` Live alerts → `4` merged `ALT-LIVE-*` alerts → `2` intra-scenario correlations → `4` evidence records (`1` duplicate) → `2` incidents → `3` leads / `2` gaps → `3` entities / `2` edges → `0` IF anomalies → `0` coordinated external campaigns. Runtime: Live pass `0.096 s`, CLI end-to-end `2.541 s`.
- **Extended Lab Run (with external `NORMAL` capture):** `1,597 / 1,595` packets → `87` windows → `0` scan/SYN alerts on `NORMAL` → `33` entities / `31` edges → `3 / 87` IF anomalies (`1.251 s` Live pass). `normal_capture_enriched.csv` is **not bundled** due to real Wi-Fi MAC/IP/DNS metadata.
- **Security Checks Verified:** Path traversal rejection (`relative_to`), `.csv` / `50 MB` capture limit, `25 MB` session read guard, interface capture refusal (`LiveCaptureDenied`), thread-safe `SCENARIOS` restore, CWE-1236 CSV sanitization on all Live downloads, HTML-escaped sidebar dataset name, `action` <= 64 chars, `.gitignore` blocks `*.pcap*` and `.env.*`.
- **Verification:** `pytest tests -v` → **`69 passed, 0 failed, 0 warnings`** (`44.20s`, isolated temp DB).
- **Honest Ground Truth Fix:** `PORT_SCAN` and `SYN_BURST` windows are unlabelled (`None`); only `NORMAL` windows carry capture-provenance `ground_truth_label="normal"`. `src/evaluation/evaluator.py` skips unlabeled rows and returns `evaluated=False` when no positive labels exist.
