# GhostTrace — Technical Architecture

GhostTrace is a modular, portable Python cybersecurity intelligence and SOC platform integrating batch threat analytics with the **GhostTrace Live** offline network monitoring engine via a dedicated adapter/service layer (`src/live/`).

## Stack

- **Language & UI:** Python 3.11+, Streamlit (10-page dark SOC dashboard including Network Monitoring), Plotly, Cytoscape.js (custom component).
- **Data & Storage:** Pandas, Pydantic / `pydantic-settings`, SQLite + SQLAlchemy (`database/models.py`, `database/db.py`, `database/repositories.py`, `database/backup.py`).
- **Graph & ML:** NetworkX, `python-louvain`, Scikit-learn (`IsolationForest`, `StandardScaler`), Joblib.
- **Bundled Live Engines (`vendor/ghosttrace_live/`):** Pure stdlib + `pandas` implementation of the five network monitoring engines (`detector.py`, `correlation_engine.py`, `evidence_engine.py`, `incident_reconstruction.py`, `investigation_engine.py`), using cross-platform `pathlib` paths with optional external override via `GHOSTTRACE_LIVE_ROOT`.
- **AI Investigation & Reporting:** Deterministic evidence-grounded engine (`src/ai_agent/investigator.py`) with optional OpenAI-compatible LLM refinement, plus `fpdf2` PDF, Markdown, JSON, and CWE-1236-sanitized CSV exports.

## Integrated Data Flow

```mermaid
flowchart LR
    subgraph Sources["Data Sources"]
        SYN["Synthetic Generator<br/>(src/data_generator)"]
        UP["Uploaded CSV / JSON Logs"]
        CAP["Bundled Loopback CSVs<br/>(vendor/ghosttrace_live/dataset/)<br/>or LIVE_CAPTURES_DIR"]
    end

    subgraph Live["GhostTrace Live Engines (stdlib + pandas)"]
        D["detector.py<br/>10s windows & alerts"]
        C["correlation_engine.py<br/>intra-scenario only"]
        E["evidence_engine.py<br/>packet evidence & quality"]
        R["incident_reconstruction.py<br/>deduplicated timelines"]
        I["investigation_engine.py<br/>independence, gaps, leads"]
        D --> C --> E --> R --> I
    end

    subgraph Adapter["Integration Adapter (src/live/)"]
        VAL["resolve_capture()<br/>path, .csv, <=50 MB"]
        NORM["normalize.py<br/>LIVE-* events & ALT-LIVE-* alerts"]
        SESS["service.py<br/>data/live_sessions/latest.json (v1.1)"]
    end

    subgraph Core["GhostTrace Core Pipeline (src/pipeline.py)"]
        PREP["Preprocess & Validate"]
        KG["Knowledge Graph & Entities"]
        DET["Rules + External Live Alerts<br/>+ Isolation Forest"]
        COMM["Louvain Communities<br/>+ Temporal Analysis"]
        CORR["Campaign Correlation<br/>& Risk Scoring"]
        PREP --> KG --> DET --> COMM --> CORR
    end

    subgraph Store["Persistence & UI"]
        DB[("SQLite<br/>(ghosttrace.db)")]
        UI["Streamlit SOC Dashboard<br/>(10 pages incl. Network Monitoring)"]
        EXP["Reports & Exports<br/>(PDF, MD, JSON, safe CSV)"]
    end

    CAP --> VAL --> D
    I --> NORM
    NORM --> PREP
    NORM -->|"external_alerts"| DET
    SYN --> PREP
    UP --> PREP
    CORR --> DB
    DB -->|"only after commit"| SESS
    DB --> UI
    SESS --> UI
    UI --> EXP
```

## Key Design Decisions

1. **Portable Bundling Without Duplication:** The 5 Live engine modules live once under `vendor/ghosttrace_live/src/` with relative `pathlib` resolution (`BASE = Path(__file__).resolve().parents[2]`). `src/live/loader.py` supports an optional `GHOSTTRACE_LIVE_ROOT` override that fails loudly when invalid (no silent fallback). Their `main()` functions are never executed during integration.
2. **Thread-Safe Evidence Extraction:** `src/live/service.py` guards mutation of `evidence_mod.SCENARIOS` with a lock and restores the original mapping in a `try...finally` block.
3. **Database Compatibility:** The SQLite schema (`database/models.py`) is unchanged. Live events use `source_system="ghosttrace_live"`, deterministic `LIVE-<12HEX>` IDs, and `action` capped at 64 characters; extra Live metadata (`live_confidence`, `live_incident_id`, `live_evidence_ids`) is retained in `EventRecord.description` and `data/live_sessions/latest.json`.
4. **Unified Alert Flow:** `alerts_from_live()` converts Live detector alerts into GhostTrace `AlertRecord` rows (`ALT-LIVE-<12HEX>`, `rule_id="LIVE-<TYPE>"`), passed to `run_full_pipeline(..., external_alerts=...)` with strict foreign-key validation. Existing synthetic runs pass `external_alerts=None` and behave identically.
5. **Atomic Session Persistence:** `data/live_sessions/latest.json` (version `1.1`) is written via temp-file swap only *after* `run_full_pipeline()` commits to SQLite, preventing session/database divergence on failure.
6. **Honest Ground Truth & Privacy:** Only `NORMAL` windows carry `ground_truth_label="normal"`; `PORT_SCAN` and `SYN_BURST` windows remain unlabelled (`None`). Personal Wi-Fi captures (`normal_capture_enriched.csv` and `.pcapng` files) are intentionally excluded from the repository; only loopback-only (`127.0.0.1`) enriched CSV samples are bundled.

See [LIVE_INTEGRATION_GUIDE.md](LIVE_INTEGRATION_GUIDE.md) and [FINAL_RELEASE_AUDIT.md](FINAL_RELEASE_AUDIT.md) for data contracts, security controls, and verified release checks.
