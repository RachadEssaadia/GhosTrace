# GhostTrace Technical Audit Report

**Audit Date:** 2026-12-14  
**Environment:** Windows, Python 3.11.9, `.venv` virtual environment

---

## 1. Automated Test Suite (`pytest -v`)
- **Tests Executed:** 7
- **Tests Passed:** 7
- **Tests Failed:** 0
- **Tests Skipped:** 0

### Issues Found & Fixed During Audit
1. `src/reporting/exporter.py`: Fixed `fpdf2` `multi_cell` horizontal cursor/width error (`pdf.set_x(pdf.l_margin)` and `pdf.epw`, plus `XPos.LMARGIN, YPos.NEXT`).
2. `src/data_generator/generator.py`: Fixed integer division rounding so `len(df) == num_events` exactly.
3. `src/entity_extraction/extractor.py`: Added direct `User -> Domain` (`ACCESSED`) and `User -> IP` (`CONNECTED_TO`) edges when `source_ip` is absent.
4. `tests/unit/test_phase2.py`: Added `ignore_cleanup_errors=True` for Windows SQLite file handle release during `TemporaryDirectory` cleanup.

---

## 2. End-to-End 10,000-Event Pipeline Results
- **Dataset Size Generated:** 10,000 events (9,200 normal, 500 coordinated campaign, 300 isolated anomalies)
- **Valid Preprocessed Records:** 10,000 (0 invalid, 0 duplicates; duration: 2.930s)
- **Knowledge Graph:** 805 nodes, 6,361 edges
- **Rule-Based Alerts:** 68 alerts
- **Isolation Forest Anomalies:** 495 / 10,000 events
- **Communities Detected:** 22 communities (Louvain)
- **Temporal Analysis:** 4 burst windows, 46 shared infrastructure indicators
- **Correlated Campaigns:** 22 candidate campaigns

---

## 3. Evaluation Metrics (Synthetic Ground Truth Only)
- **Approach A — Isolated ML (Isolation Forest):**
  - Precision: `0.7879`
  - Recall: `0.4875`
  - F1-Score: `0.6023`
  - Confusion Matrix: `[[9095, 105], [410, 390]]` (105 false positives, 390 true positives)
- **Approach B — Graph-Based Campaign Correlation:**
  - Precision: `0.05`
  - Recall: `1.0`
  - F1-Score: `0.0952`
  - Confusion Matrix: `[[0, 9500], [0, 500]]` (9,500 false positives, 500 true positives)

---

## 4. Database & Dashboard Validation
- **Database Validation:** PASSED — SQLite (`data/ghosttrace.db`) initialized automatically; events, entities, relationships, alerts, campaigns, investigations, model runs, and detection rules persisted and queried via SQLAlchemy.
- **Dashboard Validation:** PASSED — `streamlit run app.py --server.headless true --server.port 8501` returned HTTP `200`.

---

## 5. Remaining Technical Limitations
- **Approach B Campaign Precision:** Because `correlate_campaigns` maps every event touching any node in a suspicious community to the campaign, benign events from shared internal users are included in `campaign_events`, inflating false positives in event-level evaluation. Future work should filter campaign event membership by anomaly/alert/temporal window rather than all user events.
- **Synthetic Data:** All malicious scenarios are simulated; real-world operational validation is required.
- **LLM Integration:** Tested in deterministic fallback mode (no `OPENAI_API_KEY` configured).
