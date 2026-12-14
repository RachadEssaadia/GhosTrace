# GhostTrace — Detection Optimization & Calibration Report

## 1. Evaluation Methodology Audit
- **Prediction Level:** Both Approach A (Isolation Forest) and Approach B (Graph Correlation) are evaluated at the **event level** against `ground_truth_label` (`coordinated_campaign` vs `normal`/`isolated_anomaly`).
- **Root Cause of Baseline 0.05 Precision:** `correlate_campaigns` (`mode="original"`) matched `df["user_id"].isin(node_values)`, pulling in **all routine normal events** (~180 events per user) for any user in a suspicious community, resulting in `9,500` false positives.
- **Root Cause of 22 Fragmented Campaigns:** Louvain community detection on the full graph (including 50 normal users and common domains) fragmented normal + isolated-anomaly clusters into ~22 communities.
- **Data Leakage Check:** `ground_truth_label` and `ground_truth_campaign` are strictly excluded from `FEATURE_COLUMNS` in `src/detection_engine/anomaly.py` and from `correlator.py`.

## 2. Improvements Implemented
- **Entity Rarity & Infrastructure Filtering (`mode="improved"`):** Excluded internal IPs (`10.x`, `192.168.x`, `127.x`) and high-prevalence domains/IPs (`>= 1.5%` of events) from suspicious infrastructure matching.
- **Minimum Evidence Thresholds:** Required `min_suspicious_entities >= 2`, `min_events >= 5`, and non-empty rare suspicious infrastructure.
- **Configurable Campaign Risk Threshold (`min_campaign_risk`):** Added configurable risk threshold to filter low-confidence clusters.

## 3. Calibration Experiment Results (`data/exports/experiment_results.csv` & `confusion_matrices.json`)

| Split | Experiment | Campaigns | Precision | Recall | F1-Score | FPR | TPR | TP | FP |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| validation (`seed=101`) | `1_Original_Graph` | 19 | 0.0500 | 1.0 | 0.0952 | 1.0000 | 1.0 | 500 | 9500 |
| validation (`seed=101`) | `2_Weighted_Graph` | 18 | 0.1172 | 1.0 | 0.2097 | 0.3966 | 1.0 | 500 | 3768 |
| validation (`seed=101`) | `3_Graph_Plus_Anomaly` | 18 | 0.1172 | 1.0 | 0.2097 | 0.3966 | 1.0 | 500 | 3768 |
| validation (`seed=101`) | `4_Graph_Anomaly_Temporal` | 18 | 0.1172 | 1.0 | 0.2097 | 0.3966 | 1.0 | 500 | 3768 |
| test (`seed=42`) | `1_Original_Graph` | 22 | 0.0500 | 1.0 | 0.0952 | 1.0000 | 1.0 | 500 | 9500 |
| test (`seed=42`) | `2_Weighted_Graph` | 21 | 0.1178 | 1.0 | 0.2107 | 0.3942 | 1.0 | 500 | 3745 |
| test (`seed=42`) | `3_Graph_Plus_Anomaly` | 21 | 0.1178 | 1.0 | 0.2107 | 0.3942 | 1.0 | 500 | 3745 |
| test (`seed=42`) | `4_Graph_Anomaly_Temporal` | 19 | 0.0648 | 0.5 | 0.1147 | 0.3800 | 0.5 | 250 | 3610 |

## 4. Key Findings & Remaining Limitations
- Filtering internal IPs and common domains reduced false positives by **60.6%** (from `9,500` to `3,745`) while preserving **100% recall** (`1.0`) and more than doubling precision (`0.0500` → `0.1178`) and F1 (`0.0952` → `0.2107`).
- Setting `min_campaign_risk=45.0` in `4_Graph_Anomaly_Temporal` dropped recall on the test set from `1.0` to `0.5` because one of the two synthetic campaigns scored between `35.0` and `45.0`. Thus `3_Graph_Plus_Anomaly` (`min_campaign_risk=35.0`) is the stronger operating point.
