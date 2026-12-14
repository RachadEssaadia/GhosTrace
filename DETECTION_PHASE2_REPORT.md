# GhostTrace — Phase 2: Deep Detection Analysis & Optimization Report

## 1. Error Analysis (`data/exports/error_analysis.csv`)
On the 10,000-event test dataset (`seed=42`):
- **True Positives (TP):** `500`
- **True Negatives (TN):** `5,755`
- **False Positives (FP):** `3,745` (`3,463` `normal`, `282` `isolated_anomaly`; `3,358` non-anomalous `is_anomaly=False`, `387` `is_anomaly=True`)
- **False Negatives (FN):** `0`
- **Root Cause:** Normal external IPs (`172.217.x.x`) had `< 1.5%` per-IP event prevalence and were shared across ~115 normal events each. When a single anomalous event touched one of those IPs, `infra_mask` swept in all ~115 normal events for that IP. Requiring `n in alert_entities or val in shared_infra_vals` reduced candidate campaigns from `21` to `11` (and `9` on validation).

## 2. Why `2_Weighted_Graph` and `3_Graph_Plus_Anomaly` Matched
`2_Weighted_Graph` (`min_campaign_risk=0.0`) and `3_Graph_Plus_Anomaly` (`min_campaign_risk=35.0`) both passed all `11` candidate campaigns because every candidate campaign scored `>= 35.0` once it met `min_suspicious_entities >= 2` and `min_events >= 5`.

## 3. Temporal Analysis & Campaign-Level Evaluation
- **Temporal Fix:** Updated `temporal_score` in `src/campaign_engine/correlator.py` to compute `100.0 / (1.0 + span_hours / 6.0)` over the campaign's own events (`sub_df`) rather than the whole Louvain community's `first_seen`.
- **Campaign-Level Evaluation:** Added `evaluate_campaign_level()` in `src/evaluation/evaluator.py` using `overlap_threshold=0.30` against `ground_truth_campaign`.

## 4. Final Comparison (`data/exports/comparison_results.csv`)

| Split | Experiment | Campaigns | Precision | Recall | F1-Score | FPR | TPR | TP | FP |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| validation (`seed=101`) | `1_Original_Graph` | 19 | 0.0500 | 1.0 | 0.0952 | 1.0000 | 1.0 | 500 | 9500 |
| validation (`seed=101`) | `2_Weighted_Graph` | 9 | 0.1194 | 1.0 | 0.2134 | 0.3881 | 1.0 | 500 | 3687 |
| validation (`seed=101`) | `3_Graph_Plus_Anomaly` | 9 | 0.1194 | 1.0 | 0.2134 | 0.3881 | 1.0 | 500 | 3687 |
| validation (`seed=101`) | `4_Graph_Anomaly_Temporal` | 9 | 0.1194 | 1.0 | 0.2134 | 0.3881 | 1.0 | 500 | 3687 |
| test (`seed=42`) | `1_Original_Graph` | 22 | 0.0500 | 1.0 | 0.0952 | 1.0000 | 1.0 | 500 | 9500 |
| test (`seed=42`) | `2_Weighted_Graph` | 11 | 0.1206 | 1.0 | 0.2152 | 0.3838 | 1.0 | 500 | 3646 |
| test (`seed=42`) | `3_Graph_Plus_Anomaly` | 11 | 0.1206 | 1.0 | 0.2152 | 0.3838 | 1.0 | 500 | 3646 |
| test (`seed=42`) | `4_Graph_Anomaly_Temporal` | 10 | 0.0644 | 0.5 | 0.1141 | 0.3824 | 0.5 | 250 | 3633 |

## 5. Multi-Seed Robustness (`seeds=[42, 7, 21, 99, 101]`, `min_campaign_risk=45.0`)
- **Event-Level F1:** Mean `0.1586`, Std `0.0511`
- **Campaign-Level F1:** `0.2223` (`seed=42, 7, 99`), `0.5000` (`seed=21`), `0.1818` (`seed=101`)
