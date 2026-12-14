# GhostTrace — Campaign Discovery & Robustness Report

## 1. Ablation Study (`data/exports/ABLATION_RESULTS.csv`, `seed=42`, 10,000 events)
All 5 configurations (`Graph_Only`, `Graph_Plus_Anomaly`, `Graph_Plus_Temporal`, `Graph_Plus_Entity_Intel`, `Full_Combined_Model`) achieved:
- **Campaigns Detected:** `11`
- **Event Precision:** `0.1206` | **Event Recall:** `1.0000` | **Event F1:** `0.2152` | **False Positives:** `3,646`
- **Campaign Precision:** `0.1818` | **Campaign Recall:** `1.0000` | **Campaign F1:** `0.3077`

*Note:* Weight variations alone do not change event membership when `min_campaign_risk=35.0` because all 11 candidate clusters score above `35.0`.

## 2. 10-Seed Robustness (`data/exports/ROBUSTNESS_RESULTS.csv`)
Across 10 independent random seeds (`42, 7, 21, 99, 101, 123, 256, 512, 777, 999`):
- **Event-Level F1:** Mean **`0.2139`**, Std **`0.0024`** (range `0.2103` – `0.2185`)
- **Event-Level Recall:** **`1.0000`** across all 10 seeds
- **Campaign-Level Recall:** **`1.0000`** on 9/10 seeds (`0.5000` on `seed=101`)
- **Campaign-Level F1:** `0.1818` – `0.4444`
