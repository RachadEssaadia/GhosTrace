# GhostTrace — Final Ablation Analysis

Source: `data/exports/ABLATION_RESULTS.csv` (`seed=42`, 10,000 events).

| Configuration | Campaigns | Event Prec | Event Rec | Event F1 | FP | Camp Prec | Camp Rec | Camp F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Graph_Only` | 11 | `0.1206` | `1.0000` | `0.2152` | 3646 | `0.1818` | `1.0000` | `0.3077` |
| `Graph_Plus_Anomaly` | 11 | `0.1206` | `1.0000` | `0.2152` | 3646 | `0.1818` | `1.0000` | `0.3077` |
| `Graph_Plus_Temporal` | 11 | `0.1206` | `1.0000` | `0.2152` | 3646 | `0.1818` | `1.0000` | `0.3077` |
| `Graph_Plus_Entity_Intel` | 11 | `0.1206` | `1.0000` | `0.2152` | 3646 | `0.1818` | `1.0000` | `0.3077` |
| `Full_Combined_Model` | 11 | `0.1206` | `1.0000` | `0.2152` | 3646 | `0.1818` | `1.0000` | `0.3077` |

## Explanation of Identical Ablation Metrics
Changing the linear risk-score weights (`weight_graph`, `weight_anomaly`, `weight_temporal`) affects the **campaign risk score** (ranking), not **event membership**, because all 11 candidate clusters already exceed `min_campaign_risk=35.0`. Thus, the primary driver of the precision gain over the `0.0500` baseline is **structural entity/infrastructure filtering** (excluding internal IPs and common domains) rather than linear weight tuning.
