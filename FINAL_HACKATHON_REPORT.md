# GhostTrace — Final Hackathon Report

## 1. Executive Summary
**GhostTrace** is a Python-first AI-powered cyber threat intelligence platform that correlates isolated security events into an explainable **NetworkX Knowledge Graph**, detects anomalies using **Isolation Forest** and configurable **YAML rules**, discovers suspicious communities via **Louvain**, scores candidate campaigns transparently, and generates evidence-grounded investigation reports **without requiring any paid API key**.

## 2. Verified Performance (10 Independent Seeds, 10,000 Events)
- **Event-Level:** Precision `0.1198 ± 0.0015` | Recall `1.0000 ± 0.0000` | F1 `0.2139 ± 0.0024`
- **Campaign-Level:** Precision `0.2033 ± 0.0457` | Recall `0.9500 ± 0.1581` | F1 `0.3338 ± 0.0683`

## 3. External Generalization (`seed=2026`)
| Scenario | Events | GT Campaigns | Pred Campaigns | Event Prec | Event Rec | Event F1 | Camp Rec |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Small_1Camp_HighNoise` | 5,000 | 1 | 9 | `0.0544` | `0.6933` | `0.1009` | `1.00` |
| `Multi_4Camps_10k` | 10,000 | 4 | 13 | `0.1824` | `1.0000` | `0.3085` | `0.75` |
| `Large_15k_LowSignal` | 15,000 | 2 | 23 | `0.0914` | `1.0000` | `0.1675` | `1.00` |

*All results are from simulated synthetic telemetry and are not claims of real-world operational detection performance.*
