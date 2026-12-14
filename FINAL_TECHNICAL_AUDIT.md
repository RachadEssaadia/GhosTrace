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
