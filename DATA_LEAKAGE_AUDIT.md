# GhostTrace — Data Leakage & Evaluation Integrity Audit

1. **Ground-Truth Label Isolation:** `ground_truth_label` and `ground_truth_campaign` are strictly excluded from `FEATURE_COLUMNS` in `src/detection_engine/anomaly.py`, from `src/detection_engine/rules.py`, from `src/graph_engine/knowledge_graph.py`, and from `src/campaign_engine/correlator.py`. They are used **only** in `src/evaluation/evaluator.py`.
2. **Validation / Test Separation:** Thresholds (`min_campaign_risk=35.0`, `1.5%` rarity) were calibrated on `seed=101` (validation) and evaluated on `seed=42` (test) plus 10 independent seeds.
3. **Temporal & Future Leakage:** Isolation Forest computes per-user aggregate counts over the batch; in a streaming production deployment, these should be computed over a causal sliding window.
