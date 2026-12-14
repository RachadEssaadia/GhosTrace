# GhostTrace — Known Limitations

1. **Synthetic Telemetry Only:** All campaigns and normal traffic are simulated; real-world SOC deployment requires validation on operational logs.
2. **Event-Level Precision (`0.1198`):** Community-to-event expansion still includes some benign events sharing external infrastructure with anomalous events.
3. **Campaign Fragmentation:** Louvain community detection produces ~`9.5` candidate clusters for `2` ground-truth campaigns.
4. **Batch Feature Aggregation:** Isolation Forest computes per-user counts over the full batch; streaming production use requires causal sliding windows.
