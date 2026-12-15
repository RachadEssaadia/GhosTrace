# Final product audit

## What was done
Original scientific modules were preserved. The UI was rebuilt (9 pages, design system, Cytoscape graph), plus run history, snapshots, safe uploads, an evidence engine, a six-model lab and 37 new tests. The earlier PyVis-based redesign you sent in `GhostTrace_1.rar` changed only `app.py`, `theme.py` and `ui.py`; this version replaces those three and keeps your `render_soc_header` helper as an alias.

## Honest scientific findings (all from executed code, synthetic data)
**Test split (seed 42), target = coordinated-campaign events**
| Model | Precision | Recall | F1 | FP | FN |
|---|---|---|---|---|---|
| Rule-based | 0.175 | 0.022 | 0.039 | 52 | 489 |
| Isolation Forest | 0.218 | 0.216 | 0.217 | 387 | 392 |
| Original graph | 0.050 | 1.000 | 0.095 | 9,500 | 0 |
| Improved graph | 0.121 | 1.000 | 0.215 | 3,646 | 0 |
| Graph + anomaly | 0.121 | 1.000 | 0.215 | 3,646 | 0 |
| Graph + anomaly + temporal (min risk 45) | 0.064 | 0.500 | 0.114 | 3,633 | 250 |

- Against **any** malicious event, Isolation Forest is best (P 0.79, R 0.49, F1 0.60).
- Graph correlation catches every campaign event but buries it in ~3,600 benign ones: **precision ≈ 0.12**, 11 candidates for 2 real campaigns.
- 10-seed robustness (includes seeds 42 and 101, so not fully independent): event precision 0.120 ± 0.001, recall 1.0, campaign precision 0.20 ± 0.05.
- **Ablation rows are identical**: weights change ranking, not membership.
- **Generalization seed 2026:** 1-campaign high-noise scenario → **recall 0.0** (failure); 4 campaigns → campaign recall 0.75; 15k low-signal → recall 1.0, precision 0.05.
- **Risk-score ranking is worse than chance** (AUROC 0.34); the highest-risk clusters in the demo are false positives.
- **Evidence triage** AUROC 1.00 (95 campaigns, 10 seeds). Caveats: designed after inspecting seed 42; the generator makes benign services broadly used, so this likely overstates real performance.

## Reproducibility
The lab reproduces all 8 recorded `experiment_results.csv` rows exactly (tested). `FINAL_HACKATHON_REPORT.md` generalization table had no script; `run_generalization()` now exists, with re-implemented parameters, so numbers may differ from that table. Two experiment harnesses differ slightly in risk propagation (documented in `model_lab.py`).

## Known limitations / recommended next steps
1. Synthetic data only. No production-accuracy claim.
2. Correlator sweeps every event touching suspicious infrastructure; use user-breadth filtering inside the correlator (not done, to preserve the recorded methodology).
3. Breadth rule weak for very small organisations (everyone contacts everything).
4. Weights are heuristic. No calibration.
5. Analyst dispositions are lost when a new run replaces the dataset (snapshots keep them).
6. `lib/` (PyVis artefacts) is unused now; kept, marked vendored.
