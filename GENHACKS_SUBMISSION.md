# GhostTrace · GenHacks 2026 submission

**Track:** AI, Agentic Systems, Cybersecurity, and Dev Tools

## Project page text
**One line.** GhostTrace finds attack campaigns hidden inside events that each look harmless, and shows the evidence (and the innocent explanations) behind every finding.

**Problem.** Security tools judge events one at a time. A phishing email, a DNS lookup and a failed login can each look normal while together forming one operation. Analysts also drown in false alarms and rarely see *why* something was flagged.

**What it does.** GhostTrace is an investigation workflow, not just a dashboard:
1. Generates reproducible synthetic enterprise telemetry with hidden multi-phase attacks and decoy anomalies.
2. Detects with rules, Isolation Forest, a NetworkX knowledge graph, community detection and temporal burst analysis.
3. Groups events into **candidate campaigns** (never "confirmed" until an analyst decides).
4. Explains each candidate: score breakdown, shared entities, rarity, temporal proximity, **benign explanations tested against the data**, confirmed facts vs hypotheses.
5. Produces an evidence-grounded report (Markdown/PDF). The assistant is a deterministic engine; an optional LLM may only rewrite text and is rejected if it adds any IP or domain not in the evidence.

**Innovation (honestly stated).** Graphs, anomaly detection and CTI are not new. The contribution is their integration into one workflow plus label-free evidence triage. On our synthetic benchmark the correlator's own risk score ranks false-positive clusters above real ones (AUROC 0.34), while the evidence layer separates them (AUROC 1.00, 95 campaigns, 10 seeds). We flag that this reflects how the generator builds benign traffic and is not a production claim.

**How we built it.** Python 3.11+ (96% of the code): SQLAlchemy/SQLite, pandas, scikit-learn, NetworkX, python-louvain, Streamlit, Plotly, fpdf2. Interactive graph: Cytoscape.js as a small bidirectional Streamlit component (click a node in the browser, Python updates the inspector).

**Challenges.** Reproducibility (two experiment harnesses disagreed slightly; the lab now reproduces all recorded rows exactly), a CSV-injection bug caught by tests, and keeping every claim traceable.

**What we learned.** Precision is hard: graph correlation reaches recall 1.0 but precision 0.12 on the test seed. Explaining *why* matters more than the score.

**Limitations.** Synthetic data only; heuristic uncalibrated weights; the correlator misses a single-campaign high-noise scenario (recall 0.0); evidence signals were designed after inspecting seed 42.

## Demo video script (≤ 3:00)
| Time | Show | Say |
|---|---|---|
| 0:00 | Command Center | "Every event here looks normal. Somewhere, two attackers are hiding." |
| 0:15 | Data & Pipeline ① | "We generate 10,000 events with 2 hidden campaigns." |
| 0:35 | ② Attack scenarios | "This is the ground truth: 5 phases, 4 victims, one domain, two C2 servers. The detector never sees it." |
| 0:55 | ③ Run detection | "Run detection: rules, Isolation Forest, graph, time." Progress bar. |
| 1:15 | Command Center | "563 alerts and anomalies, 11 candidate campaigns." |
| 1:30 | Threat Graph | Search `185.220`, click node: "Real relationships, explained in plain language." |
| 1:55 | Campaign Discovery | "Highest risk score: CAMP-007." |
| 2:05 | Evidence | "Evidence says 5 of 7 benign explanations hold: all shared infrastructure is used by almost every user. Likely false positive." |
| 2:25 | CAMP-011 evidence | "Here the infrastructure is rare: 4 users, 0 of 7 benign checks. Hypothesis: High." |
| 2:40 | AI Investigator → PDF | "Evidence-grounded report; the assistant cannot invent indicators." |
| 2:52 | Model Lab | "We show our weak spots too: precision 0.12. Synthetic data, not production." |

## Submission checklist
Project page · demo video ≤3 min (YouTube/Vimeo, embedding on) · public GitHub link · track chosen · all members added · submit before Dec 26, 2026 5:00 PM ET.

Screenshots of the real app are in `docs/screenshots/`.
