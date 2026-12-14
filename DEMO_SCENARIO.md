# GhostTrace — Hackathon Demonstration Scenario

1. **Launch:** Activate `.venv` and run `streamlit run app.py`.
2. **One-Click Demo:** Click **⚡ Load Demo & Run Pipeline** in the sidebar (generates 10,000 events, preprocesses, builds NetworkX graph, runs Isolation Forest & rules, correlates campaigns, and persists to SQLite).
3. **Executive Dashboard (Page 1):** Show total events (`10,000`), entities (`805`), relationships (`6,361`), ML anomalies (`495`), and campaigns.
4. **Threat Intelligence Graph (Page 4):** Filter by risk score and explore connected entities interactively.
5. **Campaign Investigation (Page 6):** Select `CAMP-001` to inspect its graph subnetwork, score breakdown, and alternative benign explanations.
6. **AI Investigation Assistant (Page 7):** Generate a deterministic evidence-grounded report and ask follow-up questions.
7. **Reports & Evaluation (Page 8 & Page 9):** Download PDF/JSON/CSV exports and show the calibration comparison.
