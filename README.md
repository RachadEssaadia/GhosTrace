# 👻 GhostTrace

**AI-powered Cyber Threat Intelligence: discover hidden attack campaigns and see the evidence.**
GenHacks 2026 · Track: AI, Agentic Systems, Cybersecurity, and Dev Tools

![Command Center](docs/screenshots/01_command_center.png)

## Workflow
**① Generate data → ② Inspect the hidden attacks → ③ Run detection → ④ Investigate → ⑤ Evidence & report**

| | |
|---|---|
| ![](docs/screenshots/02b_attack_scenarios.png) | ![](docs/screenshots/04b_threat_graph_selected.png) |
| ![](docs/screenshots/06_evidence.png) | ![](docs/screenshots/08_model_lab.png) |

## Quick start
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py        # click "Load demo & run detection"
pytest                      # 44 tests, uses a temp database
```
Optional LLM rewrite: copy `.env.example` to `.env` and set `OPENAI_API_KEY`. Everything works without it.

## What's inside
9 pages: Command Center · Data & Pipeline · Event Explorer · Threat Graph (Cytoscape.js) · Campaign Discovery · Evidence & Explainability · AI Investigator · Model Laboratory · Reports & Export. Python 96%.

## Read this first: honesty
All data is **synthetic**. On the test seed, graph correlation has recall 1.0 but precision 0.12, and its risk score ranks false positives above real campaigns. The evidence layer helps separate them on this benchmark, but that does not prove real-world accuracy. See `FINAL_PRODUCT_AUDIT.md` and `KNOWN_LIMITATIONS.md`.

Docs: `GUIDE_PROJET_FR.md` (français) · `GENHACKS_SUBMISSION.md` · `UPDATED_ARCHITECTURE.md` · `UI_TEST_REPORT.md` · `FINAL_PRODUCT_AUDIT.md`
