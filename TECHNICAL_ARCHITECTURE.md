# GhostTrace — Technical Architecture

- **Language & UI:** Python 3.11+, Streamlit (9-page dark cybersecurity dashboard), Plotly, PyVis.
- **Data & Storage:** Pandas, Pydantic, SQLite + SQLAlchemy (`database/models.py`, `database/db.py`, `database/repositories.py`).
- **Graph & ML:** NetworkX, `python-louvain`, Scikit-learn (`IsolationForest`, `StandardScaler`), Joblib.
- **AI Investigation & Reporting:** Deterministic evidence-grounded engine (`src/ai_agent/investigator.py`) with optional OpenAI-compatible LLM refinement, plus `fpdf2` PDF, JSON, and CSV exports.
