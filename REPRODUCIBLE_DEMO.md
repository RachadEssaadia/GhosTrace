# GhostTrace — Reproducible Demo & Installation

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts/generate_dataset.py
python scripts/initialize_database.py
pytest -v
streamlit run app.py
```

Once Streamlit opens, click **⚡ Load Demo & Run Pipeline** in the sidebar to run the full 10,000-event pipeline end-to-end.
