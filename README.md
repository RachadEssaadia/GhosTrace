# 🛡️ GhostTrace — AI-Powered Cyber Threat Intelligence Platform

GhostTrace transforms isolated, seemingly unrelated cybersecurity events into an explainable **Knowledge Graph**, correlates suspicious communities and temporal bursts, scores candidate attack campaigns transparently, and generates evidence-grounded investigation reports.

## Architecture

```mermaid
flowchart LR
    A[Synthetic Generator / CSV-JSON Upload] --> B[Preprocessing & Validation]
    B --> C[SQLite Database]
    B --> D[Entity & Relationship Extraction]
    D --> E[NetworkX Knowledge Graph]
    B --> F[Rule-Based Detection]
    B --> G[Isolation Forest ML]
    E --> H[Louvain Community Detection]
    B --> I[Temporal Burst Analysis]
    F & G & H & I --> J[Campaign Correlation & Risk Scoring]
    J --> K[AI Investigation Agent]
    K --> L[Streamlit 8-Page Dashboard & PDF/JSON/CSV Exports]
```

## Installation (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Quick Start & Demo

1. Generate the 10,000-event synthetic dataset:
   ```powershell
   python scripts/generate_dataset.py
   ```
2. Initialize SQLite:
   ```powershell
   python scripts/initialize_database.py
   ```
3. Launch the Streamlit dashboard:
   ```powershell
   streamlit run app.py
   ```
4. Click **⚡ Load Demo & Run Pipeline** in the sidebar to run the full end-to-end analysis in one click.

## Running Tests

```powershell
pytest -v
```

## Limitations & Responsible Use
- All malicious activity in the synthetic dataset is simulated and does not interact with real systems.
- Campaign risk weights (`0.40 * Graph + 0.35 * Anomaly + 0.25 * Temporal`) are heuristic starting points, not scientifically calibrated constants.
- The AI Investigation Agent never fabricates IPs, domains, or attacker attribution, and works 100% deterministically without an LLM API key.
