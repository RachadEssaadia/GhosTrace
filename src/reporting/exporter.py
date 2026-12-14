"""Report export utilities (PDF, JSON, CSV)."""

import json
from pathlib import Path
from typing import Any, Dict, List
import pandas as pd
from fpdf import FPDF, XPos, YPos

from config.settings import settings


def export_investigation_pdf(campaign_id: str, report_markdown: str) -> Path:
    """Export an investigation report to PDF in data/exports/."""
    settings.ensure_directories()
    out_path = settings.exports_dir / f"{campaign_id}_investigation.pdf"

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, f"GhostTrace Investigation Report - {campaign_id}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    pdf.set_font("Helvetica", "", 10)
    for line in report_markdown.splitlines():
        clean = line.replace("#", "").replace("**", "").strip()
        # Encode safely for core PDF fonts
        safe_line = clean.encode("latin-1", "replace").decode("latin-1")
        if safe_line:
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(pdf.epw, 6, safe_line, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        else:
            pdf.ln(3)

    pdf.output(str(out_path))
    return out_path


def export_campaigns_json(campaigns: List[Dict[str, Any]]) -> Path:
    """Export campaigns list to JSON."""
    settings.ensure_directories()
    out_path = settings.exports_dir / "campaigns_report.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(campaigns, f, indent=2, default=str)
    return out_path


def export_alerts_csv(alerts: List[Dict[str, Any]]) -> Path:
    """Export alerts list to CSV."""
    settings.ensure_directories()
    out_path = settings.exports_dir / "alerts_export.csv"
    pd.DataFrame(alerts).to_csv(out_path, index=False)
    return out_path
