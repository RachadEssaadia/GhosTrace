"""Report export utilities (PDF, JSON, CSV)."""

import json
import re
from pathlib import Path
from typing import Any, Dict, List
import pandas as pd
from fpdf import FPDF, XPos, YPos

from config.settings import settings


_LATIN1_MAP = {
    "→": "->", "←": "<-", "≥": ">=", "≤": "<=", "×": "x", "Σ": "sum", "–": "-", "—": "-", "·": "-",
    "•": "-", "✓": "yes", "✗": "no", "“": '"', "”": '"', "‘": "'", "’": "'", "…": "...", "≈": "~",
}


def _latin1(text: str) -> str:
    for k, v in _LATIN1_MAP.items():
        text = text.replace(k, v)
    return text.encode("latin-1", "replace").decode("latin-1")


def _strip_md(line: str) -> str:
    out = line.replace("**", "").replace("`", "")
    out = re.sub(r"(?<!\w)_([^_]+)_(?!\w)", r"\1", out)
    return out.strip()


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralise spreadsheet formula injection (CWE-1236): prefix risky leading characters with an apostrophe."""
    if isinstance(value, str) and value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        # leave plain negative numbers alone
        try:
            float(value)
            return value
        except ValueError:
            return "'" + value
    return value


def dataframe_to_csv_bytes(df: pd.DataFrame) -> bytes:
    """Serialise a DataFrame to CSV bytes with formula-injection protection."""
    safe = df.copy()
    for col in safe.columns:
        s_ = safe[col]
        # every non-numeric/bool/datetime column (object OR pandas "str" dtype) may hold attacker-controlled text
        if not (pd.api.types.is_numeric_dtype(s_) or pd.api.types.is_bool_dtype(s_) or pd.api.types.is_datetime64_any_dtype(s_)):
            safe[col] = s_.map(sanitize_csv_cell)
    return safe.to_csv(index=False).encode("utf-8")


def report_pdf_bytes(title: str, markdown: str, footer: str = "GhostTrace - synthetic data - candidate findings require analyst verification") -> bytes:
    """Render a markdown investigation report to a readable PDF (headings, bullets, tables, wrapping)."""
    from fpdf.enums import WrapMode

    class _Pdf(FPDF):
        def footer(self) -> None:  # noqa: D401
            self.set_y(-12)
            self.set_font("Helvetica", "I", 7)
            self.set_text_color(120, 130, 150)
            self.cell(0, 6, _latin1(footer) + f"   |   page {self.page_no()}", align="C")

    pdf = _Pdf()
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()
    pdf.set_fill_color(10, 22, 40)
    pdf.rect(0, 0, 210, 22, style="F")
    pdf.set_xy(10, 7)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(0, 8, _latin1(title))
    pdf.set_y(28)
    pdf.set_text_color(25, 30, 45)

    def para(text: str, size: float = 9.5, style: str = "", font: str = "Helvetica", indent: float = 0.0, h: float = 5.2) -> None:
        pdf.set_font(font, style, size)
        pdf.set_x(pdf.l_margin + indent)
        # wrap on words; only break tokens that are longer than a line (hashes, URLs) so rendering never fails
        safe = re.sub(r"(\S{60})(?=\S)", r"\1 ", _latin1(text))
        pdf.multi_cell(pdf.epw - indent, h, safe, new_x=XPos.LMARGIN, new_y=YPos.NEXT, wrapmode=WrapMode.WORD)

    for raw in markdown.splitlines():
        line = raw.rstrip()
        if not line.strip():
            pdf.ln(2)
        elif line.startswith("# "):
            continue  # title already in header band
        elif line.startswith("## "):
            pdf.ln(2)
            pdf.set_text_color(0, 90, 140)
            para(_strip_md(line[3:]), 12, "B", h=7)
            pdf.set_text_color(25, 30, 45)
        elif line.startswith(">"):
            pdf.set_text_color(90, 100, 120)
            para(_strip_md(line.lstrip("> ")), 8.5, "I")
            pdf.set_text_color(25, 30, 45)
        elif line.lstrip().startswith("|"):
            if set(line.replace("|", "").strip()) <= set("-: "):
                continue
            cells = [c.strip() for c in _strip_md(line).strip("|").split("|")]
            para("  |  ".join(cells), 8, "", "Courier", h=4.6)
        elif re.match(r"^\s*[-*] ", line):
            indent = 4.0 + 4.0 * ((len(line) - len(line.lstrip())) // 2)
            para("- " + _strip_md(line.lstrip()[2:]), indent=indent)
        elif re.match(r"^\s*\d+\. ", line):
            para(_strip_md(line.strip()), indent=4.0)
        else:
            para(_strip_md(line))
    return bytes(pdf.output())


def export_investigation_pdf(campaign_id: str, report_markdown: str) -> Path:
    """Export an investigation report to PDF in data/exports/."""
    settings.ensure_directories()
    out_path = settings.exports_dir / f"{campaign_id}_investigation.pdf"
    out_path.write_bytes(report_pdf_bytes(f"GhostTrace Investigation Report - {campaign_id}", report_markdown))
    return out_path


def evidence_tables(evidence: Dict[str, Any]) -> Dict[str, pd.DataFrame]:
    """Flatten a structured evidence package to analyst-friendly tables (one per evidence type)."""
    return {
        "score_breakdown": pd.DataFrame(evidence["score_breakdown"]["components"]),
        "shared_entities": pd.DataFrame(evidence["shared_entities"]),
        "entities": pd.DataFrame(evidence["entities"]),
        "relationships": pd.DataFrame(evidence["relationships"]),
        "benign_checks": pd.DataFrame(evidence["benign_checks"]),
        "confirmed_facts": pd.DataFrame(
            [{"statement": f["statement"], "evidence_ids": ", ".join(f["evidence"])} for f in evidence["confirmed_facts"]]
        ),
        "hypotheses": pd.DataFrame(
            [{**{k: h[k] for k in ("hypothesis", "confidence", "to_verify")}, "signals": "; ".join(h["supporting_signals"])} for h in evidence["hypotheses"]]
        ),
    }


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
    out_path.write_bytes(dataframe_to_csv_bytes(pd.DataFrame(alerts)))
    return out_path
