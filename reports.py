"""
reports.py

Report generation for the Password Security Engine.

Reports NEVER contain the plaintext password -- only the metadata
produced by analysis, generation, improvement, or policy checks.
Supports JSON (via the standard library `json` module) and PDF
(via `reportlab`).
"""

from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

from reportlab.lib.pagesizes import LETTER
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas

from utils import validate_directory_path

ENGINE_NAME = "Password Security Engine"
PRODUCT_NAME = "CyberCore"


def build_report_data(
    analysis: Any,
    policy_result: Optional[Any] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Assemble a plain-dict report payload from an AnalysisResult (and
    optionally a PolicyCheckResult), suitable for JSON or PDF export.

    Never accepts or includes the raw password -- callers must not
    pass it in `extra`.
    """
    data: Dict[str, Any] = {
        "product": PRODUCT_NAME,
        "engine": ENGINE_NAME,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "analysis": _to_plain_dict(analysis),
    }

    if policy_result is not None:
        data["policy_result"] = _to_plain_dict(policy_result)

    if extra:
        # Defensive filter: never let a plaintext password field slip
        # into a report, even if a caller passes one by mistake.
        safe_extra = {k: v for k, v in extra.items() if "password" not in k.lower()}
        data["extra"] = safe_extra

    return data


def _to_plain_dict(obj: Any) -> Any:
    """Convert a dataclass (possibly nested) into a plain dict/list structure."""
    if is_dataclass(obj):
        return {k: _to_plain_dict(v) for k, v in asdict(obj).items()}
    if isinstance(obj, list):
        return [_to_plain_dict(item) for item in obj]
    if isinstance(obj, tuple):
        return [_to_plain_dict(item) for item in obj]
    return obj


def generate_filename(extension: str) -> str:
    """Generate a timestamped report filename, e.g. Password_Security_Report_2026-09-26_13-25-30.pdf"""
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    return f"Password_Security_Report_{timestamp}.{extension}"


def save_json_report(report_data: Dict[str, Any], directory: str) -> Path:
    """
    Save `report_data` as a JSON file in `directory`.

    Raises:
        ValueError: if the directory path is invalid.
        OSError: if the file cannot be written.
    """
    target_dir = validate_directory_path(directory)
    file_path = target_dir / generate_filename("json")

    try:
        with open(file_path, "w", encoding="utf-8") as handle:
            json.dump(report_data, handle, indent=2)
    except OSError as exc:
        raise OSError(f"Failed to write JSON report: {exc}") from exc

    return file_path


def save_pdf_report(report_data: Dict[str, Any], directory: str) -> Path:
    """
    Save `report_data` as a formatted PDF file in `directory`.

    Raises:
        ValueError: if the directory path is invalid.
        OSError: if the file cannot be written.
    """
    target_dir = validate_directory_path(directory)
    file_path = target_dir / generate_filename("pdf")

    try:
        _render_pdf(report_data, file_path)
    except OSError as exc:
        raise OSError(f"Failed to write PDF report: {exc}") from exc

    return file_path


def _render_pdf(report_data: Dict[str, Any], file_path: Path) -> None:
    """Render `report_data` to a simple, readable PDF layout."""
    page_width, page_height = LETTER
    margin = 0.75 * inch
    line_height = 16

    pdf = canvas.Canvas(str(file_path), pagesize=LETTER)
    y = page_height - margin

    def write_line(text: str, font: str = "Helvetica", size: int = 11, gap: int = line_height) -> None:
        nonlocal y
        if y < margin:
            pdf.showPage()
            y = page_height - margin
        pdf.setFont(font, size)
        pdf.drawString(margin, y, text)
        y -= gap

    write_line("=" * 40, "Courier", 10)
    write_line(report_data.get("product", PRODUCT_NAME), "Helvetica-Bold", 16)
    write_line("Password Security Assessment", "Helvetica-Bold", 13)
    write_line("=" * 40, "Courier", 10)
    write_line("")

    write_line(f"Engine: {report_data.get('engine', ENGINE_NAME)}")
    write_line(f"Date: {report_data.get('generated_at', '')}")
    write_line("")

    analysis = report_data.get("analysis", {})
    if analysis:
        write_line(f"Overall Score: {analysis.get('score', 'N/A')}/100", "Helvetica-Bold", 12)
        write_line(f"Classification: {analysis.get('classification', 'N/A')}", "Helvetica-Bold", 12)
        write_line("")
        write_line(f"Password Length: {analysis.get('length', 'N/A')}")
        write_line("Character Analysis:")
        write_line(f"  Uppercase: {'Yes' if analysis.get('has_uppercase') else 'No'}")
        write_line(f"  Lowercase: {'Yes' if analysis.get('has_lowercase') else 'No'}")
        write_line(f"  Numbers: {'Yes' if analysis.get('has_digit') else 'No'}")
        write_line(f"  Special Characters: {'Yes' if analysis.get('has_special') else 'No'}")
        write_line(f"Estimated Entropy: {analysis.get('entropy_bits', 'N/A')} bits")
        write_line("")

        findings = analysis.get("findings", [])
        if findings:
            write_line("Findings:", "Helvetica-Bold", 12)
            for item in findings:
                write_line(f"  - {item}")
            write_line("")

        recommendations = analysis.get("recommendations", [])
        if recommendations:
            write_line("Recommendations:", "Helvetica-Bold", 12)
            for item in recommendations:
                write_line(f"  - {item}")
            write_line("")

    policy_result = report_data.get("policy_result")
    if policy_result:
        write_line("Password Policy Result:", "Helvetica-Bold", 12)
        for label, passed in policy_result.get("checks", []):
            write_line(f"  {label}: {'PASS' if passed else 'FAIL'}")
        write_line(f"  Status: {'PASS' if policy_result.get('passed') else 'FAIL'}", "Helvetica-Bold", 11)
        for item in policy_result.get("recommendations", []):
            write_line(f"  - {item}")

    pdf.save()
