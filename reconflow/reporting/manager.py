"""Unified report generation orchestrator for JSON, CSV, TXT, HTML, and Nmap XML."""

from __future__ import annotations

from pathlib import Path

from reconflow.core.exceptions import ValidationError
from reconflow.database.repository import ReconRepository
from reconflow.reporting.aggregator import build_report_context
from reconflow.reporting.csv_report import preserve_nmap_xml, write_csv_reports
from reconflow.reporting.html_report import write_html_report
from reconflow.reporting.json_report import write_json_report, write_txt_report

SUPPORTED_REPORT_FORMATS = frozenset({"all", "json", "csv", "txt", "html"})


def generate_session_reports(
    repository: ReconRepository,
    session_id: str,
    *,
    output_dir: Path,
    fmt: str = "all",
    baseline_session_id: str | None = None,
) -> dict[str, list[Path]]:
    """Generate requested report artifacts for a persisted ScanSession."""
    fmt_low = fmt.strip().lower()
    if fmt_low not in SUPPORTED_REPORT_FORMATS:
        raise ValidationError(
            f"Unsupported report format {fmt!r}. Choose one of {sorted(SUPPORTED_REPORT_FORMATS)}."
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    context = build_report_context(
        repository,
        session_id,
        report_dir=output_dir,
        baseline_session_id=baseline_session_id,
    )

    generated: dict[str, list[Path]] = {}
    if fmt_low in {"all", "json"}:
        generated["json"] = [write_json_report(context, output_dir)]
    if fmt_low in {"all", "txt"}:
        generated["txt"] = [write_txt_report(context, output_dir)]
    if fmt_low in {"all", "csv"}:
        generated["csv"] = write_csv_reports(context, output_dir)
    if fmt_low in {"all", "html"}:
        generated["html"] = [write_html_report(context, output_dir)]

    xml_copies = preserve_nmap_xml(context, output_dir)
    if xml_copies:
        generated["nmap_xml"] = xml_copies

    return generated

