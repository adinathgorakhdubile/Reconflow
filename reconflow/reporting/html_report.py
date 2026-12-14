"""Jinja2 HTML dashboard generator with strict auto-escaping."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from reconflow.core.config_loader import resolve_safe_path

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def write_html_report(context: dict[str, Any], output_dir: Path) -> Path:
    """Render the self-contained HTML dashboard to report.html with autoescape enabled."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(enabled_extensions=("html", "j2", "xml"), default=True),
    )
    template = env.get_template("dashboard.html.j2")
    rendered = template.render(**context)

    out_path = resolve_safe_path(output_dir, "report.html")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
    return out_path

