"""JSON and plain-text reconnaissance report generators."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from reconflow.core.config_loader import resolve_safe_path


def write_json_report(context: dict[str, Any], output_dir: Path) -> Path:
    """Write the complete structured assessment report to report.json."""
    out_path = resolve_safe_path(output_dir, "report.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(context, indent=2), encoding="utf-8")
    return out_path


def write_txt_report(context: dict[str, Any], output_dir: Path) -> Path:
    """Write a concise, auditable plain-text assessment summary to report.txt."""
    out_path = resolve_safe_path(output_dir, "report.txt")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    summary = context["summary"]
    lines: list[str] = [
        "=" * 72,
        f"RECONFLOW ASSESSMENT REPORT - {summary['program']}",
        "=" * 72,
        f"Session ID       : {summary['session_id']}",
        f"Target Domain    : {summary['target_domain']}",
        f"Profile / Status : {summary['profile']} / {summary['status']}",
        f"Started / Ended  : {summary['started_at']} -> {summary['completed_at'] or 'N/A'}",
        f"Baseline Session : {summary['baseline_session_id'] or 'None'}",
        "",
        "EXECUTIVE COUNTS (Observations vs Indicators)",
        "-" * 72,
        f"Subdomains (In-Scope / Out-of-Scope) : {summary['subdomains_in_scope']} / {summary['subdomains_out_of_scope']}",
        f"DNS Records Recorded                 : {summary['dns_records_total']}",
        f"Live HTTP Endpoints (Verified)       : {summary['live_http_count']}",
        f"HTTP Unreachable (DNS kept separate) : {summary['unreachable_http_count']}",
        f"Technology Observations              : {summary['technologies_total']}",
        f"Screenshots Captured                 : {summary['screenshots_captured']}",
        f"Third-Party Dependencies             : {summary['third_party_count']}",
        f"Network Ports (Open / Probed)        : {summary['nmap_open_ports_count']} / {summary['nmap_ports_count']}",
        f"Unverified Indicators (Review Only)  : {summary['unverified_indicators_count']}",
        f"Session Changes (Added / Changed)    : {summary['added_changes_count']} / {summary['removed_or_changed_count']}",
        f"Errors & Warnings                    : {summary['errors_count']}",
        "",
        "VERIFIED LIVE HTTP ENDPOINTS",
        "-" * 72,
    ]
    if context["live_hosts"]:
        for ep in context["live_hosts"]:
            lines.append(
                f"  [{ep['http_status']}] {ep['url']} | title={ep.get('title') or '-'} | server={ep.get('web_server') or '-'}"
            )
    else:
        lines.append("  None observed.")

    lines.extend(["", "UNVERIFIED INDICATORS (NOT CONFIRMED VULNERABILITIES)", "-" * 72])
    dangling = context["unverified_indicators"]["dangling_dns"]
    wildcards = context["unverified_indicators"]["wildcard_associated"]
    if not dangling and not wildcards:
        lines.append("  None.")
    for item in dangling:
        lines.append(
            f"  [DANGLING CNAME INDICATOR] {item['hostname']} -> {item['target']} ({item['provider']})"
        )
    for item in wildcards:
        lines.append(
            f"  [WILDCARD INDICATOR] {item['hostname']} ({item['wildcard_status']})"
        )

    lines.extend(["", "ERRORS & WARNINGS", "-" * 72])
    if context["errors"]:
        for err in context["errors"]:
            lines.append(f"  [{err['severity'].upper()}] {err['module_name']}: {err['message']}")
    else:
        lines.append("  None.")

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path

