"""Aggregates session data, distributions, and diffs for all report formats."""

from __future__ import annotations

import os
from collections import Counter
from pathlib import Path
from typing import Any

from reconflow.database.history import AssetChangeDetector, SessionDiff
from reconflow.database.repository import ReconRepository


def _compute_relative_screenshot_href(
    screenshot_path: str | None,
    report_dir: Path,
) -> str | None:
    if not screenshot_path:
        return None
    src = Path(screenshot_path)
    if not src.exists():
        return None
    try:
        return os.path.relpath(src.resolve(), report_dir.resolve())
    except ValueError:
        return src.name


def build_report_context(
    repository: ReconRepository,
    session_id: str,
    *,
    report_dir: Path,
    baseline_session_id: str | None = None,
) -> dict[str, Any]:
    """Assemble structured report context distinguishing verified observations from indicators."""
    snapshot = repository.get_session_snapshot(session_id)
    session_info = snapshot["session"]
    program_name = session_info["program"]
    target_domain = session_info["target_domain"]

    # Determine baseline session for change comparison if not explicitly given
    if baseline_session_id is None:
        all_sessions = repository.list_sessions(program_name=program_name, limit=50)
        matching = [
            s
            for s in all_sessions
            if s["target_domain"] == target_domain and s["session_id"] != session_id
        ]
        # Find the most recent session started strictly before or after index of current
        current_started = session_info["started_at"]
        older = [s for s in matching if s["started_at"] < current_started]
        if older:
            baseline_session_id = older[0]["session_id"]

    diff: SessionDiff | None = None
    if baseline_session_id:
        detector = AssetChangeDetector(repository)
        diff = detector.compare_sessions(baseline_session_id, session_id, persist=False)

    subdomains = snapshot["subdomains"]
    dns_records = snapshot["dns_records"]
    http_endpoints = snapshot["http_endpoints"]
    technologies = snapshot["technologies"]
    screenshots = snapshot["screenshots"]
    nmap_results = snapshot["nmap_results"]
    errors = snapshot["errors"]

    # Verified observations vs unverified indicators
    live_hosts = [e for e in http_endpoints if e["http_available"]]
    unreachable_http = [e for e in http_endpoints if not e["http_available"]]

    third_party_deps: list[dict[str, Any]] = []
    seen_tp: set[tuple[str, str | None]] = set()
    dangling_by_host: dict[str, dict[str, Any]] = {}
    wildcard_indicators: list[dict[str, Any]] = []
    seen_wc: set[str] = set()

    for rec in dns_records:
        if rec["is_external_cname"] or rec["third_party_provider"]:
            tp_key = (rec["hostname"], rec["third_party_provider"])
            if tp_key not in seen_tp:
                seen_tp.add(tp_key)
                third_party_deps.append(
                    {
                        "hostname": rec["hostname"],
                        "provider": rec["third_party_provider"] or "External CNAME",
                        "record_value": rec["record_value"],
                        "dangling_indicator": rec["dangling_indicator"],
                    }
                )
        if rec["dangling_indicator"]:
            host = rec["hostname"]
            existing = dangling_by_host.get(host)
            if existing is None or rec["record_type"] == "CNAME":
                dangling_by_host[host] = {
                    "hostname": host,
                    "provider": rec["third_party_provider"] or "External",
                    "target": rec["record_value"],
                    "note": "Unverified dangling DNS indicator (CNAME without A/AAAA); manual verification required.",
                }
        if rec["wildcard_status"] in {"wildcard_suspected", "wildcard_uncertain"}:
            if rec["hostname"] not in seen_wc:
                seen_wc.add(rec["hostname"])
                wildcard_indicators.append(
                    {
                        "hostname": rec["hostname"],
                        "wildcard_status": rec["wildcard_status"],
                        "classification": rec["classification"],
                    }
                )

    dangling_indicators = list(dangling_by_host.values())

    # HTTP status distribution
    status_counter: Counter[str] = Counter()
    for ep in http_endpoints:
        if not ep["http_available"] or ep["http_status"] is None:
            status_counter["unreachable"] += 1
        else:
            status_counter[str(ep["http_status"])] += 1
    total_http = max(1, len(http_endpoints))
    http_status_dist = [
        {
            "label": label,
            "count": count,
            "percent": round((count / total_http) * 100.0, 1),
        }
        for label, count in sorted(status_counter.items())
    ]

    # Technology distribution
    tech_counter: Counter[tuple[str, str]] = Counter()
    for tech in technologies:
        tech_counter[(tech["name"], tech["category"])] += 1
    total_tech = max(1, len(technologies))
    tech_dist = [
        {
            "name": name,
            "category": cat,
            "count": count,
            "percent": round((count / total_tech) * 100.0, 1),
        }
        for (name, cat), count in tech_counter.most_common()
    ]

    # Enrich screenshots with safe relative hrefs
    gallery_items: list[dict[str, Any]] = []
    for sc in screenshots:
        item = dict(sc)
        item["relative_href"] = _compute_relative_screenshot_href(
            sc.get("screenshot_path"), report_dir
        )
        gallery_items.append(item)

    newly_discovered = (
        [c.model_dump() for c in diff.changes if c.change_type == "added"] if diff else []
    )
    removed_or_changed = (
        [c.model_dump() for c in diff.changes if c.change_type in {"removed", "changed"}]
        if diff
        else []
    )

    xml_sources = sorted({n["xml_path"] for n in nmap_results if n.get("xml_path")})

    scope_def = session_info.get("scope", {}).get("scope", {})

    summary = {
        "session_id": session_id,
        "program": program_name,
        "target_domain": target_domain,
        "profile": session_info["profile"],
        "status": session_info["status"],
        "started_at": session_info["started_at"],
        "completed_at": session_info["completed_at"],
        "baseline_session_id": baseline_session_id,
        "subdomains_total": len(subdomains),
        "subdomains_in_scope": sum(1 for s in subdomains if s["allowed"]),
        "subdomains_out_of_scope": sum(1 for s in subdomains if not s["allowed"]),
        "dns_records_total": len(dns_records),
        "live_http_count": len(live_hosts),
        "unreachable_http_count": len(unreachable_http),
        "technologies_total": len(technologies),
        "screenshots_captured": sum(
            1 for s in screenshots if s["capture_status"] == "captured"
        ),
        "third_party_count": len(third_party_deps),
        "nmap_ports_count": sum(1 for n in nmap_results if n.get("port") is not None),
        "nmap_open_ports_count": sum(
            1
            for n in nmap_results
            if n.get("port") is not None and n.get("port_state") == "open"
        ),
        "unverified_indicators_count": len(dangling_indicators) + len(wildcard_indicators),
        "added_changes_count": len(newly_discovered),
        "removed_or_changed_count": len(removed_or_changed),
        "errors_count": len(errors),
    }

    return {
        "summary": summary,
        "scope": scope_def,
        "subdomains": subdomains,
        "dns_records": dns_records,
        "live_hosts": live_hosts,
        "unreachable_http": unreachable_http,
        "http_endpoints": http_endpoints,
        "http_status_distribution": http_status_dist,
        "technologies": technologies,
        "technology_distribution": tech_dist,
        "screenshots": gallery_items,
        "third_party_dependencies": third_party_deps,
        "nmap_results": nmap_results,
        "nmap_xml_sources": xml_sources,
        "unverified_indicators": {
            "dangling_dns": dangling_indicators,
            "wildcard_associated": wildcard_indicators,
        },
        "newly_discovered_assets": newly_discovered,
        "removed_or_changed_assets": removed_or_changed,
        "errors": errors,
    }

