"""CSV export generators and original Nmap XML preservation for reports."""

from __future__ import annotations

import csv
import shutil
from pathlib import Path
from typing import Any

from reconflow.core.config_loader import resolve_safe_path


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralize leading spreadsheet formula triggers in string CSV fields."""
    if value is None:
        return ""
    if isinstance(value, (bool, int, float)):
        return value
    text = value if isinstance(value, str) else str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES) or text.lstrip(" ").startswith(_CSV_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def _write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: sanitize_csv_cell(row.get(k, "")) for k in fieldnames})
    return path


def write_csv_reports(context: dict[str, Any], output_dir: Path) -> list[Path]:
    """Generate structured CSV exports for subdomains, DNS, HTTP endpoints, and Nmap ports."""
    generated: list[Path] = []

    sub_rows = [
        {
            "hostname": s["hostname"],
            "root_domain": s["root_domain"],
            "discovery_sources": ",".join(s.get("discovery_sources", [])),
            "scope_status": s["scope_status"],
            "allowed": s["allowed"],
        }
        for s in context["subdomains"]
    ]
    generated.append(
        _write_csv(
            resolve_safe_path(output_dir, "subdomains.csv"),
            ["hostname", "root_domain", "discovery_sources", "scope_status", "allowed"],
            sub_rows,
        )
    )

    dns_rows = [
        {
            "hostname": d["hostname"],
            "resolution_status": d["resolution_status"],
            "record_type": d["record_type"],
            "record_value": d["record_value"],
            "ttl": d.get("ttl"),
            "wildcard_status": d.get("wildcard_status"),
            "is_external_cname": d.get("is_external_cname"),
            "third_party_provider": d.get("third_party_provider") or "",
            "dangling_indicator": d.get("dangling_indicator"),
            "classification": d.get("classification"),
        }
        for d in context["dns_records"]
    ]
    generated.append(
        _write_csv(
            resolve_safe_path(output_dir, "dns_records.csv"),
            [
                "hostname",
                "resolution_status",
                "record_type",
                "record_value",
                "ttl",
                "wildcard_status",
                "is_external_cname",
                "third_party_provider",
                "dangling_indicator",
                "classification",
            ],
            dns_rows,
        )
    )

    http_rows = [
        {
            "url": h["url"],
            "hostname": h["hostname"],
            "http_status": h.get("http_status") or "",
            "http_available": h["http_available"],
            "dns_exists": h.get("dns_exists") if h.get("dns_exists") is not None else "",
            "title": h.get("title") or "",
            "web_server": h.get("web_server") or "",
            "content_type": h.get("content_type") or "",
            "final_url": h.get("final_url") or "",
            "classification": h["classification"],
            "first_seen": h["first_seen"],
            "last_seen": h["last_seen"],
            "error": h.get("error") or "",
        }
        for h in context["http_endpoints"]
    ]
    generated.append(
        _write_csv(
            resolve_safe_path(output_dir, "http_endpoints.csv"),
            [
                "url",
                "hostname",
                "http_status",
                "http_available",
                "dns_exists",
                "title",
                "web_server",
                "content_type",
                "final_url",
                "classification",
                "first_seen",
                "last_seen",
                "error",
            ],
            http_rows,
        )
    )

    nmap_rows = [
        {
            "ip_address": n["ip_address"],
            "hostname": n.get("hostname") or "",
            "host_state": n["host_state"],
            "port": n.get("port") or "",
            "protocol": n.get("protocol") or "",
            "port_state": n.get("port_state") or "",
            "service_name": n.get("service_name") or "",
            "product": n.get("product") or "",
            "version": n.get("version") or "",
            "os_name": n.get("os_name") or "",
            "os_confident": n.get("os_confident") if n.get("os_confident") is not None else "",
        }
        for n in context["nmap_results"]
    ]
    generated.append(
        _write_csv(
            resolve_safe_path(output_dir, "network_ports.csv"),
            [
                "ip_address",
                "hostname",
                "host_state",
                "port",
                "protocol",
                "port_state",
                "service_name",
                "product",
                "version",
                "os_name",
                "os_confident",
            ],
            nmap_rows,
        )
    )
    return generated


def preserve_nmap_xml(context: dict[str, Any], output_dir: Path) -> list[Path]:
    """Copy original Nmap XML artifacts into the report directory if available."""
    copied: list[Path] = []
    for idx, src_str in enumerate(context.get("nmap_xml_sources", [])):
        src = Path(src_str)
        if not src.is_file():
            continue
        name = "nmap_scan.xml" if idx == 0 else f"nmap_scan_{idx + 1}.xml"
        dest = resolve_safe_path(output_dir, name)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        copied.append(dest)
    return copied

