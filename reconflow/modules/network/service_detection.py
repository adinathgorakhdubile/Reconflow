"""Conservative service and version detection helpers for Nmap."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from reconflow.modules.network.models import NmapPortResult


def service_detection_args(*, enabled: bool) -> list[str]:
    """Return conservative Nmap service/version detection flags when enabled."""
    if not enabled:
        return []
    return ["-sV", "--version-intensity", "5"]


def parse_port_element(port_elem: ET.Element) -> NmapPortResult | None:
    """Parse one Nmap XML <port> element into a validated NmapPortResult."""
    port_id_raw = port_elem.get("portid")
    protocol = (port_elem.get("protocol") or "tcp").lower()
    if not port_id_raw:
        return None
    try:
        port_id = int(port_id_raw)
    except ValueError:
        return None

    state_elem = port_elem.find("state")
    state = state_elem.get("state", "unknown") if state_elem is not None else "unknown"
    reason = state_elem.get("reason") if state_elem is not None else None

    service_elem = port_elem.find("service")
    service_name: str | None = None
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    cpes: list[str] = []

    if service_elem is not None:
        service_name = service_elem.get("name")
        product = service_elem.get("product")
        version = service_elem.get("version")
        extrainfo = service_elem.get("extrainfo")
        for cpe_elem in service_elem.findall("cpe"):
            if cpe_elem.text and cpe_elem.text.strip():
                cpes.append(cpe_elem.text.strip())

    return NmapPortResult(
        port=port_id,
        protocol=protocol,
        state=state,
        reason=reason,
        service_name=service_name,
        product=product,
        version=version,
        extrainfo=extrainfo,
        cpe=cpes,
    )

