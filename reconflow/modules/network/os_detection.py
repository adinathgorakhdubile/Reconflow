"""Optional, conservative OS detection helpers for Nmap."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from reconflow.modules.network.models import OsFingerprintResult

MIN_CONFIDENT_ACCURACY = 85


def os_detection_args(*, enabled: bool) -> list[str]:
    """Return conservative OS fingerprinting flags only when explicitly authorized."""
    if not enabled:
        return []
    return ["-O", "--osscan-limit"]


def parse_os_element(
    host_elem: ET.Element,
    *,
    min_confidence: int = MIN_CONFIDENT_ACCURACY,
) -> OsFingerprintResult:
    """Parse Nmap XML <os> matches; report 'unknown' rather than guessing on low confidence."""
    os_elem = host_elem.find("os")
    if os_elem is None:
        return OsFingerprintResult(os_name="unknown", confident=False)

    matches: list[tuple[int, str, str | None]] = []
    for osmatch in os_elem.findall("osmatch"):
        name = (osmatch.get("name") or "").strip()
        acc_raw = osmatch.get("accuracy")
        if not name or not acc_raw:
            continue
        try:
            accuracy = int(acc_raw)
        except ValueError:
            continue
        osclass = osmatch.find("osclass")
        os_family = osclass.get("osfamily") if osclass is not None else None
        matches.append((accuracy, name, os_family))

    if not matches:
        return OsFingerprintResult(os_name="unknown", confident=False)

    matches.sort(key=lambda m: m[0], reverse=True)
    top_acc, top_name, top_family = matches[0]
    candidates = [f"{name} ({acc}%)" for acc, name, _ in matches[:5]]

    if top_acc < min_confidence:
        return OsFingerprintResult(
            os_name="unknown",
            os_family=None,
            accuracy=top_acc,
            confident=False,
            candidates=candidates,
        )

    return OsFingerprintResult(
        os_name=top_name,
        os_family=top_family,
        accuracy=top_acc,
        confident=True,
        candidates=candidates,
    )

