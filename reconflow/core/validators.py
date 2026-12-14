"""Pure hostname and DNS label-boundary validators shared across core and scope."""

from __future__ import annotations

import ipaddress
import re

from reconflow.core.exceptions import ValidationError

_FORBIDDEN_HOST_CHARS = re.compile(r"[\s/\\?#@:\x00-\x1f\x7f]")
_ASCII_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def is_ip_literal(value: str) -> bool:
    """Return True if value parses as an IPv4 or IPv6 literal (with optional brackets)."""
    cleaned = value.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def normalize_hostname(raw: str) -> str:
    """Normalize and strictly validate a DNS hostname using IDNA/punycode.

    Rejects URLs, paths, ports, credentials, wildcards, IP literals, numeric TLDs, and bad labels.
    """
    if not isinstance(raw, str):
        raise ValidationError("Hostname must be a string.")
    candidate = raw.strip().rstrip(".")
    if not candidate:
        raise ValidationError("Hostname cannot be empty.")
    if _FORBIDDEN_HOST_CHARS.search(candidate):
        raise ValidationError(f"Hostname contains prohibited characters: {raw!r}")
    if "*" in candidate:
        raise ValidationError(f"Wildcard character '*' is not valid in concrete hostname: {raw!r}")
    if is_ip_literal(candidate):
        raise ValidationError(f"IP address literal is not a hostname: {raw!r}")

    try:
        ascii_host = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValidationError(f"Invalid IDNA hostname {raw!r}: {exc}") from exc

    if len(ascii_host) > 253:
        raise ValidationError(f"Hostname exceeds 253-character DNS limit: {raw!r}")

    labels = ascii_host.split(".")
    if any(not label for label in labels):
        raise ValidationError(f"Hostname contains empty label: {raw!r}")
    for label in labels:
        if not _ASCII_LABEL_RE.match(label):
            raise ValidationError(f"Invalid DNS label {label!r} in hostname {raw!r}")
    if labels[-1].isdigit():
        raise ValidationError(f"Numeric TLD is not permitted in hostname: {raw!r}")

    return ascii_host


def normalize_wildcard_domain(raw: str) -> str:
    """Normalize a wildcard scope domain (accepting 'example.com' or '*.example.com')."""
    if not isinstance(raw, str):
        raise ValidationError("Wildcard domain must be a string.")
    cleaned = raw.strip().rstrip(".").lower()
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    elif "*" in cleaned:
        raise ValidationError(f"Unsupported wildcard syntax {raw!r}; only leading '*.' is allowed.")

    normalized = normalize_hostname(cleaned)
    if len(normalized.split(".")) < 2:
        raise ValidationError(
            f"Wildcard domain must include at least two labels (e.g., example.com): {raw!r}"
        )
    return normalized


def match_exact(candidate: str, target_domain: str) -> bool:
    """Return True if normalized candidate matches target_domain exactly."""
    return normalize_hostname(candidate) == normalize_hostname(target_domain)


def match_wildcard(candidate: str, base_domain: str, *, include_apex: bool = True) -> bool:
    """Return True if candidate matches base_domain or any subdomain on label boundaries."""
    norm_candidate = normalize_hostname(candidate)
    norm_base = normalize_wildcard_domain(base_domain)
    if norm_candidate == norm_base:
        return include_apex
    return norm_candidate.endswith(f".{norm_base}")

