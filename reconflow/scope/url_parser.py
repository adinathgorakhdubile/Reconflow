"""Canonical URL parsing and syntax/port/scheme validation."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from reconflow.core.exceptions import ValidationError
from reconflow.scope.hostname_matcher import is_ip_literal, normalize_hostname
from reconflow.scope.ip_validator import parse_ip

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def parse_and_validate_url(
    url: str,
    *,
    allowed_protocols: list[str],
    allowed_ports: list[int],
) -> tuple[bool, str | None, str | None, int | None, str]:
    """Parse a URL and enforce scheme, credential-absence, port, and canonical host rules.

    Returns (valid, normalized_url, canonical_host, port, error_reason).
    """
    if not isinstance(url, str) or not url.strip():
        return False, None, None, None, "URL is empty."

    cleaned = url.strip()
    if _CONTROL_CHAR_RE.search(cleaned):
        return False, None, None, None, "URL contains control characters."

    if "\\" in cleaned.split("?", 1)[0].split("#", 1)[0]:
        return False, None, None, None, "URL path/authority contains prohibited backslash."

    try:
        parts = urlsplit(cleaned)
    except ValueError as exc:
        return False, None, None, None, f"Malformed URL: {exc}"

    scheme = parts.scheme.lower()
    if not scheme:
        return False, None, None, None, "URL is missing a scheme."
    if scheme not in allowed_protocols:
        return False, None, None, None, f"Scheme {scheme!r} is not in allowed_protocols."

    if parts.username is not None or parts.password is not None:
        return False, None, None, None, "Embedded URL credentials (userinfo@) are prohibited."

    raw_host = parts.hostname
    if not raw_host:
        return False, None, None, None, "URL is missing a hostname."

    try:
        explicit_port = parts.port
    except ValueError as exc:
        return False, None, None, None, f"Invalid URL port: {exc}"

    effective_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    if effective_port not in allowed_ports:
        return (
            False,
            None,
            raw_host,
            effective_port,
            f"Port {effective_port} is not in allowed_ports {allowed_ports}.",
        )

    # Canonicalize IP literals and hostnames (stripping trailing dot and IDNA-encoding)
    if is_ip_literal(raw_host):
        try:
            canonical_host = str(parse_ip(raw_host))
        except ValueError as exc:
            return False, None, None, None, f"Invalid IP literal in URL: {exc}"
        netloc_host = f"[{canonical_host}]" if ":" in canonical_host else canonical_host
    else:
        try:
            canonical_host = normalize_hostname(raw_host)
        except ValidationError as exc:
            return False, None, None, None, f"Invalid hostname in URL: {exc}"
        netloc_host = canonical_host

    netloc = netloc_host if explicit_port is None else f"{netloc_host}:{explicit_port}"
    normalized_url = f"{scheme}://{netloc}{parts.path or '/'}"
    if parts.query:
        normalized_url = f"{normalized_url}?{parts.query}"

    return True, normalized_url, canonical_host, effective_port, ""

