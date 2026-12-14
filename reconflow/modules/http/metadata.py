"""Safe HTTP metadata extraction from headers and HTML responses."""

from __future__ import annotations

import html
import re
from typing import Mapping

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_SENSITIVE_HEADER_NAMES = frozenset(
    {"set-cookie", "cookie", "authorization", "proxy-authorization", "x-api-key"}
)


def extract_html_title(body: str, *, max_length: int = 200) -> str | None:
    """Extract and sanitize the HTML <title> text from a response body."""
    if not body:
        return None
    match = _TITLE_RE.search(body[:131072])
    if not match:
        return None
    raw = html.unescape(match.group(1))
    collapsed = " ".join(raw.split()).strip()
    if not collapsed:
        return None
    return collapsed[:max_length]


def sanitize_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Normalize header names to lowercase and redact sensitive auth/cookie values."""
    sanitized: dict[str, str] = {}
    for key, value in headers.items():
        low_key = key.strip().lower()
        if low_key in _SENSITIVE_HEADER_NAMES:
            sanitized[low_key] = "[REDACTED]"
        else:
            sanitized[low_key] = value.strip()
    return sanitized


def parse_content_length(
    headers: Mapping[str, str],
    body_bytes: bytes | None = None,
) -> int | None:
    """Return integer Content-Length from header or measured body bytes."""
    for key, val in headers.items():
        if key.strip().lower() == "content-length":
            try:
                parsed = int(val.strip())
                if parsed >= 0:
                    return parsed
            except ValueError:
                break
    if body_bytes is not None:
        return len(body_bytes)
    return None

