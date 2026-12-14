"""Per-run screenshot indexing, filename sanitization, and duplicate prevention."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from reconflow.core.config_loader import resolve_safe_path
from reconflow.modules.screenshots.models import ScreenshotMetadata

_SAFE_FILENAME_CHAR_RE = re.compile(r"[^a-zA-Z0-9._-]")


def build_screenshot_filename(url: str, hostname: str) -> str:
    """Build a safe, deterministic PNG filename like 'app.example.com.png'."""
    parts = urlsplit(url)
    clean_host = _SAFE_FILENAME_CHAR_RE.sub("_", hostname.strip().lower().rstrip("."))
    if not clean_host or clean_host in {".", ".."}:
        clean_host = "unknown_host"

    port = parts.port
    if port is not None and port not in {80, 443}:
        stem = f"{clean_host}_{port}"
    else:
        stem = clean_host
    return f"{stem}.png"


class ScreenshotIndex:
    """Maintains per-host deduplication and persists screenshot metadata."""

    def __init__(self, screenshots_dir: Path) -> None:
        self._screenshots_dir = screenshots_dir.resolve()
        self._screenshots_dir.mkdir(parents=True, exist_ok=True)
        self._captured_keys: set[str] = set()
        self._entries: list[ScreenshotMetadata] = []

    @staticmethod
    def dedup_key(url: str, hostname: str) -> str:
        """Compute canonical per-run key preventing duplicate captures of the same host/port."""
        parts = urlsplit(url)
        port = parts.port
        norm_host = hostname.strip().lower().rstrip(".")
        if port is not None and port not in {80, 443}:
            return f"{norm_host}:{port}"
        return norm_host

    def is_duplicate(self, url: str, hostname: str) -> bool:
        """Return True if this host (and non-standard port, if any) was already captured."""
        return self.dedup_key(url, hostname) in self._captured_keys

    def mark_captured(self, url: str, hostname: str) -> None:
        """Record a host key as captured for duplicate prevention within this run."""
        self._captured_keys.add(self.dedup_key(url, hostname))

    def target_file_path(self, url: str, hostname: str) -> tuple[str, Path]:
        """Return (filename, confined_path) safely inside screenshots_dir."""
        filename = build_screenshot_filename(url, hostname)
        path = resolve_safe_path(self._screenshots_dir, filename)
        return filename, path

    def add_entry(self, entry: ScreenshotMetadata) -> None:
        """Append a metadata entry to the run index."""
        self._entries.append(entry)

    @property
    def entries(self) -> list[ScreenshotMetadata]:
        """Return a copy of all recorded metadata entries."""
        return list(self._entries)

    def save(self) -> Path:
        """Persist screenshot metadata index to screenshots/screenshots_index.json."""
        index_path = resolve_safe_path(self._screenshots_dir, "screenshots_index.json")
        payload = [entry.model_dump(mode="json") for entry in self._entries]
        index_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return index_path

