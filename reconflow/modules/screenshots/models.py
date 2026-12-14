"""Domain models for screenshot automation and indexing."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from reconflow.core.models import utc_now

CaptureStatusLiteral = Literal[
    "captured",
    "failed",
    "timeout",
    "skipped_duplicate",
    "skipped_out_of_scope",
    "blocked_redirect",
]


class ViewportConfig(BaseModel):
    """Browser viewport dimensions in pixels."""

    model_config = ConfigDict(extra="forbid")

    width: int = Field(default=1280, ge=320, le=3840)
    height: int = Field(default=720, ge=240, le=2160)


class ScreenshotMetadata(BaseModel):
    """Structured metadata for one screenshot capture attempt."""

    model_config = ConfigDict(extra="forbid")

    url: str
    hostname: str
    capture_time: datetime = Field(default_factory=utc_now)
    screenshot_filename: str | None = None
    screenshot_path: str | None = None
    http_status: int | None = None
    capture_status: CaptureStatusLiteral
    full_page: bool = False
    viewport: ViewportConfig = Field(default_factory=ViewportConfig)
    error: str | None = None

