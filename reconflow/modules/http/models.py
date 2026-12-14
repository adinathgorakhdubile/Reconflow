"""Domain models for HTTP live detection, metadata, redirects, and technologies."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from reconflow.core.models import AssetClassification, utc_now

TechnologyCategory = Literal[
    "web_server",
    "framework",
    "cms",
    "js_framework",
    "cdn",
    "reverse_proxy",
    "cloud",
]

ConfidenceLevel = Literal["high", "medium", "low"]


class TechnologyEvidence(BaseModel):
    """Evidence-backed technology fingerprint without speculative version guessing."""

    model_config = ConfigDict(extra="forbid")

    name: str
    category: TechnologyCategory
    version: str | None = None
    confidence: ConfidenceLevel
    evidence: str


class RedirectHop(BaseModel):
    """Single HTTP redirect hop validated by ScopeManager."""

    model_config = ConfigDict(extra="forbid")

    from_url: str
    to_url: str
    status_code: int
    allowed: bool
    reason: str


class TlsInfo(BaseModel):
    """Observed TLS certificate and negotiation metadata."""

    model_config = ConfigDict(extra="forbid")

    subject_cn: str | None = None
    issuer: str | None = None
    san: list[str] = Field(default_factory=list)
    tls_version: str | None = None
    cipher: str | None = None


class HttpEndpointRecord(BaseModel):
    """Structured HTTP probe and metadata observation stored separately from DNS."""

    model_config = ConfigDict(extra="forbid")

    url: str
    hostname: str
    ip_address: str | None = None
    http_status: int | None = None
    title: str | None = None
    web_server: str | None = None
    content_type: str | None = None
    content_length: int | None = None
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    final_url: str | None = None
    technologies: list[TechnologyEvidence] = Field(default_factory=list)
    response_time_ms: float | None = None
    tls_info: TlsInfo | None = None
    dns_exists: bool | None = None
    http_available: bool = False
    classification: AssetClassification = AssetClassification.UNVERIFIED
    headers_summary: dict[str, str] = Field(default_factory=dict)
    error: str | None = None
    probed_at: datetime = Field(default_factory=utc_now)

