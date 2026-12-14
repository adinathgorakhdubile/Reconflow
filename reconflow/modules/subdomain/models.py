"""Domain models for passive subdomain enumeration."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from reconflow.core.models import utc_now

ScopeStatusLiteral = Literal[
    "in_scope",
    "out_of_scope",
    "third_party_dependency",
    "invalid",
]


class RawSubdomainObservation(BaseModel):
    """Single un-deduplicated observation emitted by a passive enumeration source."""

    model_config = ConfigDict(extra="forbid")

    hostname: str
    root_domain: str
    source: str = "unknown"
    observed_at: datetime = Field(default_factory=utc_now)


class SubdomainRecord(BaseModel):
    """Deduplicated, normalized, and scope-classified subdomain record."""

    model_config = ConfigDict(extra="forbid")

    hostname: str
    root_domain: str
    discovery_source: str
    discovery_sources: list[str] = Field(default_factory=list)
    first_seen: datetime
    last_seen: datetime
    scope_status: ScopeStatusLiteral
    allowed: bool
    matched_rule: str | None = None
    reason: str = ""

