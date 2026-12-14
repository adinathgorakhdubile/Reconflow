"""Shared domain models and telemetry contracts for ReconFlow."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class ExecutionStatus(str, Enum):
    """Normalized execution state for modules and tasks."""

    PENDING = "pending"
    RUNNING = "running"
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    STOPPED = "stopped"
    SKIPPED = "skipped"


class AssetClassification(str, Enum):
    """Explicit asset verification and authorization classification."""

    DISCOVERED = "discovered"
    DNS_RESOLVED = "dns_resolved"
    LIVE_HTTP = "live_http"
    REDIRECTED = "redirected"
    THIRD_PARTY_DEPENDENCY = "third_party_dependency"
    UNVERIFIED = "unverified"
    OUT_OF_SCOPE = "out_of_scope"


class ScopeRuleType(str, Enum):
    """Supported scope matching rule types."""

    EXACT = "exact"
    WILDCARD = "wildcard"


class ScopeAction(str, Enum):
    """Authorization action for a scope rule."""

    ALLOW = "allow"
    DENY = "deny"


class ScopeDecision(BaseModel):
    """Immutable authorization decision returned by the ScopeManager."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target: str
    normalized_target: str | None = None
    allowed: bool
    classification: AssetClassification
    reason: str
    matched_rule: str | None = None
    is_third_party: bool = False
    checked_at: datetime = Field(default_factory=utc_now)


class ModuleResult(BaseModel):
    """Standardized execution telemetry returned by every ReconFlow module."""

    model_config = ConfigDict(extra="forbid")

    module_name: str
    status: ExecutionStatus
    started_at: datetime
    completed_at: datetime
    input_count: int = Field(ge=0)
    success_count: int = Field(ge=0)
    failure_count: int = Field(ge=0)
    errors: list[str] = Field(default_factory=list)
    output_location: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

