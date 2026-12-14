"""Domain models for DNS intelligence, wildcard detection, and CNAME analysis."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from reconflow.core.models import AssetClassification, utc_now

DnsResolutionStatus = Literal[
    "resolved",
    "nxdomain",
    "no_answer",
    "timeout",
    "dns_error",
    "skipped_out_of_scope",
]

WildcardConfidence = Literal["none", "high", "uncertain"]
WildcardSubdomainStatus = Literal[
    "non_wildcard",
    "wildcard_suspected",
    "wildcard_uncertain",
    "not_applicable",
]


class DnsRecordEntry(BaseModel):
    """Normalized DNS RRset values and TTL for one record type."""

    model_config = ConfigDict(extra="forbid")

    record_type: str
    values: list[str] = Field(default_factory=list)
    ttl: int | None = None


class DnsHostResolution(BaseModel):
    """Full DNS query results for a single hostname."""

    model_config = ConfigDict(extra="forbid")

    hostname: str
    status: DnsResolutionStatus
    error_type: str | None = None
    error_message: str | None = None
    a_records: list[str] = Field(default_factory=list)
    aaaa_records: list[str] = Field(default_factory=list)
    cname_records: list[str] = Field(default_factory=list)
    mx_records: list[str] = Field(default_factory=list)
    ns_records: list[str] = Field(default_factory=list)
    txt_records: list[str] = Field(default_factory=list)
    ttls: dict[str, int] = Field(default_factory=dict)
    cname_chain: list[str] = Field(default_factory=list)
    record_errors: dict[str, str] = Field(default_factory=dict)
    resolved_at: datetime = Field(default_factory=utc_now)


class WildcardZoneResult(BaseModel):
    """Wildcard DNS probe outcome for a parent domain/zone."""

    model_config = ConfigDict(extra="forbid")

    zone: str
    wildcard_detected: bool
    confidence: WildcardConfidence
    probes_sent: int
    probes_resolved: int
    probe_hostnames: list[str] = Field(default_factory=list)
    baseline_ips: list[str] = Field(default_factory=list)
    baseline_cnames: list[str] = Field(default_factory=list)
    notes: str = ""


class CnameAnalysisResult(BaseModel):
    """CNAME chain and third-party dependency classification."""

    model_config = ConfigDict(extra="forbid")

    hostname: str
    cname_chain: list[str] = Field(default_factory=list)
    final_target: str | None = None
    is_external: bool = False
    third_party_provider: str | None = None
    dangling_indicator: bool = False
    takeover_note: str | None = None


class DnsAssetIntelligence(BaseModel):
    """Combined DNS, wildcard, CNAME, and scope classification for one asset."""

    model_config = ConfigDict(extra="forbid")

    hostname: str
    classification: AssetClassification
    resolution: DnsHostResolution
    wildcard_status: WildcardSubdomainStatus = "not_applicable"
    cname_analysis: CnameAnalysisResult | None = None
    non_public_ips: list[str] = Field(default_factory=list)
    scope_allowed: bool = False
    scope_reason: str = ""

