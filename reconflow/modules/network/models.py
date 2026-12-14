"""Domain models for authorized Nmap network and port scanning."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from reconflow.core.models import utc_now


class NmapPortResult(BaseModel):
    """Structured open/filtered port and service observation."""

    model_config = ConfigDict(extra="forbid")

    port: int = Field(ge=1, le=65535)
    protocol: str = "tcp"
    state: str
    reason: str | None = None
    service_name: str | None = None
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    cpe: list[str] = Field(default_factory=list)


class OsFingerprintResult(BaseModel):
    """Conservative OS detection result ('unknown' when confidence is insufficient)."""

    model_config = ConfigDict(extra="forbid")

    os_name: str = "unknown"
    os_family: str | None = None
    accuracy: int | None = None
    confident: bool = False
    candidates: list[str] = Field(default_factory=list)


class NmapHostResult(BaseModel):
    """Parsed Nmap host scan entry."""

    model_config = ConfigDict(extra="forbid")

    ip_address: str
    hostname: str | None = None
    state: str = "unknown"
    ports: list[NmapPortResult] = Field(default_factory=list)
    os_detection: OsFingerprintResult | None = None


class NmapScanReport(BaseModel):
    """Structured JSON representation converted from Nmap XML output."""

    model_config = ConfigDict(extra="forbid")

    program: str
    scan_arguments: list[str] = Field(default_factory=list)
    nmap_version: str | None = None
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime = Field(default_factory=utc_now)
    hosts: list[NmapHostResult] = Field(default_factory=list)
    xml_path: str | None = None
    json_path: str | None = None

