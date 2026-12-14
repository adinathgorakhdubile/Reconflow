"""SQLAlchemy 2.0 ORM models for ReconFlow asset history and telemetry."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Declarative base for all ReconFlow SQLAlchemy models."""


class SchemaMigration(Base):
    """Tracks applied database schema versions."""

    __tablename__ = "schema_migrations"

    version: Mapped[str] = mapped_column(String(32), primary_key=True)
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)


class Program(Base):
    """Registered bug bounty or penetration testing program."""

    __tablename__ = "programs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now
    )

    scopes: Mapped[list[ScopeSnapshot]] = relationship(back_populates="program")
    sessions: Mapped[list[ScanSession]] = relationship(back_populates="program")
    hostnames: Mapped[list[HostnameAsset]] = relationship(back_populates="program")


class ScopeSnapshot(Base):
    """Immutable snapshot of authorized scope configuration used for a scan."""

    __tablename__ = "scopes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    program_id: Mapped[int] = mapped_column(ForeignKey("programs.id"), nullable=False)
    scope_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    scope_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)

    program: Mapped[Program] = relationship(back_populates="scopes")

    __table_args__ = (UniqueConstraint("program_id", "scope_hash", name="uq_program_scope_hash"),)


class ScanSession(Base):
    """Single ReconFlow execution session."""

    __tablename__ = "scan_sessions"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    program_id: Mapped[int] = mapped_column(ForeignKey("programs.id"), nullable=False)
    scope_id: Mapped[int] = mapped_column(ForeignKey("scopes.id"), nullable=False)
    target_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    profile: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="running")
    output_dir: Mapped[str] = mapped_column(Text, nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    program: Mapped[Program] = relationship(back_populates="sessions")


class HostnameAsset(Base):
    """Canonical discovered hostname per program with cumulative first/last-seen tracking."""

    __tablename__ = "hostnames"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    program_id: Mapped[int] = mapped_column(ForeignKey("programs.id"), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    root_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    discovery_source: Mapped[str] = mapped_column(String(128), nullable=False)
    discovery_sources_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    scope_status: Mapped[str] = mapped_column(String(64), nullable=False)
    classification: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)

    program: Mapped[Program] = relationship(back_populates="hostnames")

    __table_args__ = (
        UniqueConstraint("program_id", "hostname", name="uq_program_hostname"),
        Index("ix_hostnames_program_class", "program_id", "classification"),
    )


class SessionSubdomainObservation(Base):
    """Per-session snapshot of discovered hostnames so historical sessions remain intact."""

    __tablename__ = "session_subdomains"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)
    hostname_id: Mapped[int] = mapped_column(ForeignKey("hostnames.id"), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    root_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    discovery_sources_json: Mapped[str] = mapped_column(Text, nullable=False)
    scope_status: Mapped[str] = mapped_column(String(64), nullable=False)
    allowed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)


class DnsRecordObservation(Base):
    """Append-only historical DNS record observation per session."""

    __tablename__ = "dns_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)
    hostname_id: Mapped[int | None] = mapped_column(ForeignKey("hostnames.id"), nullable=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    resolution_status: Mapped[str] = mapped_column(String(64), nullable=False)
    record_type: Mapped[str] = mapped_column(String(16), nullable=False)
    record_value: Mapped[str] = mapped_column(Text, nullable=False)
    ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)
    wildcard_status: Mapped[str] = mapped_column(String(64), nullable=False, default="not_applicable")
    is_external_cname: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    third_party_provider: Mapped[str | None] = mapped_column(String(128), nullable=True)
    dangling_indicator: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    classification: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)

    __table_args__ = (Index("ix_dns_session_host", "session_id", "hostname"),)


class HttpEndpointObservation(Base):
    """Append-only historical HTTP probe observation per session."""

    __tablename__ = "http_endpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)
    hostname_id: Mapped[int | None] = mapped_column(ForeignKey("hostnames.id"), nullable=True)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    title: Mapped[str | None] = mapped_column(Text, nullable=True)
    web_server: Mapped[str | None] = mapped_column(String(255), nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(255), nullable=True)
    content_length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    final_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    redirect_chain_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    response_time_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    tls_info_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    dns_exists: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    http_available: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    classification: Mapped[str] = mapped_column(String(64), nullable=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)

    __table_args__ = (Index("ix_http_session_host", "session_id", "hostname"),)


class TechnologyObservation(Base):
    """Evidence-backed technology fingerprint linked to an HTTP observation."""

    __tablename__ = "technologies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)
    http_endpoint_id: Mapped[int] = mapped_column(ForeignKey("http_endpoints.id"), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)


class ScreenshotObservation(Base):
    """Historical screenshot capture metadata per session."""

    __tablename__ = "screenshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)
    hostname_id: Mapped[int | None] = mapped_column(ForeignKey("hostnames.id"), nullable=True)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    screenshot_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    screenshot_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    capture_status: Mapped[str] = mapped_column(String(64), nullable=False)
    full_page: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)


class NmapResultObservation(Base):
    """Historical Nmap host/port/service/OS observation per session."""

    __tablename__ = "nmap_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    host_state: Mapped[str] = mapped_column(String(32), nullable=False)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    port_state: Mapped[str | None] = mapped_column(String(32), nullable=True)
    service_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    product: Mapped[str | None] = mapped_column(String(128), nullable=True)
    version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    os_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    os_confident: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    xml_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)


class ExecutionErrorRecord(Base):
    """Module errors and stop-condition notifications recorded per session."""

    __tablename__ = "errors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)
    module_name: Mapped[str] = mapped_column(String(128), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="error")
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)


class AssetChangeRecord(Base):
    """Detected change between two scan sessions."""

    __tablename__ = "asset_changes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    program_id: Mapped[int] = mapped_column(ForeignKey("programs.id"), nullable=False)
    old_session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)
    new_session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)
    change_type: Mapped[str] = mapped_column(String(32), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(32), nullable=False)
    asset_key: Mapped[str] = mapped_column(String(512), nullable=False)
    old_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)

    __table_args__ = (
        Index("ix_changes_sessions", "old_session_id", "new_session_id"),
    )

