"""Non-destructive SQLAlchemy repository for ReconFlow assets and session telemetry."""

from __future__ import annotations

import contextlib
import hashlib
import json
import threading
from collections.abc import Iterator, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, func, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from reconflow.core.config_loader import ScopeConfig
from reconflow.core.exceptions import DatabaseError, ValidationError
from reconflow.core.models import AssetClassification, ModuleResult
from reconflow.database.migrations import create_sqlite_engine, init_database
from reconflow.database.models import (
    DnsRecordObservation,
    ExecutionErrorRecord,
    HostnameAsset,
    HttpEndpointObservation,
    NmapResultObservation,
    Program,
    ScanSession,
    ScopeSnapshot,
    ScreenshotObservation,
    SessionSubdomainObservation,
    TechnologyObservation,
)
from reconflow.modules.dns.models import DnsAssetIntelligence
from reconflow.modules.http.models import HttpEndpointRecord
from reconflow.modules.network.models import NmapScanReport
from reconflow.modules.screenshots.models import ScreenshotMetadata
from reconflow.modules.subdomain.models import SubdomainRecord


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class ReconRepository:
    """Persists and queries ReconFlow reconnaissance history in SQLite."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = db_path
        self._write_lock = threading.RLock()
        self.engine: Engine = create_sqlite_engine(db_path)
        try:
            self.session_factory: sessionmaker[Session] = init_database(self.engine)
        except SQLAlchemyError as exc:
            self.engine.dispose()
            raise DatabaseError(f"Failed to initialize SQLite database at {db_path}: {exc}") from exc

    @contextlib.contextmanager
    def _db_session(self, *, write: bool = False) -> Iterator[Session]:
        lock_ctx: contextlib.AbstractContextManager[Any] = (
            self._write_lock if write else contextlib.nullcontext()
        )
        with lock_ctx:
            try:
                with self.session_factory() as db:
                    try:
                        yield db
                    except SQLAlchemyError as exc:
                        db.rollback()
                        raise DatabaseError(f"Database operation failed: {exc}") from exc
            except SQLAlchemyError as exc:
                raise DatabaseError(f"Database session error: {exc}") from exc

    @staticmethod
    def _preload_hostnames(
        db: Session,
        program_id: int,
        hostnames: Sequence[str],
    ) -> dict[str, HostnameAsset]:
        unique_hosts = list(dict.fromkeys(h for h in hostnames if h))
        cache: dict[str, HostnameAsset] = {}
        chunk_size = 500
        for idx in range(0, len(unique_hosts), chunk_size):
            chunk = unique_hosts[idx : idx + chunk_size]
            rows = db.scalars(
                select(HostnameAsset).where(
                    HostnameAsset.program_id == program_id,
                    HostnameAsset.hostname.in_(chunk),
                )
            ).all()
            for row in rows:
                cache[row.hostname] = row
        return cache

    @staticmethod
    def _preload_http_first_seen(
        db: Session,
        program_id: int,
        urls: Sequence[str],
    ) -> dict[str, datetime]:
        unique_urls = list(dict.fromkeys(u for u in urls if u))
        first_seen_map: dict[str, datetime] = {}
        chunk_size = 500
        for idx in range(0, len(unique_urls), chunk_size):
            chunk = unique_urls[idx : idx + chunk_size]
            rows = db.execute(
                select(
                    HttpEndpointObservation.url,
                    func.min(HttpEndpointObservation.first_seen),
                )
                .join(ScanSession, HttpEndpointObservation.session_id == ScanSession.id)
                .where(
                    ScanSession.program_id == program_id,
                    HttpEndpointObservation.url.in_(chunk),
                )
                .group_by(HttpEndpointObservation.url)
            ).all()
            for url_val, first_dt in rows:
                if first_dt is not None:
                    first_seen_map[str(url_val)] = _ensure_utc(first_dt)
        return first_seen_map

    def upsert_program_and_scope(
        self, scope_config: ScopeConfig
    ) -> tuple[int, int]:
        """Ensure Program exists and store an immutable ScopeSnapshot if changed."""
        scope_payload = scope_config.model_dump(mode="json")
        canonical_json = json.dumps(scope_payload, sort_keys=True)
        scope_hash = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
        program_name = scope_config.scope.program

        with self._db_session(write=True) as db:
            db.execute(
                sqlite_insert(Program)
                .values(name=program_name)
                .on_conflict_do_nothing(index_elements=["name"])
            )
            program = db.scalar(select(Program).where(Program.name == program_name))
            if program is None:
                raise DatabaseError(f"Failed to upsert program {program_name!r}.")

            db.execute(
                sqlite_insert(ScopeSnapshot)
                .values(
                    program_id=program.id,
                    scope_hash=scope_hash,
                    scope_json=canonical_json,
                )
                .on_conflict_do_nothing(index_elements=["program_id", "scope_hash"])
            )
            snapshot = db.scalar(
                select(ScopeSnapshot).where(
                    ScopeSnapshot.program_id == program.id,
                    ScopeSnapshot.scope_hash == scope_hash,
                )
            )
            if snapshot is None:
                raise DatabaseError("Failed to upsert scope snapshot.")

            db.commit()
            return program.id, snapshot.id

    def create_scan_session(
        self,
        *,
        session_id: str,
        program_id: int,
        scope_id: int,
        target_domain: str,
        profile: str,
        output_dir: Path,
        started_at: datetime | None = None,
    ) -> str:
        """Create a new ScanSession row."""
        with self._db_session(write=True) as db:
            existing = db.get(ScanSession, session_id)
            if existing is not None:
                raise ValidationError(f"Scan session {session_id!r} already exists.")
            row = ScanSession(
                id=session_id,
                program_id=program_id,
                scope_id=scope_id,
                target_domain=target_domain,
                profile=profile,
                status="running",
                output_dir=str(output_dir),
                started_at=_ensure_utc(started_at or datetime.now(timezone.utc)),
            )
            db.add(row)
            db.commit()
            return row.id

    def complete_scan_session(
        self,
        *,
        session_id: str,
        status: str,
        completed_at: datetime | None = None,
    ) -> None:
        """Mark a ScanSession with its final execution status and completion timestamp."""
        with self._db_session(write=True) as db:
            row = db.get(ScanSession, session_id)
            if row is None:
                raise ValidationError(f"Scan session {session_id!r} not found.")
            row.status = status
            row.completed_at = _ensure_utc(completed_at or datetime.now(timezone.utc))
            db.commit()

    def _upsert_hostname_asset(
        self,
        db: Session,
        *,
        program_id: int,
        session_id: str,
        hostname: str,
        root_domain: str,
        discovery_sources: list[str],
        scope_status: str,
        classification: str,
        first_seen: datetime,
        last_seen: datetime,
        cache: dict[str, HostnameAsset] | None = None,
    ) -> HostnameAsset:
        existing = (
            cache.get(hostname)
            if cache is not None
            else db.scalar(
                select(HostnameAsset).where(
                    HostnameAsset.program_id == program_id,
                    HostnameAsset.hostname == hostname,
                )
            )
        )
        fs = _ensure_utc(first_seen)
        ls = _ensure_utc(last_seen)
        if existing is None:
            db.execute(
                sqlite_insert(HostnameAsset)
                .values(
                    program_id=program_id,
                    hostname=hostname,
                    root_domain=root_domain,
                    discovery_source=discovery_sources[0] if discovery_sources else "unknown",
                    discovery_sources_json=json.dumps(sorted(set(discovery_sources))),
                    scope_status=scope_status,
                    classification=classification,
                    first_seen=fs,
                    last_seen=ls,
                    last_session_id=session_id,
                )
                .on_conflict_do_nothing(index_elements=["program_id", "hostname"])
            )
            existing = db.scalar(
                select(HostnameAsset).where(
                    HostnameAsset.program_id == program_id,
                    HostnameAsset.hostname == hostname,
                )
            )
            if existing is None:
                raise DatabaseError(f"Failed to upsert hostname asset {hostname!r}.")
            if cache is not None:
                cache[hostname] = existing
            return existing

        existing_sources = set(json.loads(existing.discovery_sources_json or "[]"))
        merged_sources = sorted(existing_sources | set(discovery_sources))
        existing.discovery_sources_json = json.dumps(merged_sources)
        existing_fs = _ensure_utc(existing.first_seen)
        existing_ls = _ensure_utc(existing.last_seen)
        if fs < existing_fs:
            existing.first_seen = fs
        if ls > existing_ls:
            existing.last_seen = ls
        existing.scope_status = scope_status
        existing.classification = classification
        existing.last_session_id = session_id
        db.flush()
        return existing

    def record_subdomains(
        self,
        *,
        session_id: str,
        program_id: int,
        records: list[SubdomainRecord],
    ) -> int:
        """Persist subdomain discoveries cumulatively and keep per-session snapshots."""
        with self._db_session(write=True) as db:
            asset_cache = self._preload_hostnames(
                db, program_id, [rec.hostname for rec in records]
            )
            for rec in records:
                classification = (
                    AssetClassification.DISCOVERED.value
                    if rec.allowed
                    else (
                        AssetClassification.THIRD_PARTY_DEPENDENCY.value
                        if rec.scope_status == "third_party_dependency"
                        else AssetClassification.OUT_OF_SCOPE.value
                    )
                )
                sources = rec.discovery_sources or [rec.discovery_source]
                asset = self._upsert_hostname_asset(
                    db,
                    program_id=program_id,
                    session_id=session_id,
                    hostname=rec.hostname,
                    root_domain=rec.root_domain,
                    discovery_sources=sources,
                    scope_status=rec.scope_status,
                    classification=classification,
                    first_seen=rec.first_seen,
                    last_seen=rec.last_seen,
                    cache=asset_cache,
                )
                db.add(
                    SessionSubdomainObservation(
                        session_id=session_id,
                        hostname_id=asset.id,
                        hostname=rec.hostname,
                        root_domain=rec.root_domain,
                        discovery_sources_json=json.dumps(sorted(set(sources))),
                        scope_status=rec.scope_status,
                        allowed=rec.allowed,
                        observed_at=_ensure_utc(rec.last_seen),
                    )
                )
            db.commit()
            return len(records)

    def record_dns_intelligence(
        self,
        *,
        session_id: str,
        program_id: int,
        root_domain: str,
        assets: list[DnsAssetIntelligence],
    ) -> int:
        """Append historical DNS observations without overwriting prior sessions."""
        count = 0
        with self._db_session(write=True) as db:
            asset_cache = self._preload_hostnames(
                db, program_id, [item.hostname for item in assets]
            )
            for item in assets:
                res = item.resolution
                observed_at = _ensure_utc(res.resolved_at)
                scope_status = (
                    "in_scope"
                    if item.scope_allowed
                    else (
                        "third_party_dependency"
                        if item.classification == AssetClassification.THIRD_PARTY_DEPENDENCY
                        else "out_of_scope"
                    )
                )
                host_row = asset_cache.get(item.hostname)
                host_row = self._upsert_hostname_asset(
                    db,
                    program_id=program_id,
                    session_id=session_id,
                    hostname=item.hostname,
                    root_domain=root_domain,
                    discovery_sources=[] if host_row is not None else ["dns_intelligence"],
                    scope_status=scope_status,
                    classification=item.classification.value,
                    first_seen=observed_at,
                    last_seen=observed_at,
                    cache=asset_cache,
                )

                cname_info = item.cname_analysis
                is_ext = bool(cname_info and cname_info.is_external)
                provider = cname_info.third_party_provider if cname_info else None
                dangling = bool(cname_info and cname_info.dangling_indicator)

                record_pairs: list[tuple[str, list[str]]] = [
                    ("A", res.a_records),
                    ("AAAA", res.aaaa_records),
                    ("CNAME", res.cname_records),
                    ("MX", res.mx_records),
                    ("NS", res.ns_records),
                    ("TXT", res.txt_records),
                ]
                inserted_any = False
                for rtype, values in record_pairs:
                    ttl = res.ttls.get(rtype)
                    for val in values:
                        inserted_any = True
                        count += 1
                        db.add(
                            DnsRecordObservation(
                                session_id=session_id,
                                hostname_id=host_row.id,
                                hostname=item.hostname,
                                resolution_status=res.status,
                                record_type=rtype,
                                record_value=val,
                                ttl=ttl,
                                wildcard_status=item.wildcard_status,
                                is_external_cname=is_ext,
                                third_party_provider=provider,
                                dangling_indicator=dangling,
                                classification=item.classification.value,
                                observed_at=observed_at,
                            )
                        )
                if not inserted_any:
                    count += 1
                    db.add(
                        DnsRecordObservation(
                            session_id=session_id,
                            hostname_id=host_row.id,
                            hostname=item.hostname,
                            resolution_status=res.status,
                            record_type="STATUS",
                            record_value=res.error_type or res.status,
                            ttl=None,
                            wildcard_status=item.wildcard_status,
                            is_external_cname=is_ext,
                            third_party_provider=provider,
                            dangling_indicator=dangling,
                            classification=item.classification.value,
                            observed_at=observed_at,
                        )
                    )
            db.commit()
            return count

    def record_http_endpoints(
        self,
        *,
        session_id: str,
        program_id: int,
        endpoints: list[HttpEndpointRecord],
    ) -> int:
        """Append historical HTTP observations and technologies, preserving first_seen."""
        with self._db_session(write=True) as db:
            asset_cache = self._preload_hostnames(
                db, program_id, [ep.hostname for ep in endpoints]
            )
            first_seen_cache = self._preload_http_first_seen(
                db, program_id, [ep.url for ep in endpoints]
            )
            for ep in endpoints:
                probed_at = _ensure_utc(ep.probed_at)
                host_row = asset_cache.get(ep.hostname)
                if host_row is not None:
                    if ep.http_available:
                        host_row.classification = ep.classification.value
                    if probed_at > _ensure_utc(host_row.last_seen):
                        host_row.last_seen = probed_at
                    host_row.last_session_id = session_id

                prior_first = first_seen_cache.get(ep.url)
                first_seen = (
                    min(prior_first, probed_at) if prior_first is not None else probed_at
                )
                first_seen_cache[ep.url] = first_seen

                obs = HttpEndpointObservation(
                    session_id=session_id,
                    hostname_id=host_row.id if host_row is not None else None,
                    url=ep.url,
                    hostname=ep.hostname,
                    ip_address=ep.ip_address,
                    http_status=ep.http_status,
                    title=ep.title,
                    web_server=ep.web_server,
                    content_type=ep.content_type,
                    content_length=ep.content_length,
                    final_url=ep.final_url,
                    redirect_chain_json=json.dumps(
                        [hop.model_dump(mode="json") for hop in ep.redirect_chain]
                    ),
                    response_time_ms=ep.response_time_ms,
                    tls_info_json=(
                        json.dumps(ep.tls_info.model_dump(mode="json"))
                        if ep.tls_info is not None
                        else None
                    ),
                    dns_exists=ep.dns_exists,
                    http_available=ep.http_available,
                    classification=ep.classification.value,
                    error=ep.error,
                    first_seen=first_seen,
                    last_seen=probed_at,
                    observed_at=probed_at,
                )
                db.add(obs)
                db.flush()

                for tech in ep.technologies:
                    db.add(
                        TechnologyObservation(
                            session_id=session_id,
                            http_endpoint_id=obs.id,
                            hostname=ep.hostname,
                            url=ep.url,
                            name=tech.name,
                            category=tech.category,
                            version=tech.version,
                            confidence=tech.confidence,
                            evidence=tech.evidence,
                            observed_at=probed_at,
                        )
                    )
            db.commit()
            return len(endpoints)

    def record_screenshots(
        self,
        *,
        session_id: str,
        program_id: int,
        screenshots: list[ScreenshotMetadata],
    ) -> int:
        """Append screenshot capture metadata observations."""
        with self._db_session(write=True) as db:
            asset_cache = self._preload_hostnames(
                db, program_id, [item.hostname for item in screenshots]
            )
            for item in screenshots:
                host_row = asset_cache.get(item.hostname)
                db.add(
                    ScreenshotObservation(
                        session_id=session_id,
                        hostname_id=host_row.id if host_row is not None else None,
                        url=item.url,
                        hostname=item.hostname,
                        screenshot_filename=item.screenshot_filename,
                        screenshot_path=item.screenshot_path,
                        http_status=item.http_status,
                        capture_status=item.capture_status,
                        full_page=item.full_page,
                        error=item.error,
                        captured_at=_ensure_utc(item.capture_time),
                    )
                )
            db.commit()
            return len(screenshots)

    def record_nmap_report(
        self,
        *,
        session_id: str,
        report: NmapScanReport,
    ) -> int:
        """Append Nmap host, port, service, and OS observations."""
        count = 0
        with self._db_session(write=True) as db:
            for host in report.hosts:
                os_name = host.os_detection.os_name if host.os_detection else None
                os_conf = host.os_detection.confident if host.os_detection else None
                if not host.ports:
                    count += 1
                    db.add(
                        NmapResultObservation(
                            session_id=session_id,
                            ip_address=host.ip_address,
                            hostname=host.hostname,
                            host_state=host.state,
                            os_name=os_name,
                            os_confident=os_conf,
                            xml_path=report.xml_path,
                        )
                    )
                    continue
                for port in host.ports:
                    count += 1
                    db.add(
                        NmapResultObservation(
                            session_id=session_id,
                            ip_address=host.ip_address,
                            hostname=host.hostname,
                            host_state=host.state,
                            port=port.port,
                            protocol=port.protocol,
                            port_state=port.state,
                            service_name=port.service_name,
                            product=port.product,
                            version=port.version,
                            os_name=os_name,
                            os_confident=os_conf,
                            xml_path=report.xml_path,
                        )
                    )
            db.commit()
            return count

    def record_module_errors(
        self,
        *,
        session_id: str,
        results: dict[str, ModuleResult],
    ) -> int:
        """Persist all module errors and warnings into the errors table."""
        count = 0
        with self._db_session(write=True) as db:
            for mod_name, res in results.items():
                for err in res.errors:
                    count += 1
                    db.add(
                        ExecutionErrorRecord(
                            session_id=session_id,
                            module_name=mod_name,
                            severity="warning" if res.status.value in {"partial", "skipped"} else "error",
                            message=err,
                        )
                    )
            db.commit()
            return count

    def list_assets(
        self,
        *,
        program_name: str | None = None,
        classification: str | None = None,
        scope_status: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query canonical tracked hostname assets with first-seen / last-seen metadata."""
        with self._db_session() as db:
            stmt = (
                select(HostnameAsset, Program.name)
                .join(Program, HostnameAsset.program_id == Program.id)
                .order_by(HostnameAsset.last_seen.desc(), HostnameAsset.hostname.asc())
            )
            if program_name:
                stmt = stmt.where(Program.name == program_name)
            if classification:
                stmt = stmt.where(HostnameAsset.classification == classification)
            if scope_status:
                stmt = stmt.where(HostnameAsset.scope_status == scope_status)

            rows = db.execute(stmt).all()
            return [
                {
                    "program": prog_name,
                    "hostname": asset.hostname,
                    "root_domain": asset.root_domain,
                    "discovery_source": asset.discovery_source,
                    "discovery_sources": json.loads(asset.discovery_sources_json or "[]"),
                    "scope_status": asset.scope_status,
                    "classification": asset.classification,
                    "first_seen": asset.first_seen.isoformat(),
                    "last_seen": asset.last_seen.isoformat(),
                    "last_session_id": asset.last_session_id,
                }
                for asset, prog_name in rows
            ]

    def list_sessions(
        self,
        *,
        program_name: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List historical reconnaissance sessions ordered newest-first."""
        with self._db_session() as db:
            stmt = (
                select(ScanSession, Program.name)
                .join(Program, ScanSession.program_id == Program.id)
                .order_by(ScanSession.started_at.desc())
                .limit(limit)
            )
            if program_name:
                stmt = stmt.where(Program.name == program_name)

            rows = db.execute(stmt).all()
            return [
                {
                    "session_id": sess.id,
                    "program": prog_name,
                    "target_domain": sess.target_domain,
                    "profile": sess.profile,
                    "status": sess.status,
                    "output_dir": sess.output_dir,
                    "started_at": sess.started_at.isoformat(),
                    "completed_at": sess.completed_at.isoformat() if sess.completed_at else None,
                }
                for sess, prog_name in rows
            ]

    def get_session_snapshot(self, session_id: str) -> dict[str, Any]:
        """Load the complete historical dataset for one ScanSession."""
        with self._db_session() as db:
            sess = db.get(ScanSession, session_id)
            if sess is None:
                raise ValidationError(f"Scan session {session_id!r} not found.")
            program = db.get(Program, sess.program_id)
            scope = db.get(ScopeSnapshot, sess.scope_id)

            subdomains = db.scalars(
                select(SessionSubdomainObservation)
                .where(SessionSubdomainObservation.session_id == session_id)
                .order_by(SessionSubdomainObservation.hostname.asc())
            ).all()
            dns_rows = db.scalars(
                select(DnsRecordObservation)
                .where(DnsRecordObservation.session_id == session_id)
                .order_by(DnsRecordObservation.hostname.asc(), DnsRecordObservation.record_type.asc())
            ).all()
            http_rows = db.scalars(
                select(HttpEndpointObservation)
                .where(HttpEndpointObservation.session_id == session_id)
                .order_by(HttpEndpointObservation.url.asc())
            ).all()
            tech_rows = db.scalars(
                select(TechnologyObservation)
                .where(TechnologyObservation.session_id == session_id)
                .order_by(TechnologyObservation.url.asc(), TechnologyObservation.name.asc())
            ).all()
            shot_rows = db.scalars(
                select(ScreenshotObservation)
                .where(ScreenshotObservation.session_id == session_id)
                .order_by(ScreenshotObservation.hostname.asc())
            ).all()
            nmap_rows = db.scalars(
                select(NmapResultObservation)
                .where(NmapResultObservation.session_id == session_id)
                .order_by(NmapResultObservation.ip_address.asc(), NmapResultObservation.port.asc())
            ).all()
            err_rows = db.scalars(
                select(ExecutionErrorRecord)
                .where(ExecutionErrorRecord.session_id == session_id)
                .order_by(ExecutionErrorRecord.id.asc())
            ).all()

            return {
                "session": {
                    "session_id": sess.id,
                    "program_id": sess.program_id,
                    "program": program.name if program else "unknown",
                    "target_domain": sess.target_domain,
                    "profile": sess.profile,
                    "status": sess.status,
                    "output_dir": sess.output_dir,
                    "started_at": sess.started_at.isoformat(),
                    "completed_at": sess.completed_at.isoformat() if sess.completed_at else None,
                    "scope": json.loads(scope.scope_json) if scope else {},
                },
                "subdomains": [
                    {
                        "hostname": s.hostname,
                        "root_domain": s.root_domain,
                        "discovery_sources": json.loads(s.discovery_sources_json or "[]"),
                        "scope_status": s.scope_status,
                        "allowed": s.allowed,
                    }
                    for s in subdomains
                ],
                "dns_records": [
                    {
                        "hostname": d.hostname,
                        "resolution_status": d.resolution_status,
                        "record_type": d.record_type,
                        "record_value": d.record_value,
                        "ttl": d.ttl,
                        "wildcard_status": d.wildcard_status,
                        "is_external_cname": d.is_external_cname,
                        "third_party_provider": d.third_party_provider,
                        "dangling_indicator": d.dangling_indicator,
                        "classification": d.classification,
                    }
                    for d in dns_rows
                ],
                "http_endpoints": [
                    {
                        "url": h.url,
                        "hostname": h.hostname,
                        "ip_address": h.ip_address,
                        "http_status": h.http_status,
                        "title": h.title,
                        "web_server": h.web_server,
                        "content_type": h.content_type,
                        "content_length": h.content_length,
                        "final_url": h.final_url,
                        "redirect_chain": json.loads(h.redirect_chain_json or "[]"),
                        "response_time_ms": h.response_time_ms,
                        "tls_info": json.loads(h.tls_info_json) if h.tls_info_json else None,
                        "dns_exists": h.dns_exists,
                        "http_available": h.http_available,
                        "classification": h.classification,
                        "error": h.error,
                        "first_seen": h.first_seen.isoformat(),
                        "last_seen": h.last_seen.isoformat(),
                    }
                    for h in http_rows
                ],
                "technologies": [
                    {
                        "url": t.url,
                        "hostname": t.hostname,
                        "name": t.name,
                        "category": t.category,
                        "version": t.version,
                        "confidence": t.confidence,
                        "evidence": t.evidence,
                    }
                    for t in tech_rows
                ],
                "screenshots": [
                    {
                        "url": sc.url,
                        "hostname": sc.hostname,
                        "screenshot_filename": sc.screenshot_filename,
                        "screenshot_path": sc.screenshot_path,
                        "http_status": sc.http_status,
                        "capture_status": sc.capture_status,
                        "error": sc.error,
                    }
                    for sc in shot_rows
                ],
                "nmap_results": [
                    {
                        "ip_address": n.ip_address,
                        "hostname": n.hostname,
                        "host_state": n.host_state,
                        "port": n.port,
                        "protocol": n.protocol,
                        "port_state": n.port_state,
                        "service_name": n.service_name,
                        "product": n.product,
                        "version": n.version,
                        "os_name": n.os_name,
                        "os_confident": n.os_confident,
                        "xml_path": n.xml_path,
                    }
                    for n in nmap_rows
                ],
                "errors": [
                    {
                        "module_name": e.module_name,
                        "severity": e.severity,
                        "message": e.message,
                        "created_at": e.created_at.isoformat(),
                    }
                    for e in err_rows
                ],
            }

