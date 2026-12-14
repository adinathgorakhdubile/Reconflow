"""Subdomain normalization, root-domain verification, deduplication, and scope tagging."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from reconflow.core.config_loader import resolve_safe_path
from reconflow.core.exceptions import ValidationError
from reconflow.core.models import AssetClassification
from reconflow.core.validators import normalize_hostname
from reconflow.modules.subdomain.models import (
    RawSubdomainObservation,
    ScopeStatusLiteral,
    SubdomainRecord,
)
from reconflow.scope.scope_manager import ScopeManager


@dataclass
class _MergedEntry:
    root_domain: str
    sources: set[str] = field(default_factory=set)
    first_source: str = "unknown"
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)


@dataclass
class DeduplicationOutcome:
    """Output summary from subdomain deduplication and persistence."""

    records: list[SubdomainRecord]
    in_scope_hosts: list[str]
    rejected_invalid: int
    rejected_cross_domain: int
    out_of_scope_count: int
    txt_path: Path
    json_path: Path


class SubdomainDeduplicator:
    """Normalizes, verifies, deduplicates, and scope-classifies subdomain observations."""

    def __init__(self, scope_manager: ScopeManager) -> None:
        self._scope_manager = scope_manager

    def deduplicate(
        self,
        observations: list[RawSubdomainObservation],
        *,
        root_domain: str,
    ) -> tuple[list[SubdomainRecord], int, int]:
        """Deduplicate observations while preserving all discovery sources and timestamps.

        Returns (records, rejected_invalid_count, rejected_cross_domain_count).
        """
        norm_root = normalize_hostname(root_domain)
        suffix = f".{norm_root}"
        merged: dict[str, _MergedEntry] = {}
        rejected_invalid = 0
        rejected_cross_domain = 0

        for obs in observations:
            try:
                norm_host = normalize_hostname(obs.hostname)
            except ValidationError:
                rejected_invalid += 1
                continue

            # Root-domain label-boundary verification without redundant re-normalization.
            if norm_host != norm_root and not norm_host.endswith(suffix):
                rejected_cross_domain += 1
                continue

            source_name = obs.source.strip().lower() or "unknown"
            entry = merged.get(norm_host)
            if entry is None:
                merged[norm_host] = _MergedEntry(
                    root_domain=norm_root,
                    sources={source_name},
                    first_source=source_name,
                    first_seen=obs.observed_at,
                    last_seen=obs.observed_at,
                )
            else:
                entry.sources.add(source_name)
                if obs.observed_at < entry.first_seen:
                    entry.first_seen = obs.observed_at
                    entry.first_source = source_name
                if obs.observed_at > entry.last_seen:
                    entry.last_seen = obs.observed_at

        records: list[SubdomainRecord] = []
        for hostname in sorted(merged.keys()):
            item = merged[hostname]
            decision = self._scope_manager.authorize_host(hostname)
            if decision.allowed:
                scope_status: ScopeStatusLiteral = "in_scope"
            elif decision.classification == AssetClassification.THIRD_PARTY_DEPENDENCY:
                scope_status = "third_party_dependency"
            else:
                scope_status = "out_of_scope"

            records.append(
                SubdomainRecord(
                    hostname=hostname,
                    root_domain=item.root_domain,
                    discovery_source=item.first_source,
                    discovery_sources=sorted(item.sources),
                    first_seen=item.first_seen,
                    last_seen=item.last_seen,
                    scope_status=scope_status,
                    allowed=decision.allowed,
                    matched_rule=decision.matched_rule,
                    reason=decision.reason,
                )
            )

        return records, rejected_invalid, rejected_cross_domain

    def process_and_save(
        self,
        observations: list[RawSubdomainObservation],
        *,
        root_domain: str,
        output_dir: Path,
    ) -> DeduplicationOutcome:
        """Deduplicate observations and write subdomains.txt and subdomains.json."""
        records, rejected_invalid, rejected_cross_domain = self.deduplicate(
            observations, root_domain=root_domain
        )
        in_scope_hosts = [r.hostname for r in records if r.allowed]
        out_of_scope_count = sum(1 for r in records if not r.allowed)

        txt_path = resolve_safe_path(output_dir, "subdomains.txt")
        json_path = resolve_safe_path(output_dir, "subdomains.json")
        txt_path.parent.mkdir(parents=True, exist_ok=True)

        txt_content = "\n".join(in_scope_hosts) + ("\n" if in_scope_hosts else "")
        txt_path.write_text(txt_content, encoding="utf-8")

        json_payload = [record.model_dump(mode="json") for record in records]
        json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")

        return DeduplicationOutcome(
            records=records,
            in_scope_hosts=in_scope_hosts,
            rejected_invalid=rejected_invalid,
            rejected_cross_domain=rejected_cross_domain,
            out_of_scope_count=out_of_scope_count,
            txt_path=txt_path,
            json_path=json_path,
        )
