"""Wildcard DNS detector using multiple unpredictable probes."""

from __future__ import annotations

import secrets
from typing import Callable

from reconflow.modules.dns.models import (
    DnsHostResolution,
    WildcardSubdomainStatus,
    WildcardZoneResult,
)
from reconflow.modules.dns.resolver import DnsResolver
from reconflow.scope.hostname_matcher import normalize_hostname
from reconflow.scope.scope_manager import ScopeManager


def _default_label_generator() -> str:
    """Generate an unpredictable 16-hex-char subdomain label."""
    return f"rf-wc-{secrets.token_hex(8)}"


class WildcardDetector:
    """Detects wildcard DNS behavior without discarding uncertain subdomains."""

    def __init__(
        self,
        scope_manager: ScopeManager,
        resolver: DnsResolver,
        *,
        num_probes: int = 3,
        label_generator: Callable[[], str] | None = None,
    ) -> None:
        if num_probes < 2:
            raise ValueError("num_probes must be at least 2 to compare wildcard responses.")
        self._scope_manager = scope_manager
        self._resolver = resolver
        self._num_probes = num_probes
        self._label_generator = label_generator or _default_label_generator

    def detect_zone(self, zone: str) -> WildcardZoneResult:
        """Probe multiple unpredictable subdomains under zone to identify wildcard behavior."""
        norm_zone = normalize_hostname(zone)
        probes: list[str] = []
        seen_labels: set[str] = set()
        while len(probes) < self._num_probes:
            label = self._label_generator().strip().lower()
            if not label or label in seen_labels:
                continue
            seen_labels.add(label)
            candidate = f"{label}.{norm_zone}"
            # Scope-first invariant: each generated probe must pass ScopeManager.
            if self._scope_manager.authorize_host(candidate).allowed:
                probes.append(candidate)
            else:
                return WildcardZoneResult(
                    zone=norm_zone,
                    wildcard_detected=False,
                    confidence="none",
                    probes_sent=0,
                    probes_resolved=0,
                    notes=f"Zone {norm_zone} probe {candidate} denied by scope.",
                )

        signatures: list[tuple[tuple[str, ...], tuple[str, ...]]] = []
        all_ips: set[str] = set()
        all_cnames: set[str] = set()

        for probe in probes:
            res = self._resolver.resolve_host(probe, record_types=("A", "AAAA", "CNAME"))
            ips = tuple(sorted(set(res.a_records + res.aaaa_records)))
            cnames = tuple(sorted(set(res.cname_records)))
            if ips or cnames:
                signatures.append((ips, cnames))
                all_ips.update(ips)
                all_cnames.update(cnames)

        resolved_count = len(signatures)
        if resolved_count == 0:
            return WildcardZoneResult(
                zone=norm_zone,
                wildcard_detected=False,
                confidence="none",
                probes_sent=len(probes),
                probes_resolved=0,
                probe_hostnames=probes,
                notes="No random wildcard probes resolved.",
            )

        unique_signatures = set(signatures)
        if resolved_count == len(probes) and len(unique_signatures) == 1:
            return WildcardZoneResult(
                zone=norm_zone,
                wildcard_detected=True,
                confidence="high",
                probes_sent=len(probes),
                probes_resolved=resolved_count,
                probe_hostnames=probes,
                baseline_ips=sorted(all_ips),
                baseline_cnames=sorted(all_cnames),
                notes="All unpredictable probes returned identical DNS answers.",
            )

        return WildcardZoneResult(
            zone=norm_zone,
            wildcard_detected=True,
            confidence="uncertain",
            probes_sent=len(probes),
            probes_resolved=resolved_count,
            probe_hostnames=probes,
            baseline_ips=sorted(all_ips),
            baseline_cnames=sorted(all_cnames),
            notes=(
                "Partial or inconsistent random probe responses; marked uncertain for manual review."
            ),
        )

    @staticmethod
    def classify_host(
        resolution: DnsHostResolution,
        zone_result: WildcardZoneResult | None,
    ) -> WildcardSubdomainStatus:
        """Classify a subdomain against a detected zone wildcard without discarding it."""
        if zone_result is None or not zone_result.wildcard_detected:
            return "non_wildcard" if resolution.status == "resolved" else "not_applicable"

        host_ips = set(resolution.a_records + resolution.aaaa_records)
        host_cnames = set(resolution.cname_records)
        if not host_ips and not host_cnames:
            return "not_applicable"

        baseline_ips = set(zone_result.baseline_ips)
        baseline_cnames = set(zone_result.baseline_cnames)

        matches_baseline = bool(
            (host_ips and host_ips.issubset(baseline_ips))
            or (host_cnames and host_cnames.issubset(baseline_cnames))
        )
        if matches_baseline:
            if zone_result.confidence == "high":
                return "wildcard_suspected"
            return "wildcard_uncertain"

        if zone_result.confidence == "uncertain":
            return "wildcard_uncertain"
        return "non_wildcard"

