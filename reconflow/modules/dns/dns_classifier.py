"""Orchestrated DNS intelligence module combining resolution, wildcards, and CNAME analysis."""

from __future__ import annotations

import json
from pathlib import Path

from reconflow.core.config_loader import resolve_safe_path
from reconflow.core.models import AssetClassification, ExecutionStatus, ModuleResult, utc_now
from reconflow.core.task_manager import CancellationToken, RateLimiter
from reconflow.modules.base import BaseModule
from reconflow.modules.dns.cname_analyzer import CnameAnalyzer
from reconflow.modules.dns.models import DnsAssetIntelligence, WildcardZoneResult
from reconflow.modules.dns.resolver import DnsResolver
from reconflow.modules.dns.wildcard_detector import WildcardDetector
from reconflow.scope.ip_validator import is_non_public_ip, parse_ip
from reconflow.scope.scope_manager import ScopeManager


class DnsIntelligenceModule(BaseModule):
    """Runs scope-gated DNS resolution, wildcard detection, and CNAME classification."""

    name = "dns_intelligence"

    def __init__(
        self,
        *,
        scope_manager: ScopeManager,
        output_dir: Path,
        resolver: DnsResolver | None = None,
        wildcard_detector: WildcardDetector | None = None,
        timeout_seconds: float = 5.0,
        rate_limiter: RateLimiter | None = None,
        cancellation: CancellationToken | None = None,
    ) -> None:
        super().__init__(scope_manager=scope_manager, output_dir=output_dir)
        self._resolver = resolver or DnsResolver(
            scope_manager,
            timeout_seconds=timeout_seconds,
            rate_limiter=rate_limiter,
            cancellation=cancellation,
        )
        self._wildcard_detector = wildcard_detector or WildcardDetector(
            scope_manager, self._resolver
        )
        self._cname_analyzer = CnameAnalyzer(scope_manager)

    def run(
        self,
        hostnames: list[str],
        *,
        root_domain: str | None = None,
        detect_wildcards: bool = True,
    ) -> ModuleResult:
        """Resolve and classify a list of candidate hostnames."""
        started_at = utc_now()
        errors: list[str] = []
        assets: list[DnsAssetIntelligence] = []
        wildcard_zones: dict[str, WildcardZoneResult] = {}

        # Deduplicate input list while preserving order
        seen: set[str] = set()
        unique_hosts: list[str] = []
        for h in hostnames:
            key = h.strip().lower().rstrip(".")
            if key and key not in seen:
                seen.add(key)
                unique_hosts.append(h)

        if detect_wildcards and root_domain:
            root_dec = self.scope_manager.authorize_host(root_domain)
            if root_dec.allowed and root_dec.normalized_target:
                wc_res = self._wildcard_detector.detect_zone(root_dec.normalized_target)
                wildcard_zones[root_dec.normalized_target] = wc_res

        success_count = 0
        failure_count = 0

        for host in unique_hosts:
            host_decision = self.scope_manager.authorize_host(host)
            if not host_decision.allowed or host_decision.normalized_target is None:
                failure_count += 1
                res_skipped = self._resolver.resolve_host(host)
                assets.append(
                    DnsAssetIntelligence(
                        hostname=host,
                        classification=AssetClassification.OUT_OF_SCOPE,
                        resolution=res_skipped,
                        scope_allowed=False,
                        scope_reason=host_decision.reason,
                    )
                )
                continue

            norm_host = host_decision.normalized_target
            resolution = self._resolver.resolve_host(norm_host)
            cname_analysis = self._cname_analyzer.analyze(resolution)

            zone_wc = wildcard_zones.get(root_domain.lower().rstrip(".")) if root_domain else None
            wc_status = self._wildcard_detector.classify_host(resolution, zone_wc)

            non_public_ips: list[str] = []
            for ip_str in resolution.a_records + resolution.aaaa_records:
                try:
                    parsed = parse_ip(ip_str)
                    if is_non_public_ip(parsed):
                        non_public_ips.append(str(parsed))
                except ValueError:
                    continue

            # Determine accurate asset classification without over-claiming.
            if cname_analysis.is_external and cname_analysis.third_party_provider:
                classification = AssetClassification.THIRD_PARTY_DEPENDENCY
            elif resolution.status == "resolved":
                if wc_status in {"wildcard_suspected", "wildcard_uncertain"}:
                    classification = AssetClassification.UNVERIFIED
                else:
                    classification = AssetClassification.DNS_RESOLVED
            elif resolution.status in {"timeout", "dns_error"}:
                classification = AssetClassification.UNVERIFIED
                failure_count += 1
                if resolution.error_message:
                    errors.append(f"{norm_host}: {resolution.error_type} ({resolution.error_message})")
            else:
                classification = AssetClassification.UNVERIFIED

            if resolution.status in {"resolved", "nxdomain", "no_answer"}:
                success_count += 1

            assets.append(
                DnsAssetIntelligence(
                    hostname=norm_host,
                    classification=classification,
                    resolution=resolution,
                    wildcard_status=wc_status,
                    cname_analysis=cname_analysis,
                    non_public_ips=sorted(set(non_public_ips)),
                    scope_allowed=True,
                    scope_reason=host_decision.reason,
                )
            )

        raw_dns_path = resolve_safe_path(self.output_dir, "raw/dns_resolutions.json")
        raw_dns_path.parent.mkdir(parents=True, exist_ok=True)
        raw_dns_path.write_text(
            json.dumps([a.resolution.model_dump(mode="json") for a in assets], indent=2),
            encoding="utf-8",
        )

        intel_path = resolve_safe_path(self.output_dir, "dns_intelligence.json")
        intel_payload = {
            "wildcard_zones": {k: v.model_dump(mode="json") for k, v in wildcard_zones.items()},
            "assets": [a.model_dump(mode="json") for a in assets],
        }
        intel_path.write_text(json.dumps(intel_payload, indent=2), encoding="utf-8")

        if failure_count > 0 and success_count == 0 and unique_hosts:
            status = ExecutionStatus.FAILED
        elif failure_count > 0 or errors:
            status = ExecutionStatus.PARTIAL
        else:
            status = ExecutionStatus.SUCCESS

        return self._build_result(
            status=status,
            started_at=started_at,
            input_count=len(unique_hosts),
            success_count=success_count,
            failure_count=failure_count,
            errors=errors,
            output_location=intel_path,
            metadata={
                "raw_dns_path": str(raw_dns_path),
                "dns_intelligence_path": str(intel_path),
                "resolved_count": sum(1 for a in assets if a.resolution.status == "resolved"),
                "third_party_count": sum(
                    1
                    for a in assets
                    if a.classification == AssetClassification.THIRD_PARTY_DEPENDENCY
                ),
                "dangling_indicator_count": sum(
                    1
                    for a in assets
                    if a.cname_analysis is not None and a.cname_analysis.dangling_indicator
                ),
                "wildcard_zones": {k: v.model_dump(mode="json") for k, v in wildcard_zones.items()},
                "assets": [a.model_dump(mode="json") for a in assets],
            },
        )

