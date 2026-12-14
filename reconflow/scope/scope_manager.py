"""Central ScopeManager enforcing fail-closed authorization for every ReconFlow action."""

from __future__ import annotations

import threading
from collections import deque
from typing import TYPE_CHECKING

from reconflow.core.exceptions import ScopeViolationError, ValidationError
from reconflow.core.logger import ScopeAuditLogger
from reconflow.core.models import AssetClassification, ScopeDecision, ScopeRuleType
from reconflow.core.validators import (
    is_ip_literal,
    normalize_hostname,
    normalize_wildcard_domain,
)
from reconflow.scope.exclusion_manager import ExclusionManager
from reconflow.scope.ip_validator import IPValidator
from reconflow.scope.redirect_validator import RedirectValidator
from reconflow.scope.url_parser import parse_and_validate_url

if TYPE_CHECKING:
    from reconflow.core.config_loader import (
        ScopeConfig,
        ScopeDefinition,
        ScopeRestrictionsConfig,
    )


class ScopeManager:
    """Single authoritative gatekeeper governing all host, URL, IP, port, and redirect checks."""

    def __init__(
        self,
        scope_config: ScopeConfig,
        *,
        audit_logger: ScopeAuditLogger | None = None,
        max_audit_history: int = 5000,
    ) -> None:
        self._config = scope_config
        self._scope: ScopeDefinition = scope_config.scope
        self._exclusions = ExclusionManager(self._scope.exclusions)
        self._ip_validator = IPValidator(
            self._scope.network_scanning,
            scan_third_party_infrastructure=self._scope.restrictions.scan_third_party_infrastructure,
            authorized_ip_cidrs=self._scope.restrictions.authorized_ip_cidrs,
        )
        self._redirect_validator = RedirectValidator(self)
        self._audit_logger = audit_logger or ScopeAuditLogger()
        self._audit_lock = threading.Lock()
        self._audit_history: deque[ScopeDecision] = deque(maxlen=max(100, max_audit_history))

        # Pre-normalize static target rules for O(1) exact and fast boundary checks
        self._deny_exact: set[str] = set()
        self._deny_wildcard: list[tuple[str, bool]] = []
        self._allow_exact: set[str] = set()
        self._allow_wildcard: list[tuple[str, bool]] = []
        for rule in self._scope.targets:
            if rule.type == ScopeRuleType.EXACT:
                norm = normalize_hostname(rule.domain)
                if rule.allow:
                    self._allow_exact.add(norm)
                else:
                    self._deny_exact.add(norm)
            else:
                norm = normalize_wildcard_domain(rule.domain)
                if rule.allow:
                    self._allow_wildcard.append((norm, rule.include_apex))
                else:
                    self._deny_wildcard.append((norm, rule.include_apex))

    @property
    def program_name(self) -> str:
        """Return the configured bug bounty / assessment program name."""
        return self._scope.program

    @property
    def restrictions(self) -> ScopeRestrictionsConfig:
        """Return program operational restrictions."""
        return self._scope.restrictions

    @property
    def network_scanning_enabled(self) -> bool:
        """Return True only when explicit network scanning authorization is enabled."""
        return self._scope.network_scanning.enabled

    @property
    def allow_network_os_detection(self) -> bool:
        """Return True only when both network scanning and OS detection are permitted."""
        return bool(
            self._scope.network_scanning.enabled
            and self._scope.network_scanning.allow_os_detection
        )

    @property
    def allowed_network_ports(self) -> list[int]:
        """Return a copy of authorized network scanning TCP/UDP ports."""
        return list(self._scope.network_scanning.allowed_ports)

    @property
    def allow_network_udp(self) -> bool:
        """Return True only when UDP scanning is explicitly authorized."""
        return bool(
            self._scope.network_scanning.enabled and self._scope.network_scanning.allow_udp
        )

    @property
    def audit_history(self) -> list[ScopeDecision]:
        """Return a bounded copy of recent recorded scope decisions."""
        with self._audit_lock:
            return list(self._audit_history)

    def _emit(self, decision: ScopeDecision) -> ScopeDecision:
        with self._audit_lock:
            self._audit_history.append(decision)
        self._audit_logger.record(decision)
        return decision

    def record_external_denial(
        self,
        *,
        target: str,
        reason: str,
        is_third_party: bool = False,
    ) -> ScopeDecision:
        """Record and return an explicit denial decision."""
        classification = (
            AssetClassification.THIRD_PARTY_DEPENDENCY
            if is_third_party
            else AssetClassification.OUT_OF_SCOPE
        )
        return self._emit(
            ScopeDecision(
                target=target,
                normalized_target=None,
                allowed=False,
                classification=classification,
                reason=reason,
                matched_rule=None,
                is_third_party=is_third_party,
            )
        )

    @staticmethod
    def _match_wildcard_norm(normalized: str, base: str, include_apex: bool) -> bool:
        if normalized == base:
            return include_apex
        return normalized.endswith(f".{base}")

    def authorize_host(
        self,
        hostname: str,
        *,
        is_third_party: bool = False,
        third_party_provider: str | None = None,
    ) -> ScopeDecision:
        """Authorize a hostname against exclusions, third-party policy, and target rules."""
        if not isinstance(hostname, str) or not hostname.strip():
            return self._emit(
                ScopeDecision(
                    target=str(hostname),
                    allowed=False,
                    classification=AssetClassification.OUT_OF_SCOPE,
                    reason="Empty or invalid hostname target.",
                )
            )

        if is_ip_literal(hostname):
            return self.authorize_ip(
                hostname,
                for_network_scan=False,
                is_shared_infra=is_third_party,
                third_party_provider=third_party_provider,
            )

        try:
            normalized = normalize_hostname(hostname)
        except ValidationError as exc:
            return self._emit(
                ScopeDecision(
                    target=hostname,
                    allowed=False,
                    classification=AssetClassification.OUT_OF_SCOPE,
                    reason=f"Invalid hostname syntax: {exc}",
                )
            )

        # 1. Explicit exclusions ALWAYS override inclusions.
        excluded, excl_rule = self._exclusions.is_excluded_normalized(normalized)
        if excluded:
            return self._emit(
                ScopeDecision(
                    target=hostname,
                    normalized_target=normalized,
                    allowed=False,
                    classification=AssetClassification.OUT_OF_SCOPE,
                    reason="Hostname matches explicit exclusion rule.",
                    matched_rule=excl_rule,
                )
            )

        # 2. Third-party / external CNAME dependency protection.
        if is_third_party and not self._scope.restrictions.scan_third_party_infrastructure:
            provider_note = f" ({third_party_provider})" if third_party_provider else ""
            return self._emit(
                ScopeDecision(
                    target=hostname,
                    normalized_target=normalized,
                    allowed=False,
                    classification=AssetClassification.THIRD_PARTY_DEPENDENCY,
                    reason=(
                        f"Third-party infrastructure{provider_note} scanning is disabled by policy."
                    ),
                    is_third_party=True,
                )
            )

        # 3. Check deny rules in targets.
        if normalized in self._deny_exact:
            return self._emit(
                ScopeDecision(
                    target=hostname,
                    normalized_target=normalized,
                    allowed=False,
                    classification=AssetClassification.OUT_OF_SCOPE,
                    reason="Hostname matched explicit deny target rule.",
                    matched_rule=f"target:deny:exact:{normalized}",
                )
            )
        for base, include_apex in self._deny_wildcard:
            if self._match_wildcard_norm(normalized, base, include_apex):
                return self._emit(
                    ScopeDecision(
                        target=hostname,
                        normalized_target=normalized,
                        allowed=False,
                        classification=AssetClassification.OUT_OF_SCOPE,
                        reason="Hostname matched explicit deny target rule.",
                        matched_rule=f"target:deny:wildcard:{base}",
                    )
                )

        # 4. Evaluate exact inclusions before wildcard inclusions.
        if normalized in self._allow_exact:
            return self._emit(
                ScopeDecision(
                    target=hostname,
                    normalized_target=normalized,
                    allowed=True,
                    classification=AssetClassification.DISCOVERED,
                    reason="Hostname matched exact inclusion rule.",
                    matched_rule=f"target:exact:{normalized}",
                    is_third_party=is_third_party,
                )
            )

        for base, include_apex in self._allow_wildcard:
            if self._match_wildcard_norm(normalized, base, include_apex):
                return self._emit(
                    ScopeDecision(
                        target=hostname,
                        normalized_target=normalized,
                        allowed=True,
                        classification=AssetClassification.DISCOVERED,
                        reason="Hostname matched wildcard inclusion rule on label boundary.",
                        matched_rule=f"target:wildcard:*.{base}",
                        is_third_party=is_third_party,
                    )
                )

        # 5. Fail closed.
        return self._emit(
            ScopeDecision(
                target=hostname,
                normalized_target=normalized,
                allowed=False,
                classification=AssetClassification.OUT_OF_SCOPE,
                reason="Hostname is not within authorized scope.",
                is_third_party=is_third_party,
            )
        )

    def authorize_ip(
        self,
        ip_str: str,
        *,
        for_network_scan: bool = False,
        is_shared_infra: bool = False,
        third_party_provider: str | None = None,
    ) -> ScopeDecision:
        """Authorize an IPv4 or IPv6 address against authorized CIDRs and infrastructure rules."""
        allowed, normalized, reason, matched_rule = self._ip_validator.validate_ip(
            ip_str,
            for_network_scan=for_network_scan,
            is_shared_infra=is_shared_infra,
        )
        if not allowed and is_shared_infra:
            provider_note = f" ({third_party_provider})" if third_party_provider else ""
            classification = AssetClassification.THIRD_PARTY_DEPENDENCY
            reason = f"{reason}{provider_note}"
        elif allowed:
            classification = AssetClassification.DNS_RESOLVED
        else:
            classification = AssetClassification.OUT_OF_SCOPE

        return self._emit(
            ScopeDecision(
                target=ip_str,
                normalized_target=normalized,
                allowed=allowed,
                classification=classification,
                reason=reason,
                matched_rule=matched_rule,
                is_third_party=is_shared_infra,
            )
        )

    def authorize_resolved_ip(
        self,
        hostname: str,
        resolved_ip: str,
        *,
        is_shared_infra: bool = False,
    ) -> ScopeDecision:
        """Validate a resolved connection IP immediately before socket connect (TOCTOU guard)."""
        allowed, normalized_ip, reason = self._ip_validator.validate_resolved_socket_ip(
            resolved_ip, is_shared_infra=is_shared_infra
        )
        return self._emit(
            ScopeDecision(
                target=f"{hostname}->{resolved_ip}",
                normalized_target=normalized_ip,
                allowed=allowed,
                classification=(
                    AssetClassification.DNS_RESOLVED
                    if allowed
                    else AssetClassification.OUT_OF_SCOPE
                ),
                reason=reason,
                is_third_party=is_shared_infra,
            )
        )

    def authorize_port(
        self,
        port: int,
        *,
        protocol: str = "http",
        for_network_scan: bool = False,
    ) -> ScopeDecision:
        """Authorize a port and protocol for HTTP interaction or network scanning."""
        if for_network_scan:
            allowed, detail = self._ip_validator.is_port_allowed_for_network(port, protocol)
            return self._emit(
                ScopeDecision(
                    target=f"{port}/{protocol}",
                    normalized_target=f"{port}/{protocol.lower()}",
                    allowed=allowed,
                    classification=(
                        AssetClassification.UNVERIFIED
                        if allowed
                        else AssetClassification.OUT_OF_SCOPE
                    ),
                    reason=detail if not allowed else "Network port authorized.",
                    matched_rule=detail if allowed else None,
                )
            )

        proto = protocol.strip().lower()
        if proto not in self._scope.restrictions.allowed_protocols:
            return self._emit(
                ScopeDecision(
                    target=f"{port}/{protocol}",
                    allowed=False,
                    classification=AssetClassification.OUT_OF_SCOPE,
                    reason=f"Protocol {proto!r} is not in allowed_protocols.",
                )
            )
        if port not in self._scope.restrictions.allowed_ports:
            return self._emit(
                ScopeDecision(
                    target=f"{port}/{protocol}",
                    allowed=False,
                    classification=AssetClassification.OUT_OF_SCOPE,
                    reason=f"Port {port} is not in scope restrictions.allowed_ports.",
                )
            )
        return self._emit(
            ScopeDecision(
                target=f"{port}/{protocol}",
                normalized_target=f"{port}/{proto}",
                allowed=True,
                classification=AssetClassification.UNVERIFIED,
                reason="Protocol and port authorized for HTTP probing.",
                matched_rule=f"restriction:port:{port}/{proto}",
            )
        )

    def authorize_url(
        self,
        url: str,
        *,
        is_redirect: bool = False,
        source_url: str | None = None,
    ) -> ScopeDecision:
        """Authorize a full URL (scheme, port, absence of credentials, and canonical host/IP)."""
        valid, normalized_url, host, _, err = parse_and_validate_url(
            url,
            allowed_protocols=self._scope.restrictions.allowed_protocols,
            allowed_ports=self._scope.restrictions.allowed_ports,
        )
        if not valid or host is None or normalized_url is None:
            return self._emit(
                ScopeDecision(
                    target=url,
                    normalized_target=normalized_url,
                    allowed=False,
                    classification=AssetClassification.OUT_OF_SCOPE,
                    reason=err,
                )
            )

        host_decision = self.authorize_host(host)
        if not host_decision.allowed:
            return self._emit(
                ScopeDecision(
                    target=url,
                    normalized_target=normalized_url,
                    allowed=False,
                    classification=host_decision.classification,
                    reason=host_decision.reason,
                    matched_rule=host_decision.matched_rule,
                    is_third_party=host_decision.is_third_party,
                )
            )

        classification = (
            AssetClassification.REDIRECTED if is_redirect else AssetClassification.UNVERIFIED
        )
        note = (
            f"Redirect destination from {source_url} authorized."
            if is_redirect and source_url
            else "URL scheme, port, and host authorized."
        )
        return self._emit(
            ScopeDecision(
                target=url,
                normalized_target=normalized_url,
                allowed=True,
                classification=classification,
                reason=note,
                matched_rule=host_decision.matched_rule,
                is_third_party=host_decision.is_third_party,
            )
        )

    def authorize_redirect(self, source_url: str, location: str) -> ScopeDecision:
        """Validate a redirect Location header against source_url and program scope."""
        return self._redirect_validator.validate_redirect(source_url, location)

    def authorize_network_target(
        self,
        hostname: str | None,
        resolved_ips: list[str],
        ports: list[int],
        *,
        protocol: str = "tcp",
        is_third_party: bool = False,
        third_party_provider: str | None = None,
    ) -> list[ScopeDecision]:
        """Authorize a full network-scan target (network flag, host, IPs, and ports)."""
        decisions: list[ScopeDecision] = []
        if not self._scope.network_scanning.enabled:
            decisions.append(
                self.record_external_denial(
                    target=hostname or ",".join(resolved_ips) or "unknown",
                    reason="Network scanning is disabled in scope configuration.",
                )
            )
            return decisions

        if hostname is not None:
            host_dec = self.authorize_host(
                hostname,
                is_third_party=is_third_party,
                third_party_provider=third_party_provider,
            )
            decisions.append(host_dec)
            if not host_dec.allowed:
                return decisions

        if not resolved_ips:
            decisions.append(
                self.record_external_denial(
                    target=hostname or "unresolved",
                    reason="Cannot authorize network scan without resolved authorized IP addresses.",
                )
            )
            return decisions

        for ip_addr in resolved_ips:
            decisions.append(
                self.authorize_ip(
                    ip_addr,
                    for_network_scan=True,
                    is_shared_infra=is_third_party,
                    third_party_provider=third_party_provider,
                )
            )

        for port in ports:
            decisions.append(
                self.authorize_port(port, protocol=protocol, for_network_scan=True)
            )

        return decisions

    @staticmethod
    def require_authorized(decision: ScopeDecision) -> ScopeDecision:
        """Raise ScopeViolationError if a ScopeDecision is not allowed."""
        if not decision.allowed:
            raise ScopeViolationError(
                f"Scope violation for {decision.target!r}: {decision.reason}"
            )
        return decision
