"""Redirect and URL boundary validation for HTTP reconnaissance."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING
from urllib.parse import urljoin

from reconflow.core.models import AssetClassification, ScopeDecision

if TYPE_CHECKING:
    from reconflow.scope.scope_manager import ScopeManager

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


class RedirectValidator:
    """Validates HTTP redirect destinations against ScopeManager rules."""

    def __init__(self, scope_manager: ScopeManager) -> None:
        self._scope_manager = scope_manager

    def validate_redirect(self, source_url: str, location: str) -> ScopeDecision:
        """Resolve and authorize a redirect Location relative to source_url."""
        if not isinstance(location, str) or not location.strip():
            return self._scope_manager.record_external_denial(
                target=str(location),
                reason="Redirect Location header is empty.",
            )

        raw_loc = location.strip()
        if _CONTROL_CHAR_RE.search(raw_loc):
            return self._scope_manager.record_external_denial(
                target=raw_loc,
                reason="Redirect Location contains control characters.",
            )

        if raw_loc.startswith("\\") or raw_loc.startswith("/\\"):
            return self._scope_manager.record_external_denial(
                target=raw_loc,
                reason="Redirect Location contains ambiguous backslash prefix.",
            )

        source_decision = self._scope_manager.authorize_url(source_url)
        if not source_decision.allowed:
            return self._scope_manager.record_external_denial(
                target=raw_loc,
                reason=f"Source URL for redirect is not authorized: {source_decision.reason}",
            )

        resolved_url = urljoin(source_decision.normalized_target or source_url, raw_loc)
        decision = self._scope_manager.authorize_url(
            resolved_url,
            is_redirect=True,
            source_url=source_url,
        )
        if not decision.allowed:
            return ScopeDecision(
                target=resolved_url,
                normalized_target=decision.normalized_target,
                allowed=False,
                classification=AssetClassification.OUT_OF_SCOPE,
                reason=f"Out-of-scope redirect blocked: {decision.reason}",
                matched_rule=decision.matched_rule,
                is_third_party=decision.is_third_party,
            )
        return decision
