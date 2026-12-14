"""Exclusion rule evaluation for ReconFlow scope enforcement."""

from __future__ import annotations

from typing import TYPE_CHECKING

from reconflow.core.exceptions import ValidationError
from reconflow.core.models import ScopeRuleType
from reconflow.core.validators import normalize_hostname, normalize_wildcard_domain

if TYPE_CHECKING:
    from reconflow.core.config_loader import ExclusionRule


class ExclusionManager:
    """Evaluates explicit host and wildcard exclusion rules with pre-normalized patterns."""

    def __init__(self, exclusions: list[ExclusionRule]) -> None:
        self._exact_exclusions: set[str] = set()
        self._wildcard_exclusions: list[str] = []
        for rule in exclusions:
            if rule.type == ScopeRuleType.EXACT:
                self._exact_exclusions.add(normalize_hostname(rule.hostname))
            elif rule.type == ScopeRuleType.WILDCARD:
                self._wildcard_exclusions.append(normalize_wildcard_domain(rule.hostname))

    def is_excluded_normalized(self, normalized_host: str) -> tuple[bool, str | None]:
        """Check an already-normalized hostname against exclusion rules."""
        if normalized_host in self._exact_exclusions:
            return True, f"exclusion:exact:{normalized_host}"
        for base in self._wildcard_exclusions:
            if normalized_host == base or normalized_host.endswith(f".{base}"):
                return True, f"exclusion:wildcard:*.{base}"
        return False, None

    def is_excluded(self, hostname: str) -> tuple[bool, str | None]:
        """Return (True, rule_description) if hostname matches any exclusion rule."""
        try:
            normalized = normalize_hostname(hostname)
        except ValidationError:
            return False, None
        return self.is_excluded_normalized(normalized)
