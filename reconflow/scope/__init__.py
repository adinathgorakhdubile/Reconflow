"""Scope enforcement package for ReconFlow."""

from reconflow.scope.exclusion_manager import ExclusionManager
from reconflow.scope.hostname_matcher import (
    is_ip_literal,
    match_exact,
    match_wildcard,
    normalize_hostname,
    normalize_wildcard_domain,
)
from reconflow.scope.ip_validator import IPValidator, is_non_public_ip, parse_ip
from reconflow.scope.redirect_validator import RedirectValidator
from reconflow.scope.scope_manager import ScopeManager
from reconflow.scope.url_parser import parse_and_validate_url

__all__ = [
    "ExclusionManager",
    "IPValidator",
    "RedirectValidator",
    "ScopeManager",
    "is_ip_literal",
    "is_non_public_ip",
    "match_exact",
    "match_wildcard",
    "normalize_hostname",
    "normalize_wildcard_domain",
    "parse_and_validate_url",
    "parse_ip",
]
