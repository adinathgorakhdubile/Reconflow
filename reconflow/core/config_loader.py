"""YAML configuration loading, Pydantic validation, and path confinement."""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from reconflow.core.exceptions import ConfigurationError, PathTraversalError, ValidationError
from reconflow.core.models import ScopeRuleType
from reconflow.core.validators import normalize_hostname, normalize_wildcard_domain


class RateLimitConfig(BaseModel):
    """Rate limit and timeout defaults."""

    model_config = ConfigDict(extra="forbid")

    max_requests_per_second: float = Field(default=5.0, gt=0.0, le=100.0)
    http_concurrency: int = Field(default=5, ge=1, le=50)
    http_timeout_seconds: float = Field(default=10.0, gt=0.0, le=120.0)
    dns_timeout_seconds: float = Field(default=5.0, gt=0.0, le=60.0)
    subprocess_timeout_seconds: int = Field(default=300, ge=5, le=7200)
    max_retries: int = Field(default=2, ge=0, le=5)


class DefaultsConfig(BaseModel):
    """Default workspace and profile paths."""

    model_config = ConfigDict(extra="forbid")

    profile: str = "light"
    results_dir: str = "results"
    database_path: str = "results/reconflow.db"
    passive_only_fallback: bool = True


class ExecutionConfig(BaseModel):
    """Default safety switches for execution."""

    model_config = ConfigDict(extra="forbid")

    thread_pool_workers: int = Field(default=5, ge=1, le=64)
    stop_on_http_429: bool = True
    stop_on_repeated_5xx: int = Field(default=5, ge=1, le=100)
    enable_port_scanning: bool = False
    enable_os_detection: bool = False
    enable_screenshots: bool = False


class LoggingConfig(BaseModel):
    """Logging configuration."""

    model_config = ConfigDict(extra="forbid")

    level: str = "INFO"
    json_log_file: str = "results/reconflow.jsonl"
    scope_audit_file: str = "results/scope_audit.jsonl"
    redact_secrets: bool = True

    @field_validator("level")
    @classmethod
    def validate_level(cls, value: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        upper = value.upper()
        if upper not in allowed:
            raise ValueError(f"Logging level must be one of {sorted(allowed)}")
        return upper


class ToolPathsConfig(BaseModel):
    """External tool binary paths or command names."""

    model_config = ConfigDict(extra="forbid")

    subfinder_path: str = "subfinder"
    httpx_path: str = "httpx"
    nmap_path: str = "nmap"
    amass_path: str = "amass"
    whatweb_path: str = "whatweb"


class ScreenshotsSettingsConfig(BaseModel):
    """Screenshot browser viewport and navigation timeout settings."""

    model_config = ConfigDict(extra="forbid")

    viewport_width: int = Field(default=1280, ge=320, le=3840)
    viewport_height: int = Field(default=720, ge=240, le=2160)
    navigation_timeout_ms: int = Field(default=15000, ge=1000, le=120000)
    full_page: bool = False
    executable_path: str | None = None


class SettingsConfig(BaseModel):
    """Top-level settings.yaml schema."""

    model_config = ConfigDict(extra="forbid")

    defaults: DefaultsConfig = Field(default_factory=DefaultsConfig)
    rate_limits: RateLimitConfig = Field(default_factory=RateLimitConfig)
    execution: ExecutionConfig = Field(default_factory=ExecutionConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    tools: ToolPathsConfig = Field(default_factory=ToolPathsConfig)
    screenshots: ScreenshotsSettingsConfig = Field(default_factory=ScreenshotsSettingsConfig)


class ProfileDefinition(BaseModel):
    """Execution profile capability flags."""

    model_config = ConfigDict(extra="forbid")

    description: str
    subdomain_enum: bool = False
    dns_resolution: bool = False
    wildcard_detection: bool = False
    http_probing: bool = False
    technology_fingerprinting: bool = False
    screenshots: bool = False
    network_scanning: bool = False
    os_detection: bool = False


class ProfilesConfig(BaseModel):
    """Top-level profiles.yaml schema."""

    model_config = ConfigDict(extra="forbid")

    profiles: dict[str, ProfileDefinition]


class TargetRule(BaseModel):
    """Authorized target scope inclusion rule."""

    model_config = ConfigDict(extra="forbid")

    domain: str
    type: ScopeRuleType = ScopeRuleType.WILDCARD
    allow: bool = True
    include_apex: bool = True

    @model_validator(mode="after")
    def validate_target_rule(self) -> TargetRule:
        try:
            if self.type == ScopeRuleType.EXACT:
                self.domain = normalize_hostname(self.domain)
            else:
                self.domain = normalize_wildcard_domain(self.domain)
        except ValidationError as exc:
            raise ValueError(str(exc)) from exc
        return self


class ExclusionRule(BaseModel):
    """Explicit target exclusion rule (always overrides inclusions)."""

    model_config = ConfigDict(extra="forbid")

    hostname: str
    type: ScopeRuleType = ScopeRuleType.EXACT
    allow: bool = False

    @model_validator(mode="after")
    def validate_exclusion_rule(self) -> ExclusionRule:
        if self.allow is not False:
            raise ValueError("Exclusion rules must have allow=false.")
        try:
            if self.type == ScopeRuleType.EXACT and not self.hostname.strip().startswith("*."):
                self.hostname = normalize_hostname(self.hostname)
            else:
                # Allow '*.sub.example.com' or type='wildcard'
                self.type = ScopeRuleType.WILDCARD
                self.hostname = normalize_wildcard_domain(self.hostname)
        except ValidationError as exc:
            raise ValueError(str(exc)) from exc
        return self


class NetworkScanningConfig(BaseModel):
    """Network scanning authorization boundaries (disabled by default)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    authorized_cidrs: list[str] = Field(default_factory=list)
    allowed_ports: list[int] = Field(default_factory=list)
    allow_udp: bool = False
    allow_os_detection: bool = False

    @field_validator("authorized_cidrs")
    @classmethod
    def validate_cidrs(cls, cidrs: list[str]) -> list[str]:
        normalized: list[str] = []
        for raw in cidrs:
            try:
                net = ipaddress.ip_network(raw.strip(), strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR block {raw!r}: {exc}") from exc
            normalized.append(str(net))
        return normalized

    @field_validator("allowed_ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        for port in ports:
            if port < 1 or port > 65535:
                raise ValueError(f"Port out of range (1-65535): {port}")
        return sorted(set(ports))


class ScopeRestrictionsConfig(BaseModel):
    """Operational and protocol guardrails for a program."""

    model_config = ConfigDict(extra="forbid")

    max_requests_per_second: float = Field(default=5.0, gt=0.0, le=100.0)
    follow_out_of_scope_redirects: bool = False
    scan_third_party_infrastructure: bool = False
    allowed_protocols: list[str] = Field(default_factory=lambda: ["http", "https"])
    allowed_ports: list[int] = Field(default_factory=lambda: [80, 443])
    authorized_ip_cidrs: list[str] = Field(default_factory=list)

    @field_validator("authorized_ip_cidrs")
    @classmethod
    def validate_authorized_ip_cidrs(cls, cidrs: list[str]) -> list[str]:
        """Validate CIDR blocks explicitly authorized for HTTP/host IP targets."""
        normalized: list[str] = []
        for raw in cidrs:
            try:
                net = ipaddress.ip_network(raw.strip(), strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR block {raw!r}: {exc}") from exc
            normalized.append(str(net))
        return normalized

    @field_validator("allowed_protocols")
    @classmethod
    def validate_protocols(cls, protocols: list[str]) -> list[str]:
        if not protocols:
            raise ValueError("allowed_protocols cannot be empty.")
        allowed = {"http", "https"}
        normalized: list[str] = []
        for proto in protocols:
            low = proto.strip().lower()
            if low not in allowed:
                raise ValueError(f"Unsupported protocol {proto!r}; allowed: {sorted(allowed)}")
            if low not in normalized:
                normalized.append(low)
        return normalized

    @field_validator("allowed_ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        if not ports:
            raise ValueError("allowed_ports cannot be empty.")
        for port in ports:
            if port < 1 or port > 65535:
                raise ValueError(f"Port out of range (1-65535): {port}")
        return sorted(set(ports))


class ScopeDefinition(BaseModel):
    """Program scope definition block."""

    model_config = ConfigDict(extra="forbid")

    program: str = Field(min_length=1, max_length=200)
    targets: list[TargetRule] = Field(default_factory=list)
    exclusions: list[ExclusionRule] = Field(default_factory=list)
    network_scanning: NetworkScanningConfig = Field(default_factory=NetworkScanningConfig)
    restrictions: ScopeRestrictionsConfig = Field(default_factory=ScopeRestrictionsConfig)

    @model_validator(mode="after")
    def reject_conflicting_target_rules(self) -> ScopeDefinition:
        """Reject contradictory allow=True and allow=False rules on identical (domain, type)."""
        seen: dict[tuple[str, ScopeRuleType], bool] = {}
        for rule in self.targets:
            key = (rule.domain, rule.type)
            prev = seen.get(key)
            if prev is not None and prev != rule.allow:
                raise ValueError(
                    f"Conflicting allow={prev} and allow={rule.allow} target rules for "
                    f"{rule.domain!r} ({rule.type.value})."
                )
            seen[key] = rule.allow
        return self


class ScopeConfig(BaseModel):
    """Top-level scope YAML document schema."""

    model_config = ConfigDict(extra="forbid")

    scope: ScopeDefinition


def resolve_safe_path(base_dir: Path, relative_or_child_path: str | Path) -> Path:
    """Resolve a path strictly inside base_dir, raising PathTraversalError on escape."""
    raw_str = str(relative_or_child_path)
    if "\x00" in raw_str:
        raise PathTraversalError("Path contains null byte.")

    base_resolved = base_dir.resolve()
    candidate = Path(relative_or_child_path)
    if candidate.is_absolute():
        resolved = candidate.resolve()
    else:
        resolved = (base_resolved / candidate).resolve()

    if resolved != base_resolved and not resolved.is_relative_to(base_resolved):
        raise PathTraversalError(
            f"Path {relative_or_child_path!r} escapes authorized directory {base_resolved}."
        )
    return resolved


def load_yaml_dict(path: Path) -> dict[str, Any]:
    """Load a YAML file safely and ensure the root object is a mapping."""
    if not path.is_file():
        raise ConfigurationError(f"Configuration file not found: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigurationError(f"Failed to parse YAML file {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigurationError(f"YAML root in {path} must be a mapping/dictionary.")
    return data


def load_settings(path: Path) -> SettingsConfig:
    """Load and validate settings.yaml."""
    data = load_yaml_dict(path)
    try:
        return SettingsConfig.model_validate(data)
    except Exception as exc:  # pydantic.ValidationError
        raise ConfigurationError(f"Invalid settings configuration in {path}: {exc}") from exc


def load_profiles(path: Path) -> ProfilesConfig:
    """Load and validate profiles.yaml."""
    data = load_yaml_dict(path)
    try:
        return ProfilesConfig.model_validate(data)
    except Exception as exc:
        raise ConfigurationError(f"Invalid profiles configuration in {path}: {exc}") from exc


def load_scope(path: Path) -> ScopeConfig:
    """Load and validate a program scope YAML file."""
    data = load_yaml_dict(path)
    try:
        return ScopeConfig.model_validate(data)
    except Exception as exc:
        raise ConfigurationError(f"Invalid scope configuration in {path}: {exc}") from exc


PACKAGE_CONFIG_TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "config_templates"
REPO_CONFIG_DIR = Path(__file__).resolve().parents[2] / "config"


def global_config_dir() -> Path:
    """Return user-level global configuration directory (~/.config/reconflow)."""
    return Path.home() / ".config" / "reconflow"


def resolve_default_config_path(
    filename: str,
    explicit_path: Path | None = None,
    *,
    workspace_root: Path | None = None,
) -> Path:
    """Resolve settings.yaml or profiles.yaml with explicit -> workspace -> global -> built-in precedence."""
    if explicit_path is not None:
        return explicit_path

    root = (workspace_root or Path.cwd()).resolve()
    candidates = [
        root / "config" / filename,
        global_config_dir() / filename,
        PACKAGE_CONFIG_TEMPLATES_DIR / filename,
        REPO_CONFIG_DIR / filename,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


def save_scope(scope_config: ScopeConfig, path: Path) -> None:
    """Persist a validated ScopeConfig cleanly to YAML."""
    payload = scope_config.model_dump(mode="json")
    path.parent.mkdir(parents=True, exist_ok=True)
    dumped = yaml.safe_dump(payload, sort_keys=False, default_flow_style=False)
    path.write_text(dumped, encoding="utf-8")


def build_scope_config(
    *,
    program: str,
    wildcard_targets: Sequence[str] = (),
    exact_targets: Sequence[str] = (),
    exclusions: Sequence[str] = (),
    include_apex: bool = True,
    allow_empty_targets: bool = False,
) -> ScopeConfig:
    """Build and validate a safe-by-default ScopeConfig from target and exclusion inputs."""
    targets: list[TargetRule] = []
    seen_targets: set[tuple[str, ScopeRuleType]] = set()
    for raw in wildcard_targets:
        cleaned = raw.strip()
        if not cleaned:
            continue
        try:
            rule = TargetRule(
                domain=cleaned,
                type=ScopeRuleType.WILDCARD,
                allow=True,
                include_apex=include_apex,
            )
        except Exception as exc:
            raise ConfigurationError(f"Invalid wildcard target {raw!r}: {exc}") from exc
        key = (rule.domain, rule.type)
        if key not in seen_targets:
            seen_targets.add(key)
            targets.append(rule)

    for raw in exact_targets:
        cleaned = raw.strip()
        if not cleaned:
            continue
        try:
            rule = TargetRule(
                domain=cleaned,
                type=ScopeRuleType.EXACT,
                allow=True,
                include_apex=True,
            )
        except Exception as exc:
            raise ConfigurationError(f"Invalid exact target {raw!r}: {exc}") from exc
        key = (rule.domain, rule.type)
        if key not in seen_targets:
            seen_targets.add(key)
            targets.append(rule)

    if not targets and not allow_empty_targets:
        raise ConfigurationError("At least one authorized target must be provided.")

    excl_rules: list[ExclusionRule] = []
    seen_excl: set[tuple[str, ScopeRuleType]] = set()
    for raw in exclusions:
        cleaned = raw.strip()
        if not cleaned:
            continue
        rule_type = (
            ScopeRuleType.WILDCARD if cleaned.startswith("*.") else ScopeRuleType.EXACT
        )
        try:
            excl = ExclusionRule(hostname=cleaned, type=rule_type, allow=False)
        except Exception as exc:
            raise ConfigurationError(f"Invalid exclusion {raw!r}: {exc}") from exc
        key = (excl.hostname, excl.type)
        if key not in seen_excl:
            seen_excl.add(key)
            excl_rules.append(excl)

    try:
        return ScopeConfig(
            scope=ScopeDefinition(
                program=program,
                targets=targets,
                exclusions=excl_rules,
                network_scanning=NetworkScanningConfig(enabled=False),
            )
        )
    except Exception as exc:
        raise ConfigurationError(f"Invalid scope configuration: {exc}") from exc

