"""Core application orchestrator binding config, scope, logging, and execution."""

from __future__ import annotations

from collections.abc import Sequence
import contextlib
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from reconflow.core.config_loader import (
    ProfileDefinition,
    ProfilesConfig,
    ScopeConfig,
    SettingsConfig,
    load_profiles,
    load_settings,
    resolve_safe_path,
    load_scope,
)
from reconflow.core.event_manager import EventManager
from reconflow.core.exceptions import (
    ConfigurationError,
    ScopeViolationError,
    StopConditionError,
    ValidationError,
)
from reconflow.core.executor import SubprocessExecutor, ToolCheckResult
from reconflow.core.logger import ScopeAuditLogger, configure_logging
from reconflow.core.models import ExecutionStatus, ModuleResult, utc_now
from reconflow.core.task_manager import RateLimiter, TaskManager, install_signal_handlers
from reconflow.database.repository import ReconRepository
from reconflow.modules.dns.dns_classifier import DnsIntelligenceModule
from reconflow.modules.dns.models import DnsAssetIntelligence
from reconflow.modules.http.live_detector import LiveHttpDetector
from reconflow.modules.http.models import HttpEndpointRecord
from reconflow.modules.network.models import NmapScanReport
from reconflow.modules.network.nmap import NetworkScanTarget, NmapScannerModule
from reconflow.modules.screenshots.capture import ScreenshotCaptureModule
from reconflow.modules.screenshots.models import ScreenshotMetadata, ViewportConfig
from reconflow.modules.subdomain.models import SubdomainRecord
from reconflow.modules.subdomain.subfinder import SubfinderModule
from reconflow.scope.scope_manager import ScopeManager

_RUN_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


class ReconFlowApp:
    """Central application wiring configuration, scope enforcement, and task controls."""

    def __init__(
        self,
        *,
        settings: SettingsConfig,
        profiles: ProfilesConfig,
        scope_config: ScopeConfig | None = None,
        workspace_root: Path | None = None,
    ) -> None:
        self.workspace_root = (workspace_root or Path.cwd()).resolve()
        self.settings = settings
        self.profiles = profiles

        self.results_dir = resolve_safe_path(
            self.workspace_root, settings.defaults.results_dir
        )
        self.results_dir.mkdir(parents=True, exist_ok=True)

        json_log_path = resolve_safe_path(
            self.workspace_root, settings.logging.json_log_file
        )
        scope_audit_path = resolve_safe_path(
            self.workspace_root, settings.logging.scope_audit_file
        )

        self.logger = configure_logging(
            level=settings.logging.level,
            json_log_path=json_log_path,
            enable_redaction=settings.logging.redact_secrets,
        )
        self.audit_logger = ScopeAuditLogger(audit_file=scope_audit_path)
        self.events = EventManager()
        self.executor = SubprocessExecutor(
            default_timeout=settings.rate_limits.subprocess_timeout_seconds
        )
        self.task_manager = TaskManager(
            max_workers=settings.execution.thread_pool_workers
        )
        self.scope_config = scope_config
        self.scope_manager = (
            ScopeManager(scope_config, audit_logger=self.audit_logger)
            if scope_config is not None
            else None
        )
        db_path = resolve_safe_path(self.workspace_root, settings.defaults.database_path)
        self.repository = ReconRepository(db_path)
        self.last_session_id: str | None = None

        # Effective rate limit respects the stricter of settings and program scope
        effective_rps = settings.rate_limits.max_requests_per_second
        if scope_config is not None:
            effective_rps = min(
                effective_rps,
                scope_config.scope.restrictions.max_requests_per_second,
            )
        self.rate_limiter = RateLimiter(effective_rps)

    @classmethod
    def from_paths(
        cls,
        *,
        settings_path: Path,
        profiles_path: Path,
        scope_path: Path | None = None,
        workspace_root: Path | None = None,
    ) -> ReconFlowApp:
        """Construct a ReconFlowApp from YAML configuration paths."""
        settings = load_settings(settings_path)
        profiles = load_profiles(profiles_path)
        scope_config = load_scope(scope_path) if scope_path is not None else None
        return cls(
            settings=settings,
            profiles=profiles,
            scope_config=scope_config,
            workspace_root=workspace_root,
        )

    def get_profile(self, name: str) -> ProfileDefinition:
        """Return a validated profile definition, enforcing non-escalation invariants."""
        profile = self.profiles.profiles.get(name)
        if profile is None:
            available = ", ".join(sorted(self.profiles.profiles.keys()))
            raise ConfigurationError(f"Unknown profile {name!r}. Available: {available}")
        return profile

    def require_scope_manager(self) -> ScopeManager:
        """Return the active ScopeManager or fail closed if none is loaded."""
        if self.scope_manager is None:
            raise ScopeViolationError(
                "No scope configuration loaded. Active operations require an authorized scope."
            )
        return self.scope_manager

    def _run_subdomain_stage(
        self,
        *,
        scope_manager: ScopeManager,
        run_dir: Path,
        norm_target: str,
        safe_run_id: str,
        program_id: int,
        sources: list[str] | None,
        exclude_sources: list[str] | None,
    ) -> tuple[ModuleResult, list[str]]:
        self.events.publish("module.started", {"module": "subfinder", "target": norm_target})
        subfinder = SubfinderModule(
            scope_manager=scope_manager,
            output_dir=run_dir,
            executor=self.executor,
            binary_path=self.settings.tools.subfinder_path,
            timeout_seconds=self.settings.rate_limits.subprocess_timeout_seconds,
            sources=sources,
            exclude_sources=exclude_sources,
        )
        sub_res = subfinder.run(norm_target)
        self.events.publish(
            "module.completed",
            {"module": "subfinder", "status": sub_res.status.value},
        )
        discovered_hosts: list[str] = []
        parsed_subs: list[SubdomainRecord] = []
        for rec in sub_res.metadata.get("records", []):
            if isinstance(rec, dict):
                parsed_subs.append(SubdomainRecord.model_validate(rec))
                if rec.get("allowed") and isinstance(rec.get("hostname"), str):
                    discovered_hosts.append(rec["hostname"])
        if parsed_subs:
            self.repository.record_subdomains(
                session_id=safe_run_id,
                program_id=program_id,
                records=parsed_subs,
            )
        return sub_res, discovered_hosts

    def _run_dns_stage(
        self,
        *,
        scope_manager: ScopeManager,
        run_dir: Path,
        norm_target: str,
        candidate_hosts: list[str],
        detect_wildcards: bool,
        safe_run_id: str,
        program_id: int,
    ) -> tuple[ModuleResult, dict[str, bool], list[str], list[NetworkScanTarget | str]]:
        self.events.publish(
            "module.started",
            {"module": "dns_intelligence", "target": norm_target, "count": len(candidate_hosts)},
        )
        dns_mod = DnsIntelligenceModule(
            scope_manager=scope_manager,
            output_dir=run_dir,
            timeout_seconds=self.settings.rate_limits.dns_timeout_seconds,
            rate_limiter=self.rate_limiter,
            cancellation=self.task_manager.cancellation,
        )
        dns_res = dns_mod.run(
            candidate_hosts,
            root_domain=norm_target,
            detect_wildcards=detect_wildcards,
        )
        self.events.publish(
            "module.completed",
            {"module": "dns_intelligence", "status": dns_res.status.value},
        )

        dns_assets: list[DnsAssetIntelligence] = []
        dns_status_map: dict[str, bool] = {}
        resolved_targets: list[str] = []
        resolved_net_targets: list[NetworkScanTarget | str] = []
        for asset in dns_res.metadata.get("assets", []):
            if not isinstance(asset, dict):
                continue
            dns_assets.append(DnsAssetIntelligence.model_validate(asset))
            host = str(asset.get("hostname") or "").lower()
            res_info = asset.get("resolution") or {}
            is_resolved = res_info.get("status") == "resolved"
            if host:
                dns_status_map[host] = bool(is_resolved)
            if not asset.get("scope_allowed") or not is_resolved:
                continue

            cname_info = asset.get("cname_analysis") or {}
            is_third_party = bool(
                asset.get("classification") == "third_party_dependency"
                or (cname_info.get("is_external") and cname_info.get("third_party_provider"))
            )
            provider = cname_info.get("third_party_provider")
            for ip_str in (res_info.get("a_records") or []) + (res_info.get("aaaa_records") or []):
                resolved_net_targets.append(
                    NetworkScanTarget(
                        ip_address=str(ip_str),
                        hostname=host or None,
                        is_third_party=is_third_party,
                        third_party_provider=str(provider) if provider else None,
                    )
                )

            if (
                asset.get("classification") == "third_party_dependency"
                and not scope_manager.restrictions.scan_third_party_infrastructure
            ):
                continue
            non_public = asset.get("non_public_ips") or []
            if any(not scope_manager.authorize_ip(ip).allowed for ip in non_public):
                continue
            resolved_targets.append(host)

        if dns_assets:
            self.repository.record_dns_intelligence(
                session_id=safe_run_id,
                program_id=program_id,
                root_domain=norm_target,
                assets=dns_assets,
            )
        return dns_res, dns_status_map, resolved_targets, resolved_net_targets

    def _run_http_stage(
        self,
        *,
        scope_manager: ScopeManager,
        run_dir: Path,
        norm_target: str,
        http_targets: list[str],
        dns_status_map: dict[str, bool],
        enable_tech_fingerprinting: bool,
        safe_run_id: str,
        program_id: int,
    ) -> tuple[ModuleResult, list[HttpEndpointRecord]]:
        self.events.publish(
            "module.started",
            {"module": "http_live_detector", "target": norm_target, "count": len(http_targets)},
        )
        http_mod = LiveHttpDetector(
            scope_manager=scope_manager,
            output_dir=run_dir,
            executor=self.executor,
            httpx_binary=self.settings.tools.httpx_path,
            max_requests_per_second=self.settings.rate_limits.max_requests_per_second,
            concurrency=self.settings.rate_limits.http_concurrency,
            timeout_seconds=self.settings.rate_limits.http_timeout_seconds,
            max_retries=self.settings.rate_limits.max_retries,
            stop_on_http_429=self.settings.execution.stop_on_http_429,
            stop_on_repeated_5xx=self.settings.execution.stop_on_repeated_5xx,
            enable_tech_fingerprinting=enable_tech_fingerprinting,
            rate_limiter=self.rate_limiter,
            cancellation=self.task_manager.cancellation,
        )
        http_res = http_mod.run(http_targets, dns_status_map=dns_status_map)
        self.events.publish(
            "module.completed",
            {"module": "http_live_detector", "status": http_res.status.value},
        )
        live_endpoints = [
            HttpEndpointRecord.model_validate(ep_dict)
            for ep_dict in http_res.metadata.get("endpoints", [])
            if isinstance(ep_dict, dict)
        ]
        if live_endpoints:
            self.repository.record_http_endpoints(
                session_id=safe_run_id,
                program_id=program_id,
                endpoints=live_endpoints,
            )
        return http_res, live_endpoints

    def _run_screenshot_stage(
        self,
        *,
        scope_manager: ScopeManager,
        run_dir: Path,
        norm_target: str,
        screenshot_inputs: Sequence[HttpEndpointRecord | str],
        safe_run_id: str,
        program_id: int,
    ) -> ModuleResult:
        self.events.publish(
            "module.started",
            {"module": "screenshots", "target": norm_target, "count": len(screenshot_inputs)},
        )
        sc_cfg = self.settings.screenshots
        sc_mod = ScreenshotCaptureModule(
            scope_manager=scope_manager,
            output_dir=run_dir,
            viewport=ViewportConfig(
                width=sc_cfg.viewport_width,
                height=sc_cfg.viewport_height,
            ),
            navigation_timeout_ms=sc_cfg.navigation_timeout_ms,
            full_page=sc_cfg.full_page,
            executable_path=sc_cfg.executable_path,
            rate_limiter=self.rate_limiter,
            cancellation=self.task_manager.cancellation,
        )
        sc_res = sc_mod.run(screenshot_inputs)
        self.events.publish(
            "module.completed",
            {"module": "screenshots", "status": sc_res.status.value},
        )
        shot_items = [
            ScreenshotMetadata.model_validate(item)
            for item in sc_res.metadata.get("screenshots", [])
            if isinstance(item, dict)
        ]
        if shot_items:
            self.repository.record_screenshots(
                session_id=safe_run_id,
                program_id=program_id,
                screenshots=shot_items,
            )
        return sc_res

    def _run_network_stage(
        self,
        *,
        scope_manager: ScopeManager,
        run_dir: Path,
        norm_target: str,
        profile: ProfileDefinition,
        profile_name: str,
        network_targets: list[NetworkScanTarget | str],
        safe_run_id: str,
    ) -> ModuleResult:
        if not scope_manager.network_scanning_enabled:
            if profile_name == "network":
                raise ScopeViolationError(
                    "Network scanning is disabled in program scope (network_scanning.enabled=false)."
                )
            now_ts = utc_now()
            return ModuleResult(
                module_name="nmap",
                status=ExecutionStatus.SKIPPED,
                started_at=now_ts,
                completed_at=now_ts,
                input_count=len(network_targets),
                success_count=0,
                failure_count=0,
                errors=["Network scanning disabled in program scope; skipped."],
            )

        self.events.publish(
            "module.started",
            {"module": "nmap", "target": norm_target, "count": len(network_targets)},
        )
        allow_os = bool(
            (profile.os_detection or self.settings.execution.enable_os_detection)
            and scope_manager.allow_network_os_detection
        )
        nmap_mod = NmapScannerModule(
            scope_manager=scope_manager,
            output_dir=run_dir,
            executor=self.executor,
            nmap_binary=self.settings.tools.nmap_path,
            timeout_seconds=self.settings.rate_limits.subprocess_timeout_seconds,
            max_rate_per_second=self.settings.rate_limits.max_requests_per_second,
        )
        nmap_res = nmap_mod.run(
            network_targets,
            service_detection=True,
            os_detection=allow_os,
        )
        self.events.publish(
            "module.completed",
            {"module": "nmap", "status": nmap_res.status.value},
        )
        report_dict = nmap_res.metadata.get("report")
        if isinstance(report_dict, dict):
            self.repository.record_nmap_report(
                session_id=safe_run_id,
                report=NmapScanReport.model_validate(report_dict),
            )
        return nmap_res

    def check_external_tools(self) -> list[ToolCheckResult]:
        """Verify availability and identity of configured external reconnaissance tools."""
        tools = self.settings.tools
        return [
            self.executor.verify_tool("subfinder", tools.subfinder_path, ["-version"]),
            self.executor.verify_tool(
                "httpx (ProjectDiscovery)",
                tools.httpx_path,
                ["-version"],
                expected_marker="projectdiscovery",
            ),
            self.executor.verify_tool("nmap", tools.nmap_path, ["--version"], expected_marker="Nmap"),
            self.executor.verify_tool("amass", tools.amass_path, ["-version"]),
            self.executor.verify_tool("whatweb", tools.whatweb_path, ["--version"]),
        ]

    def run_discovery_pipeline(
        self,
        target: str,
        profile_name: str,
        *,
        run_id: str | None = None,
        sources: list[str] | None = None,
        exclude_sources: list[str] | None = None,
    ) -> tuple[Path, dict[str, ModuleResult]]:
        """Run scope-enforced reconnaissance workflow stages for an authorized target."""
        scope_manager = self.require_scope_manager()
        if self.scope_config is None:
            raise ScopeViolationError(
                "No scope configuration loaded. Active operations require an authorized scope."
            )
        decision = scope_manager.require_authorized(scope_manager.authorize_host(target))
        norm_target = decision.normalized_target or target

        profile = self.get_profile(profile_name)
        if profile_name == "network" and not scope_manager.network_scanning_enabled:
            raise ScopeViolationError(
                "Network scanning is disabled in program scope (network_scanning.enabled=false)."
            )

        if run_id is None:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            safe_run_id = f"{norm_target}_{stamp}_{uuid.uuid4().hex[:6]}"
        else:
            if not _RUN_ID_RE.match(run_id) or run_id in {".", ".."} or ".." in run_id:
                raise ValidationError(f"Invalid run_id {run_id!r}.")
            safe_run_id = run_id

        run_dir = resolve_safe_path(self.results_dir, safe_run_id)
        run_dir.mkdir(parents=True, exist_ok=True)

        program_id, scope_id = self.repository.upsert_program_and_scope(self.scope_config)
        self.repository.create_scan_session(
            session_id=safe_run_id,
            program_id=program_id,
            scope_id=scope_id,
            target_domain=norm_target,
            profile=profile_name,
            output_dir=run_dir,
        )
        self.last_session_id = safe_run_id

        results: dict[str, ModuleResult] = {}
        candidate_hosts: list[str] = [norm_target]
        dns_status_map: dict[str, bool] = {}

        with contextlib.ExitStack() as sig_stack:
            sig_stack.enter_context(install_signal_handlers(self.task_manager.cancellation))
            try:
                if profile.subdomain_enum:
                    sub_res, discovered_hosts = self._run_subdomain_stage(
                        scope_manager=scope_manager,
                        run_dir=run_dir,
                        norm_target=norm_target,
                        safe_run_id=safe_run_id,
                        program_id=program_id,
                        sources=sources,
                        exclude_sources=exclude_sources,
                    )
                    results["subfinder"] = sub_res
                    candidate_hosts.extend(discovered_hosts)

                http_targets: list[str] = list(dict.fromkeys(candidate_hosts))
                network_targets: list[NetworkScanTarget | str] = list(dict.fromkeys(candidate_hosts))

                if profile.dns_resolution:
                    dns_res, dns_status_map, http_targets, network_targets = self._run_dns_stage(
                        scope_manager=scope_manager,
                        run_dir=run_dir,
                        norm_target=norm_target,
                        candidate_hosts=candidate_hosts,
                        detect_wildcards=profile.wildcard_detection,
                        safe_run_id=safe_run_id,
                        program_id=program_id,
                    )
                    results["dns_intelligence"] = dns_res

                live_endpoints: list[HttpEndpointRecord] = []
                if profile.http_probing:
                    http_res, live_endpoints = self._run_http_stage(
                        scope_manager=scope_manager,
                        run_dir=run_dir,
                        norm_target=norm_target,
                        http_targets=http_targets,
                        dns_status_map=dns_status_map,
                        enable_tech_fingerprinting=profile.technology_fingerprinting,
                        safe_run_id=safe_run_id,
                        program_id=program_id,
                    )
                    results["http_live_detector"] = http_res

                if profile.screenshots:
                    screenshot_inputs: Sequence[HttpEndpointRecord | str] = (
                        live_endpoints if live_endpoints else http_targets
                    )
                    results["screenshots"] = self._run_screenshot_stage(
                        scope_manager=scope_manager,
                        run_dir=run_dir,
                        norm_target=norm_target,
                        screenshot_inputs=screenshot_inputs,
                        safe_run_id=safe_run_id,
                        program_id=program_id,
                    )

                if profile.network_scanning:
                    results["nmap"] = self._run_network_stage(
                        scope_manager=scope_manager,
                        run_dir=run_dir,
                        norm_target=norm_target,
                        profile=profile,
                        profile_name=profile_name,
                        network_targets=network_targets,
                        safe_run_id=safe_run_id,
                    )

                if not results:
                    raise ConfigurationError(
                        f"Profile {profile_name!r} has no enabled ReconFlow modules."
                    )

                self.repository.record_module_errors(session_id=safe_run_id, results=results)
                statuses = {r.status for r in results.values()}
                if ExecutionStatus.FAILED in statuses and len(statuses) == 1:
                    final_status = "failed"
                elif ExecutionStatus.STOPPED in statuses:
                    final_status = "stopped"
                elif ExecutionStatus.FAILED in statuses or ExecutionStatus.PARTIAL in statuses:
                    final_status = "partial"
                else:
                    final_status = "success"
                self.repository.complete_scan_session(
                    session_id=safe_run_id,
                    status=final_status,
                )
                return run_dir, results
            except (KeyboardInterrupt, StopConditionError):
                if results:
                    self.repository.record_module_errors(session_id=safe_run_id, results=results)
                self.repository.complete_scan_session(
                    session_id=safe_run_id,
                    status="stopped",
                )
                raise
            except BaseException:
                if results:
                    self.repository.record_module_errors(session_id=safe_run_id, results=results)
                self.repository.complete_scan_session(
                    session_id=safe_run_id,
                    status="failed",
                )
                raise

    def __enter__(self) -> ReconFlowApp:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def close(self) -> None:
        """Release database pools and file logger handles cleanly."""
        self.repository.engine.dispose()
        for handler in list(self.logger.handlers):
            handler.close()
            self.logger.removeHandler(handler)

