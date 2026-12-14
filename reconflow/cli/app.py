"""ReconFlow Typer command-line interface."""

from __future__ import annotations

import csv
import json
import shutil
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from reconflow import __version__
from reconflow.core.application import ReconFlowApp
from reconflow.core.config_loader import (
    ExclusionRule,
    TargetRule,
    build_scope_config,
    load_profiles,
    load_scope,
    load_settings,
    resolve_default_config_path,
    resolve_safe_path,
    save_scope,
)
from reconflow.core.exceptions import ConfigurationError, ReconFlowError, ScopeViolationError
from reconflow.core.executor import SubprocessExecutor
from reconflow.core.models import ExecutionStatus, ScopeRuleType
from reconflow.core.validators import normalize_hostname, normalize_wildcard_domain
from reconflow.database.history import AssetChangeDetector
from reconflow.database.repository import ReconRepository
from reconflow.reporting.csv_report import sanitize_csv_cell
from reconflow.reporting.manager import generate_session_reports
from reconflow.scope.scope_manager import ScopeManager

app = typer.Typer(
    name="reconflow",
    help="ReconFlow: Modular Bug Bounty Reconnaissance & Asset Intelligence Framework.",
    no_args_is_help=True,
)
scope_app = typer.Typer(help="Validate and inspect program authorization scope.")
target_app = typer.Typer(help="Manage authorized targets in a scope configuration.")
exclusion_app = typer.Typer(help="Manage explicit out-of-scope exclusions in a scope configuration.")
config_app = typer.Typer(help="Validate ReconFlow configuration files.")
tools_app = typer.Typer(help="Inspect availability of external security tools.")
assets_app = typer.Typer(help="Query and export discovered assets.")
history_app = typer.Typer(help="Inspect historical scan sessions.")
report_app = typer.Typer(help="Generate reconnaissance assessment reports.")

app.add_typer(scope_app, name="scope")
app.add_typer(target_app, name="target")
app.add_typer(exclusion_app, name="exclusion")
app.add_typer(config_app, name="config")
app.add_typer(tools_app, name="tools")
app.add_typer(assets_app, name="assets")
app.add_typer(history_app, name="history")
app.add_typer(report_app, name="report")

console = Console()


@app.callback(invoke_without_command=True)
def version_callback(
    version: bool = typer.Option(False, "--version", "-V", help="Show ReconFlow version and exit."),
) -> None:
    """ReconFlow global CLI options."""
    if version:
        console.print(f"ReconFlow v{__version__}")
        raise typer.Exit(code=0)


@app.command("init")
def init_workspace(
    directory: Path = typer.Option(Path("."), "--dir", help="Workspace directory to initialize."),
    force: bool = typer.Option(False, "--force", help="Overwrite existing config/scope.yaml if present."),
    program: Optional[str] = typer.Option(
        None, "--program", help="Program name for clean config/scope.yaml (skips example rules)."
    ),
    targets: Optional[list[str]] = typer.Option(
        None, "--target", "-t", help="Wildcard authorized target domain (repeatable)."
    ),
    exact_targets: Optional[list[str]] = typer.Option(
        None, "--exact-target", help="Exact authorized hostname (repeatable)."
    ),
    exclusions: Optional[list[str]] = typer.Option(
        None, "--exclude", "-e", help="Excluded hostname or '*.sub.domain' pattern (repeatable)."
    ),
    include_apex: bool = typer.Option(
        True, "--include-apex/--no-include-apex", help="Include apex domain for wildcard targets."
    ),
) -> None:
    """Initialize ReconFlow runtime directories and program scope configuration."""
    root = directory.resolve()
    config_dir = root / "config"
    results_dir = root / "results"
    try:
        config_dir.mkdir(parents=True, exist_ok=True)
        results_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        console.print(f"[red]Failed to initialize workspace {root}:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    package_templates = Path(__file__).resolve().parents[1] / "config_templates"
    repo_config = Path(__file__).resolve().parents[2] / "config"
    template_source = (
        package_templates
        if (package_templates / "scope.example.yaml").is_file()
        else repo_config
    )

    for cfg_name in ("settings.yaml", "profiles.yaml", "scope.example.yaml"):
        dst_cfg = config_dir / cfg_name
        src_cfg = template_source / cfg_name
        if not dst_cfg.exists() and src_cfg.is_file():
            shutil.copyfile(src_cfg, dst_cfg)

    active_scope = config_dir / "scope.yaml"
    explicit_mode = bool(program or targets or exact_targets or exclusions)
    if explicit_mode:
        if active_scope.exists() and not force:
            console.print(
                f"[red]Scope file already exists:[/red] {active_scope} (use --force to overwrite)"
            )
            raise typer.Exit(code=1)
        wildcard_list = list(targets or [])
        exact_list = list(exact_targets or [])
        fallback_name = (
            wildcard_list[0]
            if wildcard_list
            else (exact_list[0] if exact_list else root.name)
        )
        prog_name = (program or "").strip() or fallback_name
        try:
            scope_cfg = build_scope_config(
                program=prog_name,
                wildcard_targets=wildcard_list,
                exact_targets=exact_list,
                exclusions=exclusions or [],
                include_apex=include_apex,
                allow_empty_targets=not (wildcard_list or exact_list),
            )
            save_scope(scope_cfg, active_scope)
        except (ReconFlowError, ValueError) as exc:
            console.print(f"[red]Failed to create scope:[/red] {exc}")
            raise typer.Exit(code=1) from exc
        console.print(
            f"[green]Initialized[/green] {active_scope} for program [bold]{prog_name}[/bold] "
            f"(targets={len(scope_cfg.scope.targets)}, exclusions={len(scope_cfg.scope.exclusions)})"
        )
    else:
        example_scope = config_dir / "scope.example.yaml"
        if example_scope.is_file():
            if not active_scope.exists() or force:
                shutil.copyfile(example_scope, active_scope)
                console.print(f"[green]Initialized[/green] {active_scope} from {example_scope.name}")
                console.print(
                    "[dim]Tip: pass --program and --target to skip example rules next time.[/dim]"
                )
            else:
                console.print(f"[yellow]Kept existing[/yellow] {active_scope} (use --force to overwrite)")
        else:
            console.print(f"[yellow]Note:[/yellow] No {example_scope} found; created {results_dir}")

    console.print(f"[green]Workspace ready:[/green] {root}")


@config_app.command("validate")
def validate_config(
    settings_file: Optional[Path] = typer.Option(
        None, "--settings", help="Path to settings.yaml (auto-resolves workspace/global/defaults)."
    ),
    profiles_file: Optional[Path] = typer.Option(
        None, "--profiles", help="Path to profiles.yaml (auto-resolves workspace/global/defaults)."
    ),
) -> None:
    """Validate settings.yaml and profiles.yaml schemas."""
    resolved_settings = resolve_default_config_path("settings.yaml", settings_file)
    resolved_profiles = resolve_default_config_path("profiles.yaml", profiles_file)
    try:
        settings = load_settings(resolved_settings)
        profiles = load_profiles(resolved_profiles)
    except ReconFlowError as exc:
        console.print(f"[red]Configuration validation failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        f"[green]Valid settings:[/green] {resolved_settings} "
        f"(default profile={settings.defaults.profile}, "
        f"rps={settings.rate_limits.max_requests_per_second})"
    )
    console.print(
        f"[green]Valid profiles:[/green] {resolved_profiles} "
        f"({', '.join(sorted(profiles.profiles.keys()))})"
    )


@scope_app.command("validate")
def validate_scope(
    file: Path = typer.Option(..., "--file", "-f", help="Path to program scope YAML file."),
    check_host: Optional[str] = typer.Option(
        None, "--check-host", help="Optional hostname to test against this scope."
    ),
    check_url: Optional[str] = typer.Option(
        None, "--check-url", help="Optional URL to test against this scope."
    ),
    check_ip: Optional[str] = typer.Option(
        None, "--check-ip", help="Optional IPv4/IPv6 address to test against this scope."
    ),
) -> None:
    """Validate a scope YAML file and optionally evaluate sample targets."""
    try:
        scope_cfg = load_scope(file)
    except ReconFlowError as exc:
        console.print(f"[red]Scope validation failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    manager = ScopeManager(scope_cfg)
    scope = scope_cfg.scope
    console.print(f"[green]Valid scope[/green] for program: [bold]{scope.program}[/bold]")
    console.print(
        f"Targets: {len(scope.targets)} | Exclusions: {len(scope.exclusions)} | "
        f"Network scanning enabled: {scope.network_scanning.enabled}"
    )

    checks = []
    if check_host:
        checks.append(("host", manager.authorize_host(check_host)))
    if check_url:
        checks.append(("url", manager.authorize_url(check_url)))
    if check_ip:
        checks.append(
            (
                "ip",
                manager.authorize_ip(
                    check_ip, for_network_scan=scope.network_scanning.enabled
                ),
            )
        )

    if checks:
        table = Table(title="Scope Evaluation Results")
        table.add_column("Kind")
        table.add_column("Target")
        table.add_column("Allowed")
        table.add_column("Classification")
        table.add_column("Reason")
        all_allowed = True
        for kind, decision in checks:
            if not decision.allowed:
                all_allowed = False
            status_str = "[green]ALLOW[/green]" if decision.allowed else "[red]DENY[/red]"
            table.add_row(
                kind,
                decision.target,
                status_str,
                decision.classification.value,
                decision.reason,
            )
        console.print(table)
        if not all_allowed:
            raise typer.Exit(code=2)


@scope_app.command("show")
def show_scope(
    file: Path = typer.Option(
        Path("config/scope.yaml"), "--file", "-f", help="Path to program scope YAML file."
    ),
) -> None:
    """Display configured program scope targets, exclusions, and restrictions."""
    try:
        scope_cfg = load_scope(file)
    except ReconFlowError as exc:
        console.print(f"[red]Failed to load scope:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    scope = scope_cfg.scope
    console.print(f"[bold]Program:[/bold] {scope.program} ({file})")
    console.print(
        f"Max RPS: {scope.restrictions.max_requests_per_second} | "
        f"Protocols: {', '.join(scope.restrictions.allowed_protocols)} | "
        f"Network scanning enabled: {scope.network_scanning.enabled}"
    )

    tgt_table = Table(title="Authorized Targets")
    tgt_table.add_column("Domain")
    tgt_table.add_column("Type")
    tgt_table.add_column("Allow")
    tgt_table.add_column("Include Apex")
    for t in scope.targets:
        tgt_table.add_row(t.domain, t.type.value, str(t.allow), str(t.include_apex))
    console.print(tgt_table)

    excl_table = Table(title="Exclusions")
    excl_table.add_column("Hostname / Pattern")
    excl_table.add_column("Type")
    for e in scope.exclusions:
        excl_table.add_row(e.hostname, e.type.value)
    console.print(excl_table)


@target_app.command("add")
def add_target(
    domain: str = typer.Argument(..., help="Authorized domain or exact hostname to add."),
    scope_file: Path = typer.Option(
        Path("config/scope.yaml"), "--scope-file", "-f", help="Path to program scope YAML."
    ),
    rule_type: ScopeRuleType = typer.Option(
        ScopeRuleType.WILDCARD, "--type", "-t", help="Matching rule type (wildcard or exact)."
    ),
    include_apex: bool = typer.Option(
        True, "--include-apex/--no-include-apex", help="Include root apex domain for wildcard rules."
    ),
) -> None:
    """Validate and register an authorized target domain into a scope YAML file."""
    try:
        scope_cfg = load_scope(scope_file)
        new_rule = TargetRule(
            domain=domain,
            type=rule_type,
            allow=True,
            include_apex=include_apex,
        )
    except (ReconFlowError, ValueError) as exc:
        console.print(f"[red]Failed to add target:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    existing = [
        t
        for t in scope_cfg.scope.targets
        if t.domain == new_rule.domain and t.type == new_rule.type
    ]
    if existing:
        console.print(
            f"[yellow]Target already present:[/yellow] {new_rule.domain} ({new_rule.type.value})"
        )
        raise typer.Exit(code=0)

    scope_cfg.scope.targets.append(new_rule)
    save_scope(scope_cfg, scope_file)
    console.print(
        f"[green]Added target[/green] {new_rule.domain} ({new_rule.type.value}) to {scope_file}"
    )


@target_app.command("remove")
def remove_target(
    domain: str = typer.Argument(..., help="Target domain or hostname to remove."),
    scope_file: Path = typer.Option(
        Path("config/scope.yaml"), "--scope-file", "-f", help="Path to program scope YAML."
    ),
    rule_type: Optional[ScopeRuleType] = typer.Option(
        None, "--type", "-t", help="Optional matching rule type filter (wildcard or exact)."
    ),
) -> None:
    """Remove a target rule from a scope YAML file."""
    try:
        scope_cfg = load_scope(scope_file)
        norm = (
            normalize_wildcard_domain(domain)
            if rule_type == ScopeRuleType.WILDCARD or domain.strip().startswith("*.")
            else normalize_hostname(domain)
        )
    except (ReconFlowError, ValueError) as exc:
        console.print(f"[red]Failed to remove target:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    before = len(scope_cfg.scope.targets)
    scope_cfg.scope.targets = [
        t
        for t in scope_cfg.scope.targets
        if not (t.domain == norm and (rule_type is None or t.type == rule_type))
    ]
    removed = before - len(scope_cfg.scope.targets)
    if removed == 0:
        console.print(f"[yellow]Target not found:[/yellow] {norm}")
        raise typer.Exit(code=1)
    save_scope(scope_cfg, scope_file)
    console.print(f"[green]Removed {removed} target rule(s) for[/green] {norm} from {scope_file}")


@exclusion_app.command("add")
def add_exclusion(
    hostname: str = typer.Argument(..., help="Hostname or '*.sub.domain' pattern to exclude."),
    scope_file: Path = typer.Option(
        Path("config/scope.yaml"), "--scope-file", "-f", help="Path to program scope YAML."
    ),
    rule_type: ScopeRuleType = typer.Option(
        ScopeRuleType.EXACT, "--type", "-t", help="Matching rule type (exact or wildcard)."
    ),
) -> None:
    """Validate and register an out-of-scope exclusion in a scope YAML file."""
    try:
        scope_cfg = load_scope(scope_file)
        new_excl = ExclusionRule(hostname=hostname, type=rule_type, allow=False)
    except (ReconFlowError, ValueError) as exc:
        console.print(f"[red]Failed to add exclusion:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    existing = [
        e
        for e in scope_cfg.scope.exclusions
        if e.hostname == new_excl.hostname and e.type == new_excl.type
    ]
    if existing:
        console.print(
            f"[yellow]Exclusion already present:[/yellow] {new_excl.hostname} ({new_excl.type.value})"
        )
        raise typer.Exit(code=0)

    scope_cfg.scope.exclusions.append(new_excl)
    save_scope(scope_cfg, scope_file)
    console.print(
        f"[green]Added exclusion[/green] {new_excl.hostname} ({new_excl.type.value}) to {scope_file}"
    )


@exclusion_app.command("remove")
def remove_exclusion(
    hostname: str = typer.Argument(..., help="Excluded hostname or pattern to remove."),
    scope_file: Path = typer.Option(
        Path("config/scope.yaml"), "--scope-file", "-f", help="Path to program scope YAML."
    ),
    rule_type: Optional[ScopeRuleType] = typer.Option(
        None, "--type", "-t", help="Optional rule type filter (exact or wildcard)."
    ),
) -> None:
    """Remove an exclusion rule from a scope YAML file."""
    try:
        scope_cfg = load_scope(scope_file)
        norm = (
            normalize_wildcard_domain(hostname)
            if rule_type == ScopeRuleType.WILDCARD or hostname.strip().startswith("*.")
            else normalize_hostname(hostname)
        )
    except (ReconFlowError, ValueError) as exc:
        console.print(f"[red]Failed to remove exclusion:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    before = len(scope_cfg.scope.exclusions)
    scope_cfg.scope.exclusions = [
        e
        for e in scope_cfg.scope.exclusions
        if not (e.hostname == norm and (rule_type is None or e.type == rule_type))
    ]
    removed = before - len(scope_cfg.scope.exclusions)
    if removed == 0:
        console.print(f"[yellow]Exclusion not found:[/yellow] {norm}")
        raise typer.Exit(code=1)
    save_scope(scope_cfg, scope_file)
    console.print(f"[green]Removed {removed} exclusion rule(s) for[/green] {norm} from {scope_file}")


@tools_app.command("check")
def check_tools(
    settings_file: Optional[Path] = typer.Option(
        None, "--settings", help="Path to settings.yaml (auto-resolves workspace/global/defaults)."
    ),
) -> None:
    """Verify external reconnaissance binaries and Python Playwright availability."""
    resolved_settings = resolve_default_config_path("settings.yaml", settings_file)
    try:
        settings = load_settings(resolved_settings)
    except ReconFlowError as exc:
        console.print(f"[red]Failed to load settings:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    executor = SubprocessExecutor()
    tools = settings.tools
    results = [
        executor.verify_tool("subfinder", tools.subfinder_path, ["-version"]),
        executor.verify_tool(
            "httpx (ProjectDiscovery)",
            tools.httpx_path,
            ["-version"],
            expected_marker="projectdiscovery",
        ),
        executor.verify_tool("nmap", tools.nmap_path, ["--version"], expected_marker="Nmap"),
        executor.verify_tool("amass", tools.amass_path, ["-version"]),
        executor.verify_tool("whatweb", tools.whatweb_path, ["--version"]),
    ]

    table = Table(title="ReconFlow External Tool Verification")
    table.add_column("Tool")
    table.add_column("Resolved Path")
    table.add_column("Verified")
    table.add_column("Version / Notes")

    for item in results:
        verified_badge = "[green]YES[/green]" if item.verified else "[red]NO[/red]"
        notes = item.version_output or (item.error or "")
        if item.error and item.version_output:
            notes = f"{item.version_output} ({item.error})"
        table.add_row(
            item.name,
            item.resolved_path or item.configured_path,
            verified_badge,
            notes,
        )

    try:
        import importlib.util

        pw_installed = importlib.util.find_spec("playwright") is not None
    except Exception:
        pw_installed = False

    table.add_row(
        "playwright (Python)",
        "python package",
        "[green]YES[/green]" if pw_installed else "[yellow]MISSING[/yellow]",
        "Installed" if pw_installed else "Install optional 'visual' extra for Phase 4",
    )
    console.print(table)


@app.command("scan")
def scan_command(
    target: str = typer.Argument(..., help="Target domain or hostname to scan."),
    profile: str = typer.Option("passive", "--profile", "-p", help="Execution profile name."),
    scope_file: Path = typer.Option(
        Path("config/scope.yaml"), "--scope-file", "-f", help="Program scope YAML file."
    ),
    settings_file: Optional[Path] = typer.Option(
        None, "--settings", help="Path to settings.yaml (auto-resolves workspace/global/defaults)."
    ),
    profiles_file: Optional[Path] = typer.Option(
        None, "--profiles", help="Path to profiles.yaml (auto-resolves workspace/global/defaults)."
    ),
    in_scope: Optional[list[str]] = typer.Option(
        None,
        "--in-scope",
        help="Quickly authorize wildcard domain(s) and create config/scope.yaml when absent.",
    ),
    exact_scope: Optional[list[str]] = typer.Option(
        None,
        "--exact-scope",
        help="Quickly authorize exact hostname(s) and create config/scope.yaml when absent.",
    ),
    exclusions: Optional[list[str]] = typer.Option(
        None,
        "--exclude",
        "-e",
        help="Excluded hostname or '*.sub.domain' pattern when bootstrapping scope.",
    ),
    program: Optional[str] = typer.Option(
        None, "--program", help="Program name when bootstrapping scope with --in-scope."
    ),
    sources: Optional[str] = typer.Option(
        None, "--sources", help="Comma-separated passive Subfinder sources to include."
    ),
    exclude_sources: Optional[str] = typer.Option(
        None, "--exclude-sources", help="Comma-separated passive Subfinder sources to exclude."
    ),
) -> None:
    """Execute a scope-validated reconnaissance workflow."""
    resolved_settings = resolve_default_config_path("settings.yaml", settings_file)
    resolved_profiles = resolve_default_config_path("profiles.yaml", profiles_file)

    try:
        inline_mode = bool(in_scope or exact_scope or exclusions or program)
        if inline_mode:
            if profile.strip().lower() == "network":
                raise ScopeViolationError(
                    "Network scanning cannot be authorized via inline --in-scope flags; "
                    "configure network_scanning.enabled=true explicitly in scope.yaml."
                )
            if not (in_scope or exact_scope):
                raise ConfigurationError(
                    "--exclude/--program on scan require --in-scope or --exact-scope."
                )
            if scope_file.exists():
                raise ConfigurationError(
                    f"Refusing to overwrite existing scope file {scope_file} via --in-scope. "
                    "Omit --in-scope to scan using it, or update rules via 'reconflow target' / 'reconflow exclusion'."
                )
            wildcards = list(in_scope or [])
            exacts = list(exact_scope or [])
            prog_name = (program or "").strip() or (wildcards[0] if wildcards else exacts[0])
            scope_cfg = build_scope_config(
                program=prog_name,
                wildcard_targets=wildcards,
                exact_targets=exacts,
                exclusions=exclusions or [],
                include_apex=True,
            )
            save_scope(scope_cfg, scope_file)
            console.print(
                f"[green]Initialized scope[/green] {scope_file} for program [bold]{prog_name}[/bold]"
            )

        with ReconFlowApp.from_paths(
            settings_path=resolved_settings,
            profiles_path=resolved_profiles,
            scope_path=scope_file,
            workspace_root=Path.cwd(),
        ) as rf_app:
            rf_app.get_profile(profile)
            src_list = [s.strip() for s in sources.split(",") if s.strip()] if sources else None
            excl_list = (
                [s.strip() for s in exclude_sources.split(",") if s.strip()]
                if exclude_sources
                else None
            )
            run_dir, results = rf_app.run_discovery_pipeline(
                target,
                profile,
                sources=src_list,
                exclude_sources=excl_list,
            )
            last_session_id = rf_app.last_session_id
    except ReconFlowError as exc:
        console.print(f"[red]Scan aborted (scope/config error):[/red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title=f"ReconFlow Execution Summary ({target} | profile={profile})")
    table.add_column("Module")
    table.add_column("Status")
    table.add_column("Input")
    table.add_column("Success")
    table.add_column("Failed")
    table.add_column("Output")

    any_failed = False
    for mod_name, res in results.items():
        if res.status == ExecutionStatus.FAILED:
            any_failed = True
        table.add_row(
            mod_name,
            res.status.value,
            str(res.input_count),
            str(res.success_count),
            str(res.failure_count),
            res.output_location or "-",
        )
    console.print(table)
    if last_session_id:
        console.print(f"Session ID: [bold]{last_session_id}[/bold]")
    console.print(f"Artifacts saved under: [bold]{run_dir}[/bold]")

    if any_failed:
        raise typer.Exit(code=1)


def _open_repository(settings_file: Path | None) -> ReconRepository:
    settings = load_settings(resolve_default_config_path("settings.yaml", settings_file))
    db_path = resolve_safe_path(Path.cwd(), settings.defaults.database_path)
    return ReconRepository(db_path)


@assets_app.command("list")
def assets_list(
    program: Optional[str] = typer.Option(None, "--program", help="Filter by program name."),
    classification: Optional[str] = typer.Option(
        None, "--classification", help="Filter by asset classification."
    ),
    settings_file: Optional[Path] = typer.Option(
        None, "--settings", help="Path to settings.yaml (auto-resolves workspace/global/defaults)."
    ),
) -> None:
    """List recorded assets and first/last-seen timestamps from SQLite."""
    repo: ReconRepository | None = None
    try:
        repo = _open_repository(settings_file)
        rows = repo.list_assets(program_name=program, classification=classification)
    except ReconFlowError as exc:
        console.print(f"[red]Failed to query assets:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        if repo is not None:
            repo.engine.dispose()

    if not rows:
        console.print("[yellow]No tracked assets found in database.[/yellow]")
        return

    table = Table(title="Tracked ReconFlow Assets")
    table.add_column("Program")
    table.add_column("Hostname")
    table.add_column("Scope Status")
    table.add_column("Classification")
    table.add_column("Sources")
    table.add_column("First Seen")
    table.add_column("Last Seen")
    for row in rows:
        table.add_row(
            row["program"],
            row["hostname"],
            row["scope_status"],
            row["classification"],
            ",".join(row["discovery_sources"]),
            row["first_seen"],
            row["last_seen"],
        )
    console.print(table)


@assets_app.command("export")
def assets_export(
    fmt: str = typer.Option("csv", "--format", help="Export format (csv or json)."),
    output: Optional[Path] = typer.Option(
        None, "--output", "-o", help="Output file path inside workspace."
    ),
    program: Optional[str] = typer.Option(None, "--program", help="Filter by program name."),
    settings_file: Optional[Path] = typer.Option(
        None, "--settings", help="Path to settings.yaml (auto-resolves workspace/global/defaults)."
    ),
) -> None:
    """Export recorded assets to CSV or JSON."""
    fmt_low = fmt.strip().lower()
    if fmt_low not in {"csv", "json"}:
        console.print(f"[red]Unsupported export format:[/red] {fmt!r} (choose csv or json)")
        raise typer.Exit(code=1)

    repo: ReconRepository | None = None
    try:
        repo = _open_repository(settings_file)
        rows = repo.list_assets(program_name=program)
        settings = load_settings(resolve_default_config_path("settings.yaml", settings_file))
        results_dir = resolve_safe_path(Path.cwd(), settings.defaults.results_dir)
        results_dir.mkdir(parents=True, exist_ok=True)
        out_path = (
            resolve_safe_path(Path.cwd(), output)
            if output is not None
            else resolve_safe_path(results_dir, f"assets_export.{fmt_low}")
        )
    except ReconFlowError as exc:
        console.print(f"[red]Export failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        if repo is not None:
            repo.engine.dispose()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    if fmt_low == "json":
        out_path.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    else:
        fieldnames = [
            "program",
            "hostname",
            "root_domain",
            "discovery_source",
            "discovery_sources",
            "scope_status",
            "classification",
            "first_seen",
            "last_seen",
            "last_session_id",
        ]
        with out_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            for row in rows:
                flat = dict(row)
                flat["discovery_sources"] = ",".join(row.get("discovery_sources", []))
                writer.writerow({k: sanitize_csv_cell(flat.get(k, "")) for k in fieldnames})

    console.print(f"[green]Exported {len(rows)} assets to[/green] {out_path}")


@history_app.command("list")
def history_list(
    program: Optional[str] = typer.Option(None, "--program", help="Filter by program name."),
    limit: int = typer.Option(25, "--limit", help="Maximum sessions to display."),
    settings_file: Optional[Path] = typer.Option(
        None, "--settings", help="Path to settings.yaml (auto-resolves workspace/global/defaults)."
    ),
) -> None:
    """List historical reconnaissance sessions."""
    repo: ReconRepository | None = None
    try:
        repo = _open_repository(settings_file)
        rows = repo.list_sessions(program_name=program, limit=limit)
    except ReconFlowError as exc:
        console.print(f"[red]Failed to query history:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        if repo is not None:
            repo.engine.dispose()

    if not rows:
        console.print("[yellow]No historical scan sessions found.[/yellow]")
        return

    table = Table(title="ReconFlow Scan History")
    table.add_column("Session ID")
    table.add_column("Program")
    table.add_column("Target")
    table.add_column("Profile")
    table.add_column("Status")
    table.add_column("Started At")
    for row in rows:
        table.add_row(
            row["session_id"],
            row["program"],
            row["target_domain"],
            row["profile"],
            row["status"],
            row["started_at"],
        )
    console.print(table)


@app.command("compare")
def compare_sessions(
    old: str = typer.Option(..., "--old", help="Baseline session ID."),
    new: str = typer.Option(..., "--new", help="Comparison session ID."),
    settings_file: Optional[Path] = typer.Option(
        None, "--settings", help="Path to settings.yaml (auto-resolves workspace/global/defaults)."
    ),
) -> None:
    """Compare two reconnaissance sessions for added, removed, and changed assets."""
    repo: ReconRepository | None = None
    try:
        repo = _open_repository(settings_file)
        detector = AssetChangeDetector(repo)
        diff = detector.compare_sessions(old, new, persist=True)
    except ReconFlowError as exc:
        console.print(f"[red]Comparison failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        if repo is not None:
            repo.engine.dispose()

    console.print(
        f"[bold]Session Comparison[/bold] ({diff.old_session_id} -> {diff.new_session_id}): "
        f"added={diff.added_count}, removed={diff.removed_count}, changed={diff.changed_count}"
    )
    if not diff.changes:
        console.print("[green]No asset changes detected between sessions.[/green]")
        return

    table = Table(title="Detected Asset Changes")
    table.add_column("Change")
    table.add_column("Asset Type")
    table.add_column("Asset Key")
    table.add_column("Old Value")
    table.add_column("New Value")
    for ch in diff.changes:
        table.add_row(
            ch.change_type,
            ch.asset_type,
            ch.asset_key,
            str(ch.old_value) if ch.old_value is not None else "-",
            str(ch.new_value) if ch.new_value is not None else "-",
        )
    console.print(table)


@report_app.command("generate")
def report_generate(
    session_id: str = typer.Argument(..., help="Session ID to generate reports for."),
    fmt: str = typer.Option(
        "all", "--format", "-f", help="Report format: all, json, csv, txt, or html."
    ),
    compare_with: Optional[str] = typer.Option(
        None, "--compare-with", help="Optional baseline session ID for diff sections."
    ),
    output_dir: Optional[Path] = typer.Option(
        None, "--output-dir", "-o", help="Report output directory inside workspace."
    ),
    settings_file: Optional[Path] = typer.Option(
        None, "--settings", help="Path to settings.yaml (auto-resolves workspace/global/defaults)."
    ),
) -> None:
    """Generate JSON, CSV, TXT, and HTML dashboard reports for a scan session."""
    repo: ReconRepository | None = None
    try:
        settings = load_settings(resolve_default_config_path("settings.yaml", settings_file))
        repo = _open_repository(settings_file)
        results_dir = resolve_safe_path(Path.cwd(), settings.defaults.results_dir)
        target_dir = (
            resolve_safe_path(Path.cwd(), output_dir)
            if output_dir is not None
            else resolve_safe_path(results_dir, f"reports/{session_id}")
        )
        generated = generate_session_reports(
            repo,
            session_id,
            output_dir=target_dir,
            fmt=fmt,
            baseline_session_id=compare_with,
        )
    except ReconFlowError as exc:
        console.print(f"[red]Report generation failed:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        if repo is not None:
            repo.engine.dispose()

    table = Table(title=f"Generated Reports for {session_id}")
    table.add_column("Format")
    table.add_column("Files")
    for kind, paths in generated.items():
        table.add_row(kind, ", ".join(str(p) for p in paths))
    console.print(table)


def main() -> None:
    """CLI entrypoint."""
    app()

