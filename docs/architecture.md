# ReconFlow Architecture

ReconFlow uses a modular, scope-first architecture designed to prevent accidental out-of-scope testing and silent tool failures.

## Layers

1. **CLI (`reconflow/cli/app.py`)**: Typer command groups (`init`, `config`, `scope`, `target`, `tools`, `scan`, `assets`, `history`, `compare`, `report`).
2. **Core (`reconflow/core/`)**:
   - `application.py`: Orchestrates configuration loading, rate limiting (`RateLimiter`), cooperative cancellation (`CancellationToken`, `SIGINT`/`SIGTERM` handlers), event publishing (`EventManager`), module pipelines, and SQLite persistence.
   - `config_loader.py`: Strict Pydantic v2 YAML validation (`extra="forbid"`) and `resolve_safe_path` traversal confinement.
   - `executor.py`: `SubprocessExecutor` enforcing `shell=False`, argument validation, timeouts, and binary identity verification (e.g., distinguishing ProjectDiscovery `httpx` from Python `httpx`).
   - `logger.py`: Rich console + JSONL logging with credential/cookie/token redaction and append-only `scope_audit.jsonl`.
3. **Scope Gatekeeper (`reconflow/scope/`)**:
   - `ScopeManager` evaluates every hostname, URL, IPv4/IPv6 address, port, and redirect hop before any active operation occurs.
4. **Reconnaissance Modules (`reconflow/modules/`)**:
   - `subdomain/`: `SubfinderModule`, `SubdomainDeduplicator`.
   - `dns/`: `DnsResolver`, `WildcardDetector`, `CnameAnalyzer`, `DnsIntelligenceModule`.
   - `http/`: `LiveHttpDetector`, `RedirectAnalyzer`, `TechnologyDetector`, `metadata`.
   - `screenshots/`: `PlaywrightBrowserManager`, `ScreenshotCaptureModule`, `ScreenshotIndex`.
   - `network/`: `NmapScannerModule`, `NmapXmlParser`, `service_detection`, `os_detection`.
5. **Persistence & Reporting (`reconflow/database/`, `reconflow/reporting/`)**:
   - SQLAlchemy 2.0 + SQLite non-destructive history, session diffing (`AssetChangeDetector`), and offline JSON/CSV/TXT/HTML/XML report generation.

