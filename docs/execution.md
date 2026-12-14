# Execution Profiles & Safety Controls

## Profiles (`config/profiles.yaml`)

| Profile | Subdomain Enum | DNS & Wildcards | HTTP Probing | Screenshots | Network Scan |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `passive` | Yes | No | No | No | No |
| `light` | Yes | Yes | Yes | No | No |
| `visual` | No | Yes | Yes | Yes | No |
| `network` | No | Yes | No | No | Yes (requires scope opt-in) |
| `full` | Yes | Yes | Yes | Yes | Yes (skipped if disabled in scope) |

> **Important**: A profile never overrides `ScopeManager` rules, exclusions, or `network_scanning.enabled`.

## Rate Limiting & Stop Conditions

- **Rate Limit**: Enforces `min(settings.rate_limits.max_requests_per_second, scope.restrictions.max_requests_per_second)` (default `5.0` rps).
- **HTTP `429`**: Halts HTTP probing immediately (`ExecutionStatus.STOPPED`) when `stop_on_http_429` is enabled.
- **Repeated `5xx`**: Halts HTTP probing after `stop_on_repeated_5xx` consecutive server errors.
- **Cancellation**: `SIGINT`/`SIGTERM` sets the cooperative `CancellationToken`, cleanly halting subsequent DNS queries, HTTP requests, and screenshot captures at module checkpoints and recording `stopped` status in SQLite. Currently running `subfinder` / `httpx` / `nmap` child subprocesses run until completion or their configured `subprocess_timeout_seconds`.

