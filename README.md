<div align="center">

```text
 ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗███████╗██╗      ██████╗ ██╗    ██╗
 ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║██╔════╝██║     ██╔═══██╗██║    ██║
 ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║█████╗  ██║     ██║   ██║██║ █╗ ██║
 ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║██╔══╝  ██║     ██║   ██║██║███╗██║
 ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██║     ███████╗╚██████╔╝╚███╔███╔╝
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝     ╚══════╝ ╚═════╝  ╚══╝╚══╝
```

### Modular, Scope-Enforced Bug Bounty Reconnaissance & Asset Intelligence Framework

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](pyproject.toml)
[![License](https://img.shields.io/badge/License-MIT-10B981?style=for-the-badge)](LICENSE)
[![Security](https://img.shields.io/badge/Policy-Scope--First%20Fail--Closed-EF4444?style=for-the-badge)](#core-security-principles)
[![Platform](https://img.shields.io/badge/OS-Kali%20%7C%20Parrot%20%7C%20Debian-0EA5E9?style=for-the-badge)](docs/troubleshooting.md)

*Scope-first automation combining Subfinder, `dnspython`, ProjectDiscovery `httpx`, Playwright Chromium, Nmap (opt-in), SQLite asset history tracking, and multi-format reporting.*

---

[Quick Start](#-quick-start) • [Architecture](#%EF%B8%8F-architecture--pipeline) • [Execution Profiles](#-execution-profiles) • [CLI Playbook](#-cli-command-playbook) • [Reports & Outputs](#-reports--artifacts) • [Documentation](#-documentation)

</div>

---

## Core Security Principles

ReconFlow never assumes that *discovering* an asset authorizes *testing* it. Every active interaction must pass through the central **`ScopeManager`**:

| Guardrail | Enforcement Mechanism |
| :--- | :--- |
| **Fail-Closed Policy Engine** | Unmatched hostnames, IPs, ports, and protocols are denied by default before any DNS query, HTTP request, screenshot, or port scan. |
| **Exclusion Precedence** | Explicit exclusions (`exact` or `wildcard`) always override wildcard or exact inclusions; contradictory rules fail schema validation at load time. |
| **Label-Boundary Matching** | Wildcard rules match strictly on DNS label boundaries (`example.com.evil.com` never matches `example.com`). |
| **SSRF & DNS Rebinding Guard** | `RedirectAnalyzer` validates every redirect hop and verifies resolved socket IPs (`authorize_resolved_ip`) immediately prior to HTTP connection; Playwright `_route_guard` aborts out-of-scope subresources. |
| **Network Isolation** | `network_scanning` is disabled by default, rejects inline CLI `--in-scope` flags, separates `authorized_ip_cidrs` from Nmap CIDRs, and blocks `-A`, `-T4`, `-T5`, `-sC`, `--script`, `-p-`, and `--top-ports`. |
| **Safe Subprocess Execution** | External binaries execute strictly with `shell=False` argument lists, verified identity markers (distinguishing ProjectDiscovery `httpx` from Python `httpx` and native `/usr/bin/nmap` from Snap wrappers), and path-confined outputs. |

---

## Architecture & Pipeline

Every workflow stage funnels through the `ScopeManager` policy gate and logs auditable observations into SQLite without overwriting historical sightings:

```mermaid
flowchart LR
    CLI["Typer CLI / Config"] --> Scope["ScopeManager (Fail-Closed Gate)"]
    Scope --> S1["Subfinder (Passive Enum + Dedup)"]
    S1 --> S2["DNS Intelligence (A/AAAA/CNAME/Wildcards)"]
    S2 --> S3["Live HTTP Probe (PD httpx + Redirect/SSRF Guard)"]
    S3 --> S4["Technology Fingerprint & Playwright Screenshots"]
    S2 --> NetGate{"network_scanning.enabled?"}
    NetGate -- "false (default)" --> Skip["Skipped Safely"]
    NetGate -- "explicit opt-in + CIDRs + ports" --> S5["Nmap (-sT -T2, XML via defusedxml)"]
    S1 --> DB[("SQLite WAL History DB")]
    S2 --> DB
    S3 --> DB
    S4 --> DB
    S5 --> DB
    DB --> Rpt["Reports: HTML / JSON / CSV / TXT / XML"]
```

### Target Scope Decision Flow

```mermaid
flowchart TD
    In["Target (Host / URL / IP / Redirect)"] --> Norm["Canonicalize (IDNA, trailing dot, port, scheme)"]
    Norm --> Excl{"Matches Explicit Exclusion?"}
    Excl -- Yes --> Deny1["DENY (out_of_scope)"]
    Excl -- No --> TP{"External / 3rd-Party Infra?"}
    TP -- "Yes & policy=false" --> Deny2["DENY (third_party_dependency)"]
    TP -- No --> Match{"Exact or Label-Boundary Wildcard Allow?"}
    Match -- Yes --> Socket["Pre-Connect Socket IP / CIDR Check"]
    Socket -- Valid --> Allow["ALLOW + Audit Log (scope_audit.jsonl)"]
    Socket -- "Non-Public / Unapproved" --> Deny3["DENY (SSRF / TOCTOU blocked)"]
    Match -- No --> Deny4["DENY (fail-closed)"]
```

---

## Installation (Parrot OS / Kali Linux / Debian)

### 1. System & External Tools

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip nmap sqlite3

# Install ProjectDiscovery Subfinder & httpx (Go 1.21+)
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
export PATH="$HOME/go/bin:$HOME/.local/bin:$PATH"
```

### 2. One-Command ReconFlow Setup

```bash
git clone https://github.com/adinathgorakhdubile/Reconflow.git
cd Reconflow
bash scripts/setup.sh
```

> `scripts/setup.sh` creates `.venv`, installs ReconFlow, links `reconflow` into `~/.local/bin/reconflow` (so you don't have to activate `.venv` in new terminals), and verifies external binaries cleanly. ReconFlow automatically bypasses Python's `.venv/bin/httpx` and Snap `/snap/bin/nmap` when native binaries exist.

<details>
<summary><strong>Optional Extras (Chromium Screenshots & Pandas Analytics)</strong></summary>

```bash
source .venv/bin/activate
pip install -e ".[visual]"
playwright install chromium

# Optional pandas extra:
pip install -e ".[analytics]"
```

</details>

---

## Quick Start

ReconFlow gives you **two workflows** using the same strict `ScopeManager`:

### Express Mode (1 Command in Any Program Directory)

Ideal for immediate single-target bug bounty triage—built-in defaults handle `settings.yaml` and `profiles.yaml`, while `--in-scope` creates a clean `config/scope.yaml` automatically:

```bash
mkdir -p ~/Bug_Bounty/Programs/TargetCorp && cd ~/Bug_Bounty/Programs/TargetCorp

reconflow scan targetcorp.com \
  --in-scope targetcorp.com \
  --exclude out.targetcorp.com \
  --profile light
```

> **Safety Locks on `--in-scope`**: Refuses to overwrite an already-existing `config/scope.yaml`, and forbids `--profile network` from inline flags.

### Organized Mode (Explicit Scope + Zero Manual YAML Edits)

Ideal for multi-domain programs or ongoing VAPT engagements:

```bash
mkdir -p ~/Bug_Bounty/Programs/TargetCorp && cd ~/Bug_Bounty/Programs/TargetCorp

# 1. Initialize a clean program scope (zero dummy example.com entries):
reconflow init \
  --program "TargetCorp" \
  --target targetcorp.com \
  --exact-target portal.partner.io \
  --exclude "*.internal.targetcorp.com"

# 2. Launch reconnaissance:
reconflow scan targetcorp.com --profile light
```

---

## Execution Profiles

Configured in [profiles.yaml](config/profiles.yaml). **Profiles never override scope exclusions or `network_scanning.enabled`.**

| Profile | Subfinder | DNS & Wildcards | HTTP Probe | Tech Fingerprint | Screenshots | Nmap Scan | Typical Use |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`passive`** *(CLI default)* | Yes | — | — | — | — | — | Silent third-party subdomain discovery only |
| **`light`** | Yes | Yes | Yes | Yes | — | — | Balanced recon: DNS, wildcards, HTTP status & tech |
| **`visual`** | — | Yes | Yes | Yes | Yes | — | HTTP metadata + Playwright Chromium screenshots |
| **`network`** | — | Yes | — | — | — | Yes *(opt-in)* | Authorized IP/port TCP & `-sV` scan only |
| **`full`** | Yes | Yes | Yes | Yes | Yes | Yes *(if enabled)* | Full permitted workflow (skips Nmap if disabled) |

---

## CLI Command Playbook

### Scope & Target Management

```bash
# Inspect current program rules in a table:
reconflow scope show --file config/scope.yaml

# Test specific host / URL / IP decisions against scope:
reconflow scope validate --file config/scope.yaml \
  --check-host api.targetcorp.com \
  --check-url https://api.targetcorp.com/login \
  --check-ip 198.51.100.10

# Add or remove targets and exclusions without editing YAML:
reconflow target add staging.targetcorp.com --type wildcard
reconflow target remove portal.partner.io
reconflow exclusion add admin.targetcorp.com --type exact
reconflow exclusion remove admin.targetcorp.com
```

### Scanning, Tool Health & Session History

```bash
# Check settings, profiles, and external binaries (auto-resolves ~/.config/reconflow or built-ins):
reconflow config validate
reconflow tools check

# Run a passive scan filtered to specific Subfinder sources:
reconflow scan targetcorp.com --profile passive --sources crtsh,hackertarget

# Query historical assets and compare two sessions:
reconflow assets list --program "TargetCorp" --classification live_http
reconflow assets export --format csv
reconflow history list --program "TargetCorp"
reconflow compare --old SESSION_1 --new SESSION_2

# Generate HTML dashboard + JSON + CSVs + TXT reports:
reconflow report generate SESSION_2 --format all --compare-with SESSION_1
```

<details>
<summary><strong>Example <code>config/scope.yaml</code> (Showing Opt-In Network Scanning Configuration)</strong></summary>

```yaml
scope:
  program: "TargetCorp Bug Bounty"
  targets:
    - domain: "targetcorp.com"
      type: "wildcard"
      allow: true
      include_apex: true

  exclusions:
    - hostname: "support.targetcorp.com"
      type: "exact"
      allow: false
    - hostname: "corp.targetcorp.com"
      type: "wildcard"
      allow: false

  network_scanning:
    enabled: false          # Must be true + explicit CIDRs + ports for --profile network
    authorized_cidrs: []
    allowed_ports: []
    allow_udp: false
    allow_os_detection: false

  restrictions:
    max_requests_per_second: 5.0
    follow_out_of_scope_redirects: false
    scan_third_party_infrastructure: false
    allowed_protocols: ["http", "https"]
    allowed_ports: [80, 443]
    authorized_ip_cidrs: [] # Separate CIDR allowlist for direct HTTP IP URLs only
```

</details>

---

## Reports & Artifacts

Each scan writes raw evidence and normalized outputs under `results/<session_id>/`, while `reconflow report generate <SESSION_ID>` outputs to `results/reports/<session_id>/`:

| Artifact | Contents | Safety & Verification Guarantees |
| :--- | :--- | :--- |
| **`report.html`** | Responsive 13-section executive & technical dashboard | Jinja2 HTML autoescaping against XSS; separates confirmed observations vs. unverified indicators |
| **`report.json`** | Full machine-readable summary, assets, diffs & errors | Preserves timestamps (`first_seen`/`last_seen`), TLS metadata, and error traces |
| **`*.csv`** | `subdomains.csv`, `dns_records.csv`, `http_endpoints.csv`, `network_ports.csv` | Formula injection protection (`=`, `+`, `-`, `@`, `\t`, `\r` neutralized) |
| **`report.txt`** | Clean auditable text digest | Distinguishes open vs. probed ports and unreachable HTTP vs. missing DNS |
| **`nmap_scan.xml`** | Original preserved Nmap XML (when network profile ran) | Parsed strictly via `defusedxml` (rejects XXE `ENTITY` declarations) |

---

## SQLite Backup & Maintenance

```bash
# Hot-backup WAL SQLite database cleanly:
sqlite3 results/reconflow.db ".backup results/reconflow.backup.db"

# Verify database integrity:
sqlite3 results/reconflow.db "PRAGMA integrity_check;"
```

---

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Scope Management & Policy Rules](docs/scope_management.md)
- [Execution Profiles & Rate Controls](docs/execution.md)
- [Reconnaissance Modules](docs/modules.md)
- [Troubleshooting (Kali Linux / Parrot OS)](docs/troubleshooting.md)

---

## Known Limitations

- **Verified Tools**: Primary active workflows integrate `Subfinder`, ProjectDiscovery `httpx`, `dnspython`, `Playwright`, and `Nmap`. `Amass` and `WhatWeb` are probed by `reconflow tools check`, while dedicated scanner adapters for those two tools are not yet included.
- **Unverified Indicators**: Potential dangling CNAMEs and wildcard-associated hosts are flagged for manual analyst confirmation only—ReconFlow never claims a confirmed vulnerability or subdomain takeover from reconnaissance metadata alone.
- **Visual Mode Prerequisites**: Running `--profile visual` or `--profile full` screenshots requires installing the optional `visual` extra (`pip install -e ".[visual]" && playwright install chromium`).
