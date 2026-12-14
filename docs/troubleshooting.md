# Troubleshooting (Kali Linux & Parrot OS)

## `httpx` Identity Verification Fails
Debian/Kali/Parrot environments with Python's `httpx` package installed may resolve `httpx` on `PATH` to Python's CLI instead of ProjectDiscovery's Go binary.
- Run `reconflow tools check` to inspect the resolved binary path.
- Set `tools.httpx_path: "/home/<user>/go/bin/httpx"` in `config/settings.yaml`.

## PEP 668 (`externally-managed-environment`) on `pip install`
Modern Debian/Parrot/Kali Python enforces virtual environments:
- Install `python3-venv` if missing: `sudo apt install -y python3-venv`
- Create and activate `.venv`: `python3 -m venv .venv && source .venv/bin/activate`
- Install ReconFlow: `pip install -e ".[dev]"`

## Missing `playwright` or Browser Binaries
- Install optional visual dependency: `pip install -e ".[visual]"`
- Install Chromium driver (`playwright install chromium`) or configure `screenshots.executable_path: "/usr/bin/chromium"` in `config/settings.yaml`.

## Missing `subfinder` Config Warning
If `subfinder -version` prints `open ~/.config/subfinder/config.yaml: no such file or directory`, run `subfinder -version` once or create an empty `~/.config/subfinder/config.yaml` with your passive API keys.

## SQLite Database Backup, Concurrency & Recovery
ReconFlow configures SQLite with `WAL` journaling and `busy_timeout=30000` (`PRAGMA foreign_keys=ON`).
- **Consistent Hot Backup** (safe while sessions are idle or WAL is active):
  ```bash
  sqlite3 results/reconflow.db ".backup results/reconflow.backup.db"
  ```
- **Integrity Check**:
  ```bash
  sqlite3 results/reconflow.db "PRAGMA integrity_check;"
  ```
- **Recovery**: If `results/reconflow.db` becomes corrupted, move `reconflow.db` (and any `-wal`/`-shm` sidecars) aside and restore your `.backup.db` file before running subsequent `reconflow` commands.

