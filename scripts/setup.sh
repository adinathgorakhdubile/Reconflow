#!/usr/bin/env bash
set -euo pipefail

# ReconFlow setup helper for Kali Linux and Parrot OS
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

echo "[*] Checking Python 3..."
if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] python3 is required." >&2
  exit 1
fi
python3 --version

if python3 -m venv --help >/dev/null 2>&1; then
  if [ ! -d ".venv" ]; then
    echo "[*] Creating virtual environment at .venv..."
    python3 -m venv .venv
  fi
  # shellcheck disable=SC1091
  source ".venv/bin/activate"
  echo "[*] Installing ReconFlow into .venv..."
  pip install --upgrade pip
  pip install -e ".[dev]"

  mkdir -p "$HOME/.local/bin"
  ln -sf "$PROJECT_ROOT/.venv/bin/reconflow" "$HOME/.local/bin/reconflow"
  echo "[*] Linked reconflow CLI -> $HOME/.local/bin/reconflow"
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "[!] Add $HOME/.local/bin to your PATH to run 'reconflow' globally: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
  esac
else
  echo "[!] python3-venv is not installed. On Kali/Parrot, run: sudo apt install -y python3-venv" >&2
  exit 1
fi

echo "[*] Checking external reconnaissance binaries..."
"$PROJECT_ROOT/.venv/bin/reconflow" tools check || true

echo "[*] Setup complete. Ready to run: reconflow scan <domain> --in-scope <domain> --profile light"

