#!/usr/bin/env bash
set -euo pipefail

GREEN="\033[1;32m"
RED="\033[1;31m"
YELLOW="\033[1;33m"
RESET="\033[0m"

log_info()  { printf "${GREEN}[+] %s${RESET}\n" "$1"; }
log_warn()  { printf "${YELLOW}[!] %s${RESET}\n" "$1"; }
log_error() { printf "${RED}[-] %s${RESET}\n" "$1" >&2; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PLATFORM="linux"
if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ]; then
  PLATFORM="termux"
fi

log_info "Detected environment: ${PLATFORM}"

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="python"
else
  log_error "Python 3 was not found in PATH."
  if [ "$PLATFORM" = "termux" ]; then
    echo "Install it with: pkg update && pkg install -y python"
  else
    echo "Install Python 3 using your distribution package manager (e.g., apt, dnf, pacman)."
  fi
  exit 1
fi

log_info "Using Python binary: ${PYTHON_BIN} ($("$PYTHON_BIN" --version 2>&1))"

if [ "$PLATFORM" = "termux" ]; then
  log_info "Updating Termux packages and checking build/SSL prerequisites..."
  pkg update -y
  pkg install -y python openssl libffi git || log_warn "Some optional Termux packages reported warnings; continuing."
else
  log_info "Linux environment detected. Ensuring pip is available..."
  if ! "$PYTHON_BIN" -m pip --version >/dev/null 2>&1; then
    log_warn "pip module not found for ${PYTHON_BIN}. Install python3-pip via your package manager if needed."
  fi
fi

if [ ! -f "requirements.txt" ]; then
  log_error "requirements.txt is missing in ${SCRIPT_DIR}."
  exit 1
fi

log_info "Installing Python dependencies from requirements.txt..."
"$PYTHON_BIN" -m pip install --upgrade pip >/dev/null 2>&1 || true
"$PYTHON_BIN" -m pip install -r requirements.txt

if [ ! -f "config.json" ] && [ -f "config.example.json" ]; then
  cp config.example.json config.json
  log_info "Created config.json from config.example.json (add your HIBP API key there or via HIBP_API_KEY)."
fi

echo ""
log_warn "Optional Username OSINT tools (Sherlock and Maigret) are installed separately:"
echo "  - Sherlock: https://github.com/sherlock-project/sherlock"
echo "    Example: python3 -m pip install sherlock-project"
echo "  - Maigret: https://github.com/soxoj/maigret"
echo "    Example: python3 -m pip install maigret"
echo "  Note: On Android Termux, heavy scientific/browser dependencies required by some"
echo "  third-party tools may require extra system libraries or a standard Linux/proot environment."
echo ""

log_info "Verifying DoxReach syntax and imports..."
"$PYTHON_BIN" -m py_compile main.py
"$PYTHON_BIN" -c "import requests; print('requests version:', requests.__version__)"

log_info "Installation complete."
echo -e "Launch DoxReach with: ${GREEN}${PYTHON_BIN} main.py${RESET}"
