#!/usr/bin/env bash
set -euo pipefail
source "$FIXPRAJA_HOME/installers/linux/lib/common.sh"

# Ensure native Linux node/npm precede /mnt/* in WSL
NATIVE_PATH="$(echo "$PATH" | tr ':' '\n' | grep -v '^/mnt/' | paste -sd:)"
export PATH="$NATIVE_PATH:$PATH"

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
  log_warn "Node.js/npm not found; skipping Fast-CDP & Hex-Barrier Node build."
  exit 0
fi

# 1. Build Fast-CDP MCP Server
CDP_DIR="$FIXPRAJA_HOME/modules/fast_cdp/mcp_server"
if [ -f "$CDP_DIR/package.json" ]; then
  log_info "Building Fast-CDP MCP Server (npm ci && npm run build)..."
  (cd "$CDP_DIR" && npm ci --no-audit --no-fund && npm run build)
fi

# 2. Install Hex-Barrier DMZ Broker & Agent npm dependencies
for ndir in "$FIXPRAJA_HOME/modules/hex_barrier/dmz_broker" "$FIXPRAJA_HOME/modules/hex_barrier/vps_agent"; do
  if [ -f "$ndir/package.json" ]; then
    log_info "Installing Node dependencies in $ndir..."
    (cd "$ndir" && npm ci --omit=dev --no-audit --no-fund || npm install --omit=dev --no-audit --no-fund)
  fi
done

# 3. Ensure Chromium/Chrome browser exists (Playwright fallback)
HAS_BROWSER="false"
for b in google-chrome google-chrome-stable chromium chromium-browser brave-browser; do
  if PATH="$NATIVE_PATH" command -v "$b" >/dev/null 2>&1; then
    log_ok "Detected native browser: $b"
    HAS_BROWSER="true"
    break
  fi
done

if [ "$HAS_BROWSER" = "false" ] && [ -d "$CDP_DIR/node_modules" ]; then
  log_info "No system Chromium found; installing Playwright Chromium..."
  (cd "$CDP_DIR" && npx playwright install chromium || true)
  if [ "$(id -u)" -eq 0 ] || command -v sudo >/dev/null 2>&1; then
    (cd "$CDP_DIR" && run_sudo npx playwright install-deps chromium || true)
  fi
fi

# 4. Start PostgreSQL store if Docker is active (else automatic in-memory fallback)
if [ "${FP_INSTALL_DOCKER:-true}" = "true" ] && command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    "$FIXPRAJA_HOME/.venv-core/bin/python" "$FIXPRAJA_HOME/modules/fast_cdp/state_store/pg_manager.py" up || true
  elif getent group docker >/dev/null 2>&1 && sg docker -c 'docker info' >/dev/null 2>&1; then
    sg docker -c ""$FIXPRAJA_HOME/.venv-core/bin/python" "$FIXPRAJA_HOME/modules/fast_cdp/state_store/pg_manager.py" up" || true
  else
    log_warn "Docker daemon offline; Fast-CDP will run in in-memory-fallback mode."
  fi
fi
