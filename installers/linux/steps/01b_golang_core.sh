#!/usr/bin/env bash
set -euo pipefail
source "$FIXPRAJA_HOME/installers/linux/lib/common.sh"
source "$FIXPRAJA_HOME/installers/linux/lib/pkg_mgr.sh"
detect_system

cd "$FIXPRAJA_HOME"

if [ ! -f "$FIXPRAJA_HOME/core_go/go.mod" ]; then
  log_warn "core_go/ not found; skipping Go Core build (will use Python fallback)."
  exit 0
fi

pkg_install_golang || {
  log_warn "Go compiler unavailable; FIXpraja will fall back to FIXPRAJA_ENGINE=python."
  exit 0
}

GO_BIN="$(PATH=$(echo "$PATH" | tr ':' '\n' | grep -v '^/mnt/' | paste -sd:) command -v go 2>/dev/null || true)"
if [ -z "$GO_BIN" ]; then
  log_warn "Native 'go' binary not found in PATH after install; skipping Go Core build."
  exit 0
fi

log_info "Syncing embedded Web Control Panel HTML into core_go/internal/web/static/..."
mkdir -p "$FIXPRAJA_HOME/core_go/internal/web/static" "$FIXPRAJA_HOME/bin"
if [ -f "$FIXPRAJA_HOME/modules/hexstrike/static/index.html" ]; then
  cp -f "$FIXPRAJA_HOME/modules/hexstrike/static/index.html" "$FIXPRAJA_HOME/core_go/internal/web/static/index.html"
fi

log_info "Building static FIXpraja Go Core binary (CGO_ENABLED=0)..."
(
  cd "$FIXPRAJA_HOME/core_go"
  CGO_ENABLED=0 "$GO_BIN" build -trimpath -ldflags="-s -w" -o "$FIXPRAJA_HOME/bin/fixpraja-core" ./cmd/fixpraja-core
)

chmod +x "$FIXPRAJA_HOME/bin/fixpraja-core"
if "$FIXPRAJA_HOME/bin/fixpraja-core" health >/dev/null 2>&1; then
  log_ok "Built & verified static Go Core binary: $FIXPRAJA_HOME/bin/fixpraja-core"
else
  log_warn "Built bin/fixpraja-core, but health self-check returned non-zero."
fi
