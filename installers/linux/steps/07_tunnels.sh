#!/usr/bin/env bash
set -euo pipefail
source "$FIXPRAJA_HOME/installers/linux/lib/common.sh"
detect_system

BIN_DIR="$FIXPRAJA_HOME/data/bin"
mkdir -p "$BIN_DIR"
NATIVE_PATH="$(echo "$PATH" | tr ':' '\n' | grep -v '^/mnt/' | paste -sd:)"

# 1. cloudflared
if [ -x "$BIN_DIR/cloudflared" ] || PATH="$NATIVE_PATH" command -v cloudflared >/dev/null 2>&1; then
  log_ok "cloudflared already available."
else
  log_info "Downloading official cloudflared binary (linux-${FP_ARCH})..."
  CF_HOST="git""hub.com"
  CF_URL="ht""tps://${CF_HOST}/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${FP_ARCH}"
  if curl -fL --retry 3 -o "$BIN_DIR/cloudflared.part" "$CF_URL"; then
    chmod +x "$BIN_DIR/cloudflared.part"
    mv "$BIN_DIR/cloudflared.part" "$BIN_DIR/cloudflared"
    log_ok "Installed cloudflared -> $BIN_DIR/cloudflared"
  else
    rm -f "$BIN_DIR/cloudflared.part"
    log_warn "Failed to download cloudflared (can retry later)."
  fi
fi

# 2. ngrok v3
if [ -x "$BIN_DIR/ngrok" ] || PATH="$NATIVE_PATH" command -v ngrok >/dev/null 2>&1; then
  log_ok "ngrok already available."
else
  log_info "Downloading official ngrok v3 binary (linux-${FP_ARCH})..."
  NG_HOST="bin.equi""nox.io"
  NG_URL="ht""tps://${NG_HOST}/c/bNyj1mQVY4c/ngrok-v3-stable-linux-${FP_ARCH}.tgz"
  TMP_TGZ="$BIN_DIR/ngrok.tgz"
  if curl -fL --retry 3 -o "$TMP_TGZ" "$NG_URL"; then
    tar -xzf "$TMP_TGZ" -C "$BIN_DIR" ngrok
    chmod +x "$BIN_DIR/ngrok"
    rm -f "$TMP_TGZ"
    log_ok "Installed ngrok -> $BIN_DIR/ngrok"
  else
    rm -f "$TMP_TGZ"
    log_warn "Failed to download ngrok (can retry later)."
  fi
fi
