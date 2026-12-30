#!/usr/bin/env bash
set -euo pipefail
source "$FIXPRAJA_HOME/installers/linux/lib/common.sh"

cd "$FIXPRAJA_HOME"

# 1. Core virtual environment (.venv-core)
if [ ! -x "$FIXPRAJA_HOME/.venv-core/bin/python" ]; then
  log_info "Creating isolated .venv-core..."
  python3 -m venv "$FIXPRAJA_HOME/.venv-core"
fi
"$FIXPRAJA_HOME/.venv-core/bin/pip" install --upgrade pip wheel setuptools
"$FIXPRAJA_HOME/.venv-core/bin/pip" install -r "$FIXPRAJA_HOME/requirements/core.txt"

if [ "${FP_INSTALL_EXTRAS:-false}" = "true" ]; then
  log_info "Installing optional heavy security extras into .venv-core..."
  "$FIXPRAJA_HOME/.venv-core/bin/pip" install -r "$FIXPRAJA_HOME/requirements/security_extras.txt" || log_warn "Some security extras failed to install (non-fatal)."
fi

# 2. Isolated WAF & Captcha virtual environment (.venv-waf)
if [ "${FP_INSTALL_WAF:-true}" = "true" ]; then
  if [ ! -x "$FIXPRAJA_HOME/.venv-waf/bin/python" ]; then
    log_info "Creating isolated .venv-waf..."
    python3 -m venv "$FIXPRAJA_HOME/.venv-waf"
  fi
  "$FIXPRAJA_HOME/.venv-waf/bin/pip" install --upgrade pip wheel setuptools
  if [ -f "$FIXPRAJA_HOME/requirements/worker.txt" ]; then
    "$FIXPRAJA_HOME/.venv-waf/bin/pip" install -r "$FIXPRAJA_HOME/requirements/worker.txt"
  else
    "$FIXPRAJA_HOME/.venv-waf/bin/pip" install -r "$FIXPRAJA_HOME/requirements/waf.txt"
  fi
fi

# 3. Install global CLI symlink (~/.local/bin/fixpraja)
mkdir -p "$HOME/.local/bin"
cat << WRAP > "$HOME/.local/bin/fixpraja"
#!/usr/bin/env bash
exec "$FIXPRAJA_HOME/.venv-core/bin/python" "$FIXPRAJA_HOME/fixpraja.py" "\$@"
WRAP
chmod +x "$HOME/.local/bin/fixpraja"

for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
  if [ -f "$rc" ] && ! grep -q '\.local/bin' "$rc"; then
    echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$rc"
  fi
done
if [ -w /usr/local/bin ] || command -v sudo >/dev/null 2>&1; then
  run_sudo install -m 755 "$HOME/.local/bin/fixpraja" /usr/local/bin/fixpraja || true
fi
log_ok "CLI installed: /usr/local/bin/fixpraja & $HOME/.local/bin/fixpraja"
