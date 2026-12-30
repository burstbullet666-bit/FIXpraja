#!/usr/bin/env bash
set -euo pipefail
source "$FIXPRAJA_HOME/installers/linux/lib/common.sh"

PY="$FIXPRAJA_HOME/.venv-core/bin/python"
[ -x "$PY" ] || PY="python3"

log_info "Downloading Burp Suite Pro + loader.jar (resume-capable)..."
"$PY" "$FIXPRAJA_HOME/modules/burp/installer.py"

log_info "Running 100% headless Burp Suite Pro auto-activation via loader.jar (timeout 120s)..."
if env -u DISPLAY -u WAYLAND_DISPLAY "$PY" "$FIXPRAJA_HOME/modules/burp/activator.py" --timeout 120; then
  log_ok "Burp Suite Pro license activated & verified in ~/.java/.userPrefs/burp/prefs.xml"
else
  log_warn "Headless auto-activation did not finish cleanly. Retry manually: env -u DISPLAY $PY $FIXPRAJA_HOME/modules/burp/activator.py --force --timeout 180"
fi

log_info "Generating default Burp user_config.json (REST API :2027) & project_config.json (Proxy :8080)..."
"$PY" -c "
import sys; sys.path.insert(0, '$FIXPRAJA_HOME')
from core.paths import get_paths
from core.config import get_config
from modules.burp.launcher import ensure_user_config, ensure_gui_user_config, ensure_project_config
p = get_paths(); c = get_config(p)
print('[OK] Wrote:', ensure_user_config(p, c))
print('[OK] Wrote:', ensure_gui_user_config(p, c))
print('[OK] Wrote:', ensure_project_config(p, c))
"

# Install global /usr/local/bin/burpsuitepro wrapper & Desktop shortcut
if [ -f "$HOME/.local/bin/burpsuitepro" ] && ([ -w /usr/local/bin ] || command -v sudo >/dev/null 2>&1); then
  run_sudo install -m 755 "$HOME/.local/bin/burpsuitepro" /usr/local/bin/burpsuitepro || true
fi

DESK_USER="${SUDO_USER:-$USER}"
if [ "$DESK_USER" = "root" ]; then
  # If invoked via `sudo su`, infer the real desktop owner from /home/*
  for cand in /home/*; do
    if [ -d "$cand/Desktop" ]; then
      DESK_USER="$(basename "$cand")"
      break
    fi
  done
fi
DESK_HOME="$(eval echo "~$DESK_USER")"
DESK_DIR="$DESK_HOME/Desktop"

if [ -d "$DESK_DIR" ]; then
  # Activate Burp independently for the desktop user if installer ran as root
  # (Burp binds license prefs keys to user.name, so copying root's prefs.xml fails with 'License not recognised')
  if [ "$HOME" != "$DESK_HOME" ]; then
    chmod -R a+rX "$FIXPRAJA_HOME/data/burp" "$FIXPRAJA_HOME/.venv-core" 2>/dev/null || true
    chmod a+w "$FIXPRAJA_HOME/data/burp" "$FIXPRAJA_HOME/data/burp/user_config.json" "$FIXPRAJA_HOME/data/burp/project_config.json" 2>/dev/null || true
    log_info "Activating Burp Suite Pro license for desktop user ($DESK_USER)..."
    if su - "$DESK_USER" -c "env -u DISPLAY -u WAYLAND_DISPLAY "$PY" "$FIXPRAJA_HOME/modules/burp/activator.py" --force --timeout 120"; then
      log_ok "Desktop user ($DESK_USER) Burp Suite Pro license activated cleanly."
    else
      log_warn "Desktop user ($DESK_USER) Burp activation failed; retry via: su - $DESK_USER -c 'env -u DISPLAY $PY $FIXPRAJA_HOME/modules/burp/activator.py --force'"
    fi
  fi

  cat << DESKEOF > "$DESK_DIR/BurpSuitePro.desktop"
[Desktop Entry]
Version=1.0
Type=Application
Name=Burp Suite Pro (FIXpraja)
Comment=Launch activated Burp Suite Professional GUI
Exec=/usr/local/bin/burpsuitepro --gui
Icon=kali-burpsuite
Terminal=false
Categories=Security;Development;
StartupNotify=true
StartupWMClass=burp-StartBurp
DESKEOF
  chmod 755 "$DESK_DIR/BurpSuitePro.desktop"
  run_sudo chown "$DESK_USER:$DESK_USER" "$DESK_DIR/BurpSuitePro.desktop" 2>/dev/null || true
  if command -v gio >/dev/null 2>&1; then
    su - "$DESK_USER" -c "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$(id -u)/bus gio set \"\$HOME/Desktop/BurpSuitePro.desktop\" metadata::trusted true" 2>/dev/null || true
  fi
  log_ok "Desktop shortcut created: $DESK_DIR/BurpSuitePro.desktop"
fi
