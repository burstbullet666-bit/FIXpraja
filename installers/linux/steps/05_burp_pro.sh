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
from modules.burp.launcher import ensure_user_config, ensure_project_config
p = get_paths(); c = get_config(p)
print('[OK] Wrote:', ensure_user_config(p, c))
print('[OK] Wrote:', ensure_project_config(p, c))
"
