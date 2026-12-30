#!/usr/bin/env bash
set -euo pipefail
source "$FIXPRAJA_HOME/installers/linux/lib/common.sh"

PY="$FIXPRAJA_HOME/.venv-core/bin/python"
[ -x "$PY" ] || PY="python3"

log_info "Downloading Burp Suite Pro + loader.jar (resume-capable)..."
"$PY" "$FIXPRAJA_HOME/modules/burp/installer.py"

log_info "Running 100% headless Burp Suite Pro auto-activation via loader.jar..."
if "$PY" "$FIXPRAJA_HOME/modules/burp/activator.py"; then
  log_ok "Burp Suite Pro license activated & verified in ~/.java/.userPrefs/burp/prefs.xml"
else
  log_warn "Headless auto-activation did not finish cleanly. You can retry with: $PY $FIXPRAJA_HOME/modules/burp/activator.py"
fi

log_info "Generating default Burp user_config.json (REST API :2027, Proxy :8080)..."
"$PY" -c "
import sys; sys.path.insert(0, '$FIXPRAJA_HOME')
from core.paths import get_paths
from core.config import get_config
from modules.burp.launcher import ensure_user_config
p = get_paths(); c = get_config(p)
print('[OK] Wrote:', ensure_user_config(p, c))
"
