#!/usr/bin/env bash
set -euo pipefail
source "$FIXPRAJA_HOME/installers/linux/lib/common.sh"

PY="$FIXPRAJA_HOME/.venv-core/bin/python"
[ -x "$PY" ] || PY="python3"

exec "$PY" "$FIXPRAJA_HOME/installers/linux/steps/wizard_cli.py"
