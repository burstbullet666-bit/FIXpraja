#!/usr/bin/env bash
set -euo pipefail
source "$FIXPRAJA_HOME/installers/linux/lib/common.sh"

mkdir -p "$FIXPRAJA_HOME/data/extensions" "$FIXPRAJA_HOME/data/models/whisper" "$FIXPRAJA_HOME/data/captures" "$FIXPRAJA_HOME/data/waf_results"

WAF_PY="$FIXPRAJA_HOME/.venv-waf/bin/python"
if [ -x "$WAF_PY" ]; then
  log_info "Pre-checking Faster-Whisper tiny.en cache in data/models/whisper..."
  "$WAF_PY" - << 'PY' || log_warn "Whisper pre-download skipped (will lazy-download on first audio captcha)."
import os, sys
sys.path.insert(0, os.environ["FIXPRAJA_HOME"])
from modules.waf_captcha.audio_whisper import get_model
get_model()
print("[OK] Faster-Whisper tiny.en cached locally.")
PY
fi

log_ok "WAF & Captcha data directories ready (unpack custom Chrome extensions into data/extensions/ if desired)."
