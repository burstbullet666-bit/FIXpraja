#!/usr/bin/env bash
# FIXpraja All-Linux Installer Common Library (Distro/Arch/Checkpoint/Logging)

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

log_info() { echo -e "${CYAN}[INFO]${NC} $*"; }
log_ok()   { echo -e "${GREEN}[ OK ]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_err()  { echo -e "${RED}[ERR ]${NC} $*" >&2; }
log_step() { echo -e "\n${BOLD}${BLUE}==> $*${NC}"; }

run_sudo() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    log_err "Root privileges or 'sudo' required for: $*"
    return 1
  fi
}

detect_system() {
  export FP_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  local raw_arch="$(uname -m)"
  case "$raw_arch" in
    x86_64|amd64)   export FP_ARCH="amd64" ;;
    aarch64|arm64)  export FP_ARCH="arm64" ;;
    *)              export FP_ARCH="$raw_arch" ;;
  esac

  export FP_DISTRO_ID="unknown"
  export FP_DISTRO_LIKE=""
  export FP_DISTRO_NAME="Linux"
  if [ -f /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    export FP_DISTRO_ID="${ID:-unknown}"
    export FP_DISTRO_LIKE="${ID_LIKE:-}"
    export FP_DISTRO_NAME="${PRETTY_NAME:-${NAME:-Linux}}"
  fi

  export FP_PKG_MGR="unknown"
  for pm in apt-get pacman dnf zypper; do
    if command -v "$pm" >/dev/null 2>&1; then
      export FP_PKG_MGR="$pm"
      break
    fi
  done

  if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
    export FP_HEADLESS="false"
  else
    export FP_HEADLESS="true"
  fi

  export FP_FREE_GB="$(df -BG "$FIXPRAJA_HOME" | awk 'NR==2 {gsub(/G/,"",$4); print $4}')"
  export FP_RAM_MB="$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
}

checkpoint_file() {
  echo "$FIXPRAJA_HOME/data/state/install_checkpoints.json"
}

checkpoint_done() {
  local step="$1"
  local cpfile
  cpfile="$(checkpoint_file)"
  [ -f "$cpfile" ] || return 1
  python3 - "$cpfile" "$step" << 'PY'
import json, sys
p, step = sys.argv[1], sys.argv[2]
try:
    d = json.loads(open(p, encoding="utf-8").read())
    sys.exit(0 if d.get(step, {}).get("done") else 1)
except Exception:
    sys.exit(1)
PY
}

checkpoint_mark() {
  local step="$1"
  local note="${2:-ok}"
  local cpfile
  cpfile="$(checkpoint_file)"
  mkdir -p "$(dirname "$cpfile")"
  python3 - "$cpfile" "$step" "$note" << 'PY'
import datetime, json, os, sys
p, step, note = sys.argv[1], sys.argv[2], sys.argv[3]
d = {}
if os.path.isfile(p):
    try:
        d = json.loads(open(p, encoding="utf-8").read())
    except Exception:
        d = {}
d[step] = {
    "done": True,
    "note": note,
    "ts_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
}
tmp = p + ".tmp"
with open(tmp, "w", encoding="utf-8") as fp:
    json.dump(d, fp, indent=2)
os.replace(tmp, p)
PY
}

checkpoint_reset() {
  rm -f "$(checkpoint_file)"
  log_warn "Install checkpoints cleared."
}

run_step_with_checkpoint() {
  local step_id="$1"
  local title="$2"
  local script_path="$3"

  if checkpoint_done "$step_id"; then
    log_ok "Checkpoint [${step_id}] already completed — skipping (${title})."
    return 0
  fi

  log_step "[${step_id}] ${title}"
  bash "$script_path"
  checkpoint_mark "$step_id" "$title"
  log_ok "Completed [${step_id}] ${title}"
}
