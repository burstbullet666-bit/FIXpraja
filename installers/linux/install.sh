#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export FIXPRAJA_HOME="$(cd "$SCRIPT_DIR/../.." && pwd)"

# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib/pkg_mgr.sh"

# Default installer options
export FP_MODE="full"
export FP_INSTALL_GO="true"
export FP_INSTALL_BURP="true"
export FP_INSTALL_DOCKER="true"
export FP_INSTALL_FASTCDP="true"
export FP_INSTALL_WAF="true"
export FP_INSTALL_PENTEST_CLI="true"
export FP_INSTALL_EXTRAS="false"
export FP_NON_INTERACTIVE="false"
export FP_RESET_CP="false"

usage() {
  cat << 'USAGE'
FIXpraja - All-Linux Portable Auto-Installer

Usage:
  bash installers/linux/install.sh [OPTIONS]

Options:
  --full                 Install full stack (Core + Burp Pro + Docker + Fast-CDP + WAF + Tunnels + CLI) [default]
  --minimal              Install lightweight Core + Tunnels only (~250 MB RAM)
  --no-go                Skip Go toolchain & static bin/fixpraja-core build (use Python fallback)
  --no-burp              Skip Burp Suite Pro download & headless activation
  --no-docker            Skip Docker Engine & PostgreSQL container setup (uses in-memory fallback)
  --no-waf               Skip isolated .venv-waf & captcha assets
  --no-fastcdp           Skip Fast-CDP Node.js build & Chromium setup
  --no-pentest-cli       Skip optional pentest CLI binary installs
  --with-extras          Also install heavy Python security extras (mitmproxy, pwntools, selenium)
  --non-interactive      Skip interactive prompts (reads TUNNEL_PROVIDER/tokens from environment)
  --reset-checkpoints    Clear previous install checkpoints and run all phases fresh
  -h, --help             Show this help message
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --full)               FP_MODE="full" ;;
    --minimal)            FP_MODE="minimal"; FP_INSTALL_BURP="false"; FP_INSTALL_DOCKER="false"; FP_INSTALL_FASTCDP="false"; FP_INSTALL_WAF="false"; FP_INSTALL_PENTEST_CLI="false" ;;
    --no-go)              FP_INSTALL_GO="false" ;;
    --no-burp)            FP_INSTALL_BURP="false" ;;
    --no-docker)          FP_INSTALL_DOCKER="false" ;;
    --no-waf)             FP_INSTALL_WAF="false" ;;
    --no-fastcdp)         FP_INSTALL_FASTCDP="false" ;;
    --no-pentest-cli)     FP_INSTALL_PENTEST_CLI="false" ;;
    --with-extras)        FP_INSTALL_EXTRAS="true" ;;
    --non-interactive)    FP_NON_INTERACTIVE="true" ;;
    --reset-checkpoints)  FP_RESET_CP="true" ;;
    -h|--help)            usage; exit 0 ;;
    *)                    log_err "Unknown option: $1"; usage; exit 2 ;;
  esac
  shift
done

detect_system

if [ "$FP_OS" != "linux" ]; then
  log_err "This installer targets Linux (detected: $FP_OS)."
  exit 1
fi

if [ "$FP_RESET_CP" = "true" ]; then
  checkpoint_reset
fi

echo -e "${BOLD}${CYAN}"
echo "========================================================================"
echo "   FIXpraja - All-Linux Portable Auto-Installer"
echo "========================================================================"
echo -e "${NC}"
log_info "Home       : $FIXPRAJA_HOME"
log_info "Distro     : $FP_DISTRO_NAME ($FP_ARCH | pkg=$FP_PKG_MGR)"
log_info "Display    : $([ "$FP_HEADLESS" = "true" ] && echo "HEADLESS (Server/VPS)" || echo "GUI (Desktop)")"
log_info "Resources  : RAM ${FP_RAM_MB} MB | Disk Free ${FP_FREE_GB} GB"
log_info "Mode       : $FP_MODE (burp=$FP_INSTALL_BURP, docker=$FP_INSTALL_DOCKER, fastcdp=$FP_INSTALL_FASTCDP, waf=$FP_INSTALL_WAF)"

if [ "$FP_MODE" = "full" ] && [ "${FP_FREE_GB:-0}" -lt 5 ]; then
  log_warn "Free disk space is under 5 GB (${FP_FREE_GB} GB). Consider --minimal or --no-burp."
fi

mkdir -p "$FIXPRAJA_HOME"/{data/{burp,chrome-profile,captures,waf_results,extensions,models,bin,state},logs/services,runtime/pids}

STEPS_DIR="$SCRIPT_DIR/steps"

run_step_with_checkpoint "01_sys_deps"     "System Dependencies (Python, Node 20+, OpenJDK 21)" "$STEPS_DIR/01_sys_deps.sh"

if [ "$FP_INSTALL_GO" = "true" ]; then
  run_step_with_checkpoint "01b_golang_core" "Golang Toolchain & Static FIXpraja Go Core Binary" "$STEPS_DIR/01b_golang_core.sh"
fi

if [ "$FP_INSTALL_DOCKER" = "true" ]; then
  run_step_with_checkpoint "02_docker"     "Docker Engine & Compose Plugin"                     "$STEPS_DIR/02_docker.sh"
else
  log_info "Skipping Docker (--no-docker / --minimal); Fast-CDP will use in-memory fallback."
fi

run_step_with_checkpoint "03_python_venvs" "Isolated Python Virtual Environments (.venv-core / .venv-waf)" "$STEPS_DIR/03_python_venvs.sh"

if [ "$FP_INSTALL_FASTCDP" = "true" ]; then
  run_step_with_checkpoint "04_fast_cdp"   "Fast-CDP MCP + Hex-Barrier Node Build + Chromium + Postgres" "$STEPS_DIR/04_fast_cdp.sh"
fi

if [ "$FP_INSTALL_BURP" = "true" ]; then
  run_step_with_checkpoint "05_burp_pro"   "Burp Suite Pro Auto-Download & Headless loader.jar Activation" "$STEPS_DIR/05_burp_pro.sh"
fi

if [ "$FP_INSTALL_WAF" = "true" ]; then
  run_step_with_checkpoint "06_waf_assets" "WAF & Captcha Assets (Extensions + Whisper Cache)"  "$STEPS_DIR/06_waf_assets.sh"
fi

run_step_with_checkpoint "07_tunnels"      "Tunnel Binaries (cloudflared & ngrok v3)"           "$STEPS_DIR/07_tunnels.sh"

if [ "$FP_INSTALL_PENTEST_CLI" = "true" ]; then
  run_step_with_checkpoint "08_pentest_cli" "Pentest CLI Suite (missing core tools)"            "$STEPS_DIR/08_pentest_cli.sh"
fi

# Setup Wizard always runs (idempotent & skips prompts if --non-interactive)
log_step "[09_wizard] Configuration & Tunnel Setup Wizard"
bash "$STEPS_DIR/09_wizard.sh"

log_ok "FIXpraja All-Linux installation finished!"
