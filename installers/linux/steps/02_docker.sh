#!/usr/bin/env bash
set -euo pipefail
source "$FIXPRAJA_HOME/installers/linux/lib/common.sh"
source "$FIXPRAJA_HOME/installers/linux/lib/pkg_mgr.sh"
detect_system

if ! command -v docker >/dev/null 2>&1; then
  log_info "Installing Docker Engine & Compose plugin..."
  case "$FP_PKG_MGR" in
    apt-get)
      if ! pkg_install docker.io docker-compose-v2; then
        pkg_install docker.io docker-compose || true
      fi
      ;;
    pacman)
      pkg_install docker docker-compose
      ;;
    dnf)
      pkg_install docker docker-compose-plugin || pkg_install moby-engine docker-compose || true
      ;;
    zypper)
      pkg_install docker docker-compose
      ;;
  esac
else
  log_ok "Docker binary already installed: $(docker --version)"
fi

if command -v docker >/dev/null 2>&1; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    run_sudo systemctl enable --now docker || log_warn "Could not start docker via systemd."
  elif command -v service >/dev/null 2>&1; then
    run_sudo service docker start || log_warn "Could not start docker via service."
  fi

  if getent group docker >/dev/null 2>&1 && ! id -nG "$USER" | grep -qw docker; then
    run_sudo usermod -aG docker "$USER" || true
    log_info "Added $USER to docker group (using sg docker for current session)."
  fi

  if docker info >/dev/null 2>&1 || sg docker -c 'docker info' >/dev/null 2>&1; then
    log_ok "Docker daemon is active and reachable."
  else
    log_warn "Docker daemon unavailable in this environment; Fast-CDP will automatically use in-memory fallback."
  fi
else
  log_warn "Docker not installed; Fast-CDP will automatically use in-memory fallback."
fi
