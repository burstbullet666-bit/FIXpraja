#!/usr/bin/env bash
set -euo pipefail
source "$FIXPRAJA_HOME/installers/linux/lib/common.sh"
source "$FIXPRAJA_HOME/installers/linux/lib/pkg_mgr.sh"
detect_system

if ! command -v dockerd >/dev/null 2>&1 && ! command -v docker >/dev/null 2>&1; then
  log_info "Installing Docker Engine & Compose..."
  case "$FP_PKG_MGR" in
    apt-get)
      pkg_install docker.io || log_warn "Could not install docker.io via apt-get."
      pkg_install docker-compose-v2 2>/dev/null || pkg_install docker-compose || true
      ;;
    pacman)
      pkg_install docker || true
      pkg_install docker-compose || true
      ;;
    dnf)
      pkg_install docker || pkg_install moby-engine || true
      pkg_install docker-compose-plugin || pkg_install docker-compose || true
      ;;
    zypper)
      pkg_install docker || true
      pkg_install docker-compose || true
      ;;
  esac
else
  log_ok "Docker binary already installed: $(docker --version 2>/dev/null || echo ok)"
fi

if command -v dockerd >/dev/null 2>&1 || command -v docker >/dev/null 2>&1; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    run_sudo systemctl enable --now containerd docker || run_sudo systemctl enable --now docker || log_warn "Could not start docker via systemd."
  elif command -v service >/dev/null 2>&1; then
    run_sudo service docker start || log_warn "Could not start docker via service."
  fi

  if getent group docker >/dev/null 2>&1 && [ -n "${USER:-}" ] && ! id -nG "$USER" | grep -qw docker; then
    run_sudo usermod -aG docker "$USER" || true
    log_info "Added $USER to docker group (using sg docker for current session)."
  fi

  if docker info >/dev/null 2>&1 || sg docker -c "docker info" >/dev/null 2>&1; then
    log_ok "Docker daemon is active and reachable."
  else
    log_warn "Docker daemon unavailable in this environment; Fast-CDP will automatically use in-memory fallback."
  fi
else
  log_warn "Docker not installed; Fast-CDP will automatically use in-memory fallback."
fi
