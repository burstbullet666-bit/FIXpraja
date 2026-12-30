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

DESK_USER="${SUDO_USER:-$USER}"
if [ "$DESK_USER" = "root" ]; then
  for cand in /home/*; do
    if [ -d "$cand/Desktop" ]; then
      DESK_USER="$(basename "$cand")"
      break
    fi
  done
fi
DESK_HOME="$(eval echo "~$DESK_USER")"
DESK_DIR="$DESK_HOME/Desktop"

if command -v dockerd >/dev/null 2>&1 || command -v docker >/dev/null 2>&1; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    run_sudo systemctl enable --now containerd docker || run_sudo systemctl enable --now docker || log_warn "Could not start docker via systemd."
  elif command -v service >/dev/null 2>&1; then
    run_sudo service docker start || log_warn "Could not start docker via service."
  fi

  if getent group docker >/dev/null 2>&1; then
    for u in "$USER" "$DESK_USER"; do
      if [ -n "${u:-}" ] && id "$u" >/dev/null 2>&1 && ! id -nG "$u" | grep -qw docker; then
        run_sudo usermod -aG docker "$u" || true
        log_info "Added $u to docker group."
      fi
    done
  fi

  if [ -d "$DESK_DIR" ]; then
    cat << "DESKEOF" > "$DESK_DIR/Docker.desktop"
[Desktop Entry]
Version=1.0
Type=Application
Name=Docker (FIXpraja)
Comment=Docker Engine Containers & Status
Exec=bash -lc '\''if command -v docker-desktop >/dev/null 2>&1; then exec docker-desktop; else echo "=== Docker Engine Status ==="; docker ps -a; echo ""; echo "=== Docker Images ==="; docker images; echo ""; echo "Ketik perintah docker di bawah (exit untuk tutup):"; exec bash; fi'\''
Icon=utilities-terminal
Terminal=true
Categories=System;Development;
StartupNotify=true
DESKEOF
    chmod 755 "$DESK_DIR/Docker.desktop"
    run_sudo chown "$DESK_USER:$DESK_USER" "$DESK_DIR/Docker.desktop" 2>/dev/null || true
    if command -v gio >/dev/null 2>&1; then
      su - "$DESK_USER" -c "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$(id -u)/bus gio set \"\$HOME/Desktop/Docker.desktop\" metadata::trusted true" 2>/dev/null || true
    fi
    log_ok "Desktop shortcut created: $DESK_DIR/Docker.desktop"
  fi

  if docker info >/dev/null 2>&1 || sg docker -c "docker info" >/dev/null 2>&1; then
    log_ok "Docker daemon is active and reachable."
  else
    log_warn "Docker daemon unavailable in this environment; Fast-CDP will automatically use in-memory fallback."
  fi
else
  log_warn "Docker not installed; Fast-CDP will automatically use in-memory fallback."
fi
