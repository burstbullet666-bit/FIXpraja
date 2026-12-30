#!/usr/bin/env bash
# FIXpraja Multi-Distro Package Manager Abstraction (apt / pacman / dnf / zypper)

pkg_update() {
  case "$FP_PKG_MGR" in
    apt-get) run_sudo env DEBIAN_FRONTEND=noninteractive apt-get update -y ;;
    pacman)  run_sudo pacman -Sy --noconfirm ;;
    dnf)     run_sudo dnf makecache -y || true ;;
    zypper)  run_sudo zypper --non-interactive refresh ;;
    *)       log_warn "Unsupported package manager: $FP_PKG_MGR" ;;
  esac
}

pkg_install() {
  case "$FP_PKG_MGR" in
    apt-get) run_sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@" ;;
    pacman)  run_sudo pacman -S --needed --noconfirm "$@" ;;
    dnf)     run_sudo dnf install -y "$@" ;;
    zypper)  run_sudo zypper --non-interactive install -y "$@" ;;
    *)       log_err "Cannot install packages ($*): unknown package manager"; return 1 ;;
  esac
}

pkg_install_base_deps() {
  case "$FP_PKG_MGR" in
    apt-get)
      pkg_install ca-certificates git curl wget unzip tar xz-utils jq \
        build-essential python3 python3-venv python3-pip python3-dev \
        libffi-dev libssl-dev xclip || true
      ;;
    pacman)
      pkg_install ca-certificates git curl wget unzip tar xz jq \
        base-devel python python-pip xclip || true
      ;;
    dnf)
      pkg_install ca-certificates git curl wget unzip tar xz jq \
        gcc gcc-c++ make python3 python3-pip python3-devel openssl-devel libffi-devel xclip || true
      ;;
    zypper)
      pkg_install ca-certificates git curl wget unzip tar xz jq \
        gcc gcc-c++ make python3 python3-pip python3-devel libopenssl-devel libffi-devel xclip || true
      ;;
  esac
}

pkg_install_java21() {
  if [ -x /usr/lib/jvm/java-21-openjdk-amd64/bin/javac ] || [ -x /usr/lib/jvm/java-21-openjdk-arm64/bin/javac ]; then
    log_ok "OpenJDK 21 JDK already present in /usr/lib/jvm/"
    return 0
  fi
  if command -v java >/dev/null 2>&1 && command -v javac >/dev/null 2>&1; then
    local jver
    jver="$(java -version 2>&1 | head -n1)"
    if echo "$jver" | grep -qE '''"21\.'''; then
      log_ok "OpenJDK 21 already installed: $jver"
      return 0
    fi
  fi
  case "$FP_PKG_MGR" in
    apt-get) pkg_install openjdk-21-jdk ;;
    pacman)  pkg_install jdk21-openjdk ;;
    dnf)     pkg_install java-21-openjdk-devel ;;
    zypper)  pkg_install java-21-openjdk-devel ;;
  esac
}

pkg_install_node20() {
  local native_node=""
  native_node="$(PATH=$(echo "$PATH" | tr ':' '\n' | grep -v '^/mnt/' | paste -sd:) command -v node 2>/dev/null || true)"
  if [ -n "$native_node" ]; then
    local major
    major="$("$native_node" -v | sed 's/^v//' | cut -d. -f1)"
    if [ "${major:-0}" -ge 20 ]; then
      log_ok "Native Linux Node.js already installed: $("$native_node" -v) ($native_node)"
      return 0
    fi
  fi

  case "$FP_PKG_MGR" in
    apt-get)
      pkg_install nodejs npm || true
      local cur_major
      cur_major="$(node -v 2>/dev/null | sed 's/^v//' | cut -d. -f1 || echo 0)"
      if [ "${cur_major:-0}" -lt 20 ]; then
        local ns_host="deb.nodesource"".""com"
        local ns_url="https://${ns_host}/setup_22.x"
        if curl -fsSL "$ns_url" | run_sudo bash -; then
          pkg_install nodejs
        fi
      fi
      ;;
    pacman)
      pkg_install nodejs npm
      ;;
    dnf)
      pkg_install nodejs npm
      ;;
    zypper)
      pkg_install nodejs22 npm22 || pkg_install nodejs20 npm20 || pkg_install nodejs npm
      ;;
  esac
}

pkg_install_golang() {
  local native_go=""
  native_go="$(PATH=$(echo "$PATH" | tr ':' '\n' | grep -v '^/mnt/' | paste -sd:) command -v go 2>/dev/null || true)"
  if [ -n "$native_go" ]; then
    local gver
    gver="$("$native_go" version 2>/dev/null || true)"
    log_ok "Native Linux Go toolchain already installed: $gver ($native_go)"
    return 0
  fi

  case "$FP_PKG_MGR" in
    apt-get) pkg_install golang-go ;;
    pacman)  pkg_install go ;;
    dnf)     pkg_install golang ;;
    zypper)  pkg_install go ;;
    *)       log_warn "Cannot auto-install Go via unknown package manager ($FP_PKG_MGR)." ; return 1 ;;
  esac
}
