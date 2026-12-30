#!/usr/bin/env bash
set -euo pipefail
source "$FIXPRAJA_HOME/installers/linux/lib/common.sh"
source "$FIXPRAJA_HOME/installers/linux/lib/pkg_mgr.sh"
detect_system

pkg_update
pkg_install_base_deps

if [ "${FP_INSTALL_BURP:-true}" = "true" ]; then
  pkg_install_java21
fi

if [ "${FP_INSTALL_FASTCDP:-true}" = "true" ]; then
  pkg_install_node20
fi
