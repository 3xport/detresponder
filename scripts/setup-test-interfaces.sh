#!/usr/bin/env bash

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: setup-test-interfaces.sh [up|down]

Creates or removes a dummy interface for active/passive protocol testing.

Default interface:
  honeypot0    10.44.55.1/24
  honeypot0    fe80::7807:82ff:fed2:522a/64

Examples:
  sudo ./scripts/setup-test-interfaces.sh up
  sudo ./scripts/setup-test-interfaces.sh down
EOF
}

ACTION="${1:-up}"
IFACE_NAME="${IFACE_NAME:-honeypot0}"
IPV4_CIDR="${IPV4_CIDR:-10.44.55.1/24}"
IPV6_CIDR="${IPV6_CIDR:-fe80::7807:82ff:fed2:522a/64}"

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run as root" >&2
    exit 1
  fi
}

iface_exists() {
  ip link show dev "${IFACE_NAME}" >/dev/null 2>&1
}

bring_up() {
  if ! iface_exists; then
    ip link add "${IFACE_NAME}" type dummy
  fi

  ip link set "${IFACE_NAME}" up

  if ! ip -4 addr show dev "${IFACE_NAME}" | grep -Fq "${IPV4_CIDR%/*}"; then
    ip addr add "${IPV4_CIDR}" dev "${IFACE_NAME}"
  fi

  if ! ip -6 addr show dev "${IFACE_NAME}" | grep -Fq "${IPV6_CIDR%/*}"; then
    ip -6 addr add "${IPV6_CIDR}" dev "${IFACE_NAME}"
  fi

  echo "Interface ready:"
  ip -brief addr show dev "${IFACE_NAME}"
}

bring_down() {
  if iface_exists; then
    ip link del "${IFACE_NAME}"
    echo "Removed ${IFACE_NAME}"
    return
  fi
  echo "${IFACE_NAME} does not exist"
}

require_root

case "${ACTION}" in
  up)
    bring_up
    ;;
  down)
    bring_down
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    echo "error: unsupported action ${ACTION}" >&2
    usage
    exit 1
    ;;
esac
