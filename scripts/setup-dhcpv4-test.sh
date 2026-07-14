#!/usr/bin/env bash

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: setup-dhcpv4-test.sh [up|down]

Creates or removes a veth pair plus a client namespace for DHCPv4 testing.
This isolates the DHCP client so broadcasts and replies behave like a real
network instead of same-host loopback delivery.

Defaults:
  host iface: dhcp-host     10.66.77.1/24
  netns:     dhcptest
  ns iface:  dhcp-ns        10.66.77.2/24

Examples:
  sudo ./scripts/setup-dhcpv4-test.sh up
  sudo ./scripts/setup-dhcpv4-test.sh down
EOF
}

ACTION="${1:-up}"
HOST_IFACE="${HOST_IFACE:-dhcp-host}"
NS_NAME="${NS_NAME:-dhcptest}"
NS_IFACE="${NS_IFACE:-dhcp-ns}"
HOST_IPV4_CIDR="${HOST_IPV4_CIDR:-10.66.77.1/24}"
NS_IPV4_CIDR="${NS_IPV4_CIDR:-10.66.77.2/24}"

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run as root" >&2
    exit 1
  fi
}

host_iface_exists() {
  ip link show dev "${HOST_IFACE}" >/dev/null 2>&1
}

ns_exists() {
  ip netns list | awk '{print $1}' | grep -Fxq "${NS_NAME}"
}

bring_up() {
  if ! ns_exists; then
    ip netns add "${NS_NAME}"
  fi

  if ! host_iface_exists; then
    ip link add "${HOST_IFACE}" type veth peer name "${NS_IFACE}"
  fi

  if ip link show dev "${NS_IFACE}" >/dev/null 2>&1; then
    ip link set "${NS_IFACE}" netns "${NS_NAME}"
  fi

  ip addr replace "${HOST_IPV4_CIDR}" dev "${HOST_IFACE}"
  ip link set "${HOST_IFACE}" up

  ip netns exec "${NS_NAME}" ip addr replace "${NS_IPV4_CIDR}" dev "${NS_IFACE}"
  ip netns exec "${NS_NAME}" ip link set "${NS_IFACE}" up
  ip netns exec "${NS_NAME}" ip link set lo up

  echo "Host side:"
  ip -brief addr show dev "${HOST_IFACE}"
  echo "Namespace side:"
  ip netns exec "${NS_NAME}" ip -brief addr show dev "${NS_IFACE}"
}

bring_down() {
  if host_iface_exists; then
    ip link del "${HOST_IFACE}"
  fi

  if ns_exists; then
    ip netns del "${NS_NAME}"
  fi

  echo "Removed DHCPv4 test network"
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
