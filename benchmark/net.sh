#!/usr/bin/env bash
set -euo pipefail

NS=stint-bench
HOST_DEV=bench0
NS_DEV=bench1
HOST_IP=10.200.0.1
NS_IP=10.200.0.2
PREFIX=24
EXTRA_IPS=${EXTRA_IPS:-10}
ATTACH_FILE=/run/stint/attach
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
STINT=${STINT:-$ROOT/target/release/stint}

need_root() {
    if [[ $EUID -ne 0 ]]; then
        echo "run as root: sudo $0 $1" >&2
        exit 1
    fi
}

up() {
    if [[ -e /run/netns/$NS ]]; then
        echo "$NS already exists, run '$0 down' first" >&2
        exit 1
    fi
    if (( EXTRA_IPS < 0 || EXTRA_IPS > 150 )); then
        echo "EXTRA_IPS must be between 0 and 150" >&2
        exit 1
    fi

    ip netns add "$NS"
    ip link add "$HOST_DEV" type veth peer name "$NS_DEV"
    ip link set "$NS_DEV" netns "$NS"

    sysctl -qw "net.ipv6.conf.$HOST_DEV.disable_ipv6=1"
    ip netns exec "$NS" sysctl -qw "net.ipv6.conf.$NS_DEV.disable_ipv6=1"

    ip addr add "$HOST_IP/$PREFIX" dev "$HOST_DEV"
    ip link set "$HOST_DEV" up

    ip -n "$NS" addr add "$NS_IP/$PREFIX" dev "$NS_DEV"
    for i in $(seq 1 "$EXTRA_IPS"); do
        ip -n "$NS" addr add "10.200.0.$((100 + i))/$PREFIX" dev "$NS_DEV"
    done
    ip -n "$NS" link set lo up
    ip -n "$NS" link set "$NS_DEV" up

    echo "host:   $HOST_DEV $HOST_IP"
    echo "netns:  $NS $NS_DEV $NS_IP (+$EXTRA_IPS extra: 10.200.0.101..10.200.0.$((100 + EXTRA_IPS)))"
    echo
    if [[ ! -x $STINT ]]; then
        echo "warning: $STINT not found, run 'cargo build --release' first" >&2
    fi
    echo "attach: sudo $STINT up --dev $HOST_DEV"
    echo "test:   sudo ip netns exec $NS ping $HOST_IP"
}

down() {
    if grep -qs "^$HOST_DEV " "$ATTACH_FILE"; then
        echo "stint is attached to $HOST_DEV, run 'sudo $STINT down' first" >&2
        exit 1
    fi
    ip link del "$HOST_DEV" 2>/dev/null || true
    ip netns del "$NS" 2>/dev/null || true
    echo "removed $NS and $HOST_DEV"
}

status() {
    if [[ ! -e /run/netns/$NS ]]; then
        echo "not set up"
        return
    fi
    ip -br addr show dev "$HOST_DEV"
    ip -n "$NS" -br addr show dev "$NS_DEV"
    echo
    ip link show dev "$HOST_DEV" | grep -o 'xdp[a-z]*' | head -1 | sed 's/^/xdp mode: /' || true
}

case "${1:-}" in
    up) need_root up; up ;;
    down) need_root down; down ;;
    status) need_root status; status ;;
    *) echo "usage: $0 up|down|status" >&2; exit 1 ;;
esac
