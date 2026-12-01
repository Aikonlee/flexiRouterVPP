#!/usr/bin/env bash
# Run in an isolated mount/network namespace against an extracted VPP root.
# Usage: sudo unshare -mn --fork bash test/fib_connected_cover_regression.sh ROOT
set -euo pipefail
root=${1:?An extracted VPP root is required}
mount --make-rprivate /
mount -t sysfs sysfs "$root/sys"
mount -t proc proc "$root/proc"
mount -t tmpfs tmpfs "$root/dev/shm"
ip link set lo up
rm -f "$root/run/codex-fib.sock"
ulimit -c 0
chroot "$root" /usr/bin/vpp -c /etc/vpp-fib.conf &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
for i in {1..50}; do
    [[ -S "$root/run/codex-fib.sock" ]] && break
    kill -0 "$pid"
    sleep .2
done
cli() {
    local output
    output=$(chroot "$root" /usr/bin/vppctl -s /run/codex-fib.sock "$@")
    if grep -Eqi 'unknown input|error:|failed' <<< "$output"; then
        printf '%s\n' "$output" >&2
        return 1
    fi
    printf '%s\n' "$output"
}
cli create loopback interface
cli set interface state loop0 up
for iteration in {1..100}; do
    cli ip route add 198.18.0.0/24 via loop0 > /dev/null
    cli ip route add 198.18.0.0/24 via 203.0.113.1 > /dev/null
    cli ip route add 192.0.2.0/24 via 198.18.0.42 > /dev/null
    cli ip route del 198.18.0.0/24 via loop0 > /dev/null
    fib=$(cli show ip fib 198.18.0.42/32)
    grep -q '198.18.0.42/32' <<< "$fib"
    if grep -q 'ipv4-glean' <<< "$fib"; then
        echo 'Stale connected forwarding after path removal' >&2
        exit 1
    fi
    cli ip route add 198.18.0.0/24 via loop0 > /dev/null
    fib=$(cli show ip fib 198.18.0.42/32)
    grep -q 'arp-ipv4: via 198.18.0.42 loop0' <<< "$fib"
    cli ip route del 192.0.2.0/24 via 198.18.0.42 > /dev/null
    cli ip route del 198.18.0.0/24 via loop0 > /dev/null
    cli ip route del 198.18.0.0/24 via 203.0.113.1 > /dev/null
    kill -0 "$pid"
done
cli show version
echo 'PASS: 100 connected-cover delete/re-add cycles; recursive forwarding recovered'
