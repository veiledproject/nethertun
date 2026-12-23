#!/bin/sh
# Runs the examples in the container of `cargo xtask linux`, as root: the
# echo example answers a ping through its interface, the handover example
# hands its device from the helper to an engine running as `nobody`, the
# async example ends once its task has read a packet, the change example
# ends once it has closed its interface, the shut_down example must leave no
# route and end its reader, the uplink example holds its route until its
# input ends and then takes it back, and each other long-running example
# must still be running after three seconds.
set -eu
cargo build --examples --locked
bin="$CARGO_TARGET_DIR/debug/examples"

# Runs a command for three seconds, and fails where it ends before.
lasts() {
    status=0
    timeout 3 "$@" >/dev/null || status=$?
    if [ "$status" -ne 124 ]; then
        echo "$* ended with $status" >&2
        exit 1
    fi
}

# Runs an example for three seconds, and fails where it ends before.
runs() {
    example="$1"
    shift
    lasts "$bin/$example" "$@"
}

"$bin/capabilities"
timeout 10 "$bin/async_task" >/dev/null
timeout 10 "$bin/change" >/dev/null
said=$(timeout 10 "$bin/shut_down")
echo "$said" | grep -qx 'the route is there: false'
echo "$said" | grep -qx 'the reader was told: true'

"$bin/echo" >/dev/null &
echo=$!
sleep 1
ping -c 2 -W 2 10.7.0.2
kill "$echo"
wait "$echo" 2>/dev/null || true

# An uplink with a default route, for the full tunnel's socket to keep
# to: a dummy interface, as the container has no network.
ip link add nt-up type dummy
ip address add 192.0.2.2/24 dev nt-up
ip link set nt-up up
ip route add default via 192.0.2.1 dev nt-up

# Let the full tunnel drop its interface. Killing it would skip cleanup.
before=$(mktemp)
cp /etc/resolv.conf "$before"
defaults() {
    ip -4 route show table all exact default
    ip -6 route show table all exact default
}
routes=$(defaults)
timeout 15 "$bin/full_tunnel"
cmp "$before" /etc/resolv.conf
rm -f "$before"
if [ "$(defaults)" != "$routes" ]; then
    echo "full_tunnel changed the default routes" >&2
    exit 1
fi

for example in tap split_tunnel failover follow_uplink router; do
    runs "$example"
done

# The uplink example's host route, in whichever table it is.
host_route() {
    ip route show table all | grep '^192\.0\.2\.10 ' || true
}
held=$(mktemp)
{
    sleep 2
    host_route >"$held"
} | timeout 10 "$bin/uplink_route" >/dev/null
if ! grep -q . "$held"; then
    echo "uplink_route held no route" >&2
    exit 1
fi
rm -f "$held"
if [ -n "$(host_route)" ]; then
    echo "uplink_route left its route" >&2
    exit 1
fi

# Success requires a read in the engine and a clean return from send.
log=$(mktemp)
timeout 25 "$bin/handover" helper nobody >"$log" &
helper=$!
# The directory may exist before the helper starts listening.
for attempt in 1 2 3 4 5; do
    grep -q 'waiting for the engine' "$log" && break
    kill -0 "$helper" 2>/dev/null || break
    sleep 1
done
if ! grep -q 'waiting for the engine' "$log"; then
    cat "$log" >&2
    rm -f "$log"
    kill "$helper" 2>/dev/null || true
    wait "$helper" || true
    exit 1
fi
timeout 15 setpriv --reuid=nobody --regid=nogroup --clear-groups "$bin/handover" engine &
engine=$!
# Only the outgoing packet is needed. There is no host to answer it.
for n in 1 2 3; do
    ip route get 10.11.0.2 | grep -q 'dev tun0' || break
    ping -c 1 -W 1 10.11.0.2 >/dev/null || true
    kill -0 "$engine" 2>/dev/null || break
done
status=0
wait "$engine" || status=$?
wait "$helper" || status=$?
cat "$log"
rm -f "$log"
test "$status" -eq 0
echo "every example ran"
