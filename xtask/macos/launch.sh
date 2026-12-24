#!/bin/sh
# Launches the suite's app on this Mac and prints what it says until it ends:
#
#     xtask/macos/launch.sh <Suite.app> <run> [keep]
#
# The app goes to /Applications, where the system finds the packet tunnel
# extension it holds. One there already is updated in place, since macOS forgets
# the VPN the user allowed where it finds the app gone. It needs the desktop of a
# signed-in user, who allows the VPN when the app first asks.
set -eu

app=$1
shift
installed=/Applications/$(basename "$app")
if [ "$app" != "$installed" ]; then
    rsync -a --delete "$app/" "$installed/"
    app=$installed
fi
bundle=$(defaults read "$app/Contents/Info" CFBundleIdentifier)
services=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support
"$services/lsregister" -f "$app"
pluginkit -a "$app/Contents/PlugIns/Tunnel.appex"

out=$(mktemp -t nethertun-suite)
trap 'rm -f "$out"' EXIT
# An argument the app does not know is no document for it to open.
open -n -W -b "$bundle" --stdout "$out" --stderr "$out" \
    --args "$@" -NSTreatUnknownArgumentsAsOpen NO &
opened=$!

# Prints the whole lines after the first `told`.
told=0
tell() {
    have=$(wc -l < "$out" | tr -d ' ')
    if [ "$have" -gt "$told" ]; then
        sed -n "$((told + 1)),${have}p" "$out"
        told=$have
    fi
}
while kill -0 "$opened" 2>/dev/null; do
    tell
    sleep 1
done
wait "$opened" || true
tell
