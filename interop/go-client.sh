#!/usr/bin/env bash
# Tests our Go client with Anapaya's servers.
#
#   go-client.sh <pocketscion_network binary>    (see build-sdk.sh)
#
# Runs the PocketSCION network and the TestPocketSCION tests in
# snap/interop_test.go against its endhost API, discovery service and SNAP.
set -euo pipefail

network="$(realpath "${1:?usage: go-client.sh <pocketscion_network binary>}")"
repo="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'kill "$pid" 2>/dev/null || true; rm -rf "$work"' EXIT

cd "$repo"
go build -o "$work" ./internal/cmd/snap-token
go test -c -o "$work/snap.test" ./snap

TOKEN_KEY_FILE="$work/token.key" "$network" >"$work/network.env" 2>"$work/network.log" &
pid=$!
for _ in $(seq 100); do
    grep -q '^READY' "$work/network.env" && break
    sleep 0.1
done
if ! grep -q '^READY' "$work/network.env"; then
    echo "PocketSCION did not start:" >&2
    cat "$work/network.log" >&2
    exit 1
fi
cat "$work/network.env"
set -a
# shellcheck source=/dev/null
source <(grep '^SNAP_INTEROP_' "$work/network.env")
subscription=6f2d1c1e-7d0b-4a53-9a52-3f0f4c8f7a10
SNAP_INTEROP_TOKEN_NEXT="$("$work/snap-token" sign -subscription $subscription "$work/token.key" 5m)"
SNAP_INTEROP_TOKEN_SHORT="$("$work/snap-token" sign -subscription $subscription "$work/token.key" 15s)"
set +a

# The renewal test runs first, before its token expires.
"$work/snap.test" -test.v -test.run '^TestPocketSCIONTokenRenewal$' | tee "$work/test.log"
"$work/snap.test" -test.v -test.run '^TestPocketSCIONInterop$' | tee -a "$work/test.log"
if grep -q -- '--- SKIP' "$work/test.log"; then
    echo "Some tests did not run" >&2
    exit 1
fi
