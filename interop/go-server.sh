#!/usr/bin/env bash
# Tests our SNAP server with Anapaya's Rust client.
#
#   go-server.sh <stack_client binary>    (see build-sdk.sh)
#
# Runs a local SCION network (topology/tiny4.topo of scionproto: core 110,
# children 111 and 112) and a snap-server with the endhost API in 111 and in
# 112. stack_client then connects to both and exchanges packets.
#
# The SCION services are built from the scionproto version in go.mod. Needs
# Linux, Go, and Python 3 with plumbum, pyyaml and toml.
set -euo pipefail

client="$(realpath "${1:?usage: go-server.sh <stack_client binary>}")"
repo="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
mkdir -p "$work/bin" "$work/logs" "$work/gen-cache"
pids=()
cleanup() {
    status=$?
    trap - EXIT
    kill "${pids[@]}" 2>/dev/null || true
    wait 2>/dev/null || true
    if [ "$status" != 0 ]; then
        for log in "$work"/logs/*.log; do
            echo "== Last lines of $(basename "$log")" >&2
            tail -n 25 "$log" >&2
        done
    fi
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT

cd "$repo"
echo "== Building" >&2
go build -o "$work/bin" ./cmd/snap-server ./cmd/scion-snap ./internal/cmd/snap-token
go mod download github.com/scionproto/scion
scion="$(go list -m -f '{{.Dir}}' github.com/scionproto/scion)"
(cd "$scion" && go build -o "$work/bin" ./router/cmd/router ./control/cmd/control \
    ./scion-pki/cmd/scion-pki)

echo "== Starting the SCION network" >&2
# topogen runs an executable file in tools, but Go's module cache has none.
mkdir "$work/scion"
cp -R "$scion/tools" "$scion/topology" "$work/scion/"
chmod -R u+wx "$work/scion"
(cd "$work/scion" && PATH="$work/bin:$PATH" \
    python3 tools/topogen.py -c topology/tiny4.topo -o "$work/gen" >"$work/logs/topogen.log")
start() {
    local name=$1
    shift
    (cd "$work" && exec "$@" >"logs/$name.log" 2>&1) &
    pids+=($!)
}
for config in "$work"/gen/AS*/br*.toml; do
    start "$(basename "$config" .toml)" "$work/bin/router" --config "$config"
done
for config in "$work"/gen/AS*/cs*.toml; do
    start "$(basename "$config" .toml)" "$work/bin/control" --config "$config"
done

# The token checks are as strict as with an AA of our own: they must not get in
# the way of other clients.
"$work/bin/snap-token" keygen "$work"
mkdir "$work/other" && "$work/bin/snap-token" keygen "$work/other"
start_snap() { # <AS number> <IP address>
    "$work/bin/snap-server" keygen >"$work/tunnel-$1.key" 2>/dev/null
    cat >"$work/snap-$1.toml" <<TOML
topology = "$work/gen/ASff00_0_$1/topology.json"
log_level = "debug"
[tunnel]
listen = "$2:40000"
key_file = "$work/tunnel-$1.key"
[gateway]
address = "$2"
ports = "32000-32099"
[control]
listen = "$2:40001"
url = "http://$2:40001"
[tokens]
public_key_file = "$work/token.pub"
audience = "snap-$1"
issuers = ["interop"]
require_rate = true
[endhost_api]
enabled = true
TOML
    start "snap-server-$1" "$work/bin/snap-server" --config "$work/snap-$1.toml"
}
start_snap 111 127.0.1.1
start_snap 112 127.0.1.2

sign() { # <key directory> <AS number> <validity> [subscription]
    "$work/bin/snap-token" sign -issuer interop -audience "snap-$2" -up 10 -down 10 \
        ${4:+-subscription "$4"} "$1/token.key" "$3"
}

echo "== Waiting for paths" >&2
wait_for_path() { # <AS number> <IP address> <destination>
    local token
    token="$(sign "$work" "$1" 5m)"
    for _ in $(seq 60); do
        SCION_ENDHOST_TOKEN="$token" "$work/bin/scion-snap" showpaths "$3" --no-probe \
            --endhost-api "http://$2:40001" --underlay snap >"$work/logs/showpaths.log" 2>&1 &&
            return
        sleep 1
    done
    echo "No path from 1-ff00:0:$1 to $3 after 60 s" >&2
    return 1
}
wait_for_path 111 127.0.1.1 1-ff00:0:112
wait_for_path 112 127.0.1.2 1-ff00:0:111

echo "== Rust client against our server" >&2
subscription=6f2d1c1e-7d0b-4a53-9a52-3f0f4c8f7a10
export ENDHOST_API_A=http://127.0.1.1:40001 ENDHOST_API_B=http://127.0.1.2:40001
export TOKEN_A_SHORT_SECONDS=10
TOKEN_A="$(sign "$work" 111 5m "$subscription")"
TOKEN_B="$(sign "$work" 112 5m)"
TOKEN_INVALID="$(sign "$work/other" 111 5m)"
TOKEN_A_SHORT="$(sign "$work" 111 "${TOKEN_A_SHORT_SECONDS}s" "$subscription")"
export TOKEN_A TOKEN_B TOKEN_INVALID TOKEN_A_SHORT
timeout 180 "$client"
