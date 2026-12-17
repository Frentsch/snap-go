#!/usr/bin/env bash
# Builds static Linux binaries for a SNAP deployment:
#
#   snap-server  the SNAP; copy it to the host
#   snap-token   signs client tokens; keep it where the secret token key is
#   scion-snap   the client tool (ping, showpaths, ...), for testing the SNAP
#
# Usage: deploy/build.sh [output directory]    (default: dist in the repository)
#
# Environment:
#   GO         Go binary (default: go on PATH, else the SDK that Bazel
#              downloaded for the scion checkout in SCION_DIR, ../scion or
#              ../../hummingbird/scion)
#   SCION_DIR  scion checkout to build against, as it is checked out (default:
#              none, the version in go.mod). scion-snap needs the snet underlay
#              hook.
#   GOARCH     target architecture (default: amd64)
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
out="$(realpath -m "${1:-$repo/dist}")"

go="${GO:-$(command -v go || true)}"
if [ -z "$go" ] && command -v bazel >/dev/null; then
    for dir in "${SCION_DIR:-}" "$repo/../scion" "$repo/../../hummingbird/scion"; do
        [ -n "$dir" ] && [ -d "$dir" ] || continue
        base="$(cd "$dir" && bazel info output_base 2>/dev/null || true)"
        [ -n "$base" ] || continue
        go="$(compgen -G "$base/external/*go_sdk*/bin/go" | head -n 1 || true)"
        [ -z "$go" ] || break
    done
fi
if [ -z "$go" ]; then
    echo "No Go found; set GO." >&2
    exit 1
fi

describe() { git -C "$1" describe --always --dirty --abbrev=12 2>/dev/null || echo unknown; }

flags=()
if [ -n "${SCION_DIR:-}" ]; then
    scion="$(cd "$SCION_DIR" && pwd)"
    version="$scion $(describe "$scion")"
    if ! grep -rqs 'UnderlayDialer interface' "$scion/pkg/snet"; then
        echo "$version lacks the snet underlay hook, which scion-snap needs." >&2
        exit 1
    fi
    # A copy of go.mod, so that the repository's own stays unchanged.
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cp "$repo/go.mod" "$repo/go.sum" "$tmp/"
    "$go" mod edit -replace "github.com/scionproto/scion=$scion" "$tmp/go.mod"
    flags+=("-modfile=$tmp/go.mod")
fi

mkdir -p "$out"
cd "$repo"
if [ -z "${version:-}" ]; then
    version="$("$go" list -m -f '{{with .Replace}}{{.Path}} {{.Version}}{{else}}{{.Version}}{{end}}' \
        github.com/scionproto/scion)"
fi
CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH:-amd64}" "$go" build -trimpath \
    "${flags[@]}" -o "$out/" ./cmd/snap-server ./cmd/scion-snap ./internal/cmd/snap-token

echo "Built with $("$go" env GOVERSION), snap-go $(describe "$repo"), scion $version:"
ls -l "$out/snap-server" "$out/scion-snap" "$out/snap-token"
