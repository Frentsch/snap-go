#!/usr/bin/env bash
# Builds static Linux binaries for a SNAP deployment:
#
#   snap-server  the SNAP; copy it to the host
#   snap-token   signs client tokens; keep it where the secret token key is
#
# Usage: deploy/build.sh [output directory]    (default: dist in the repository)
#
# Environment:
#   GO         Go binary (default: go on PATH, else the SDK that Bazel
#              downloaded for the scion checkout)
#   SCION_DIR  scion checkout to build against (default: ../scion next to the
#              repository, as in go.mod). It needs no changes for these two
#              binaries.
#   GOARCH     target architecture (default: amd64)
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
out="$(realpath -m "${1:-$repo/dist}")"
scion="$(cd "${SCION_DIR:-$repo/../scion}" && pwd)"

go="${GO:-$(command -v go || true)}"
if [ -z "$go" ] && command -v bazel >/dev/null; then
    base="$(cd "$scion" && bazel info output_base 2>/dev/null || true)"
    go="$(compgen -G "$base/external/*go_sdk*/bin/go" | head -n 1 || true)"
fi
if [ -z "$go" ]; then
    echo "No Go found; set GO." >&2
    exit 1
fi

# A copy of go.mod that points to $scion, so that the repository's own stays
# unchanged.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp "$repo/go.mod" "$repo/go.sum" "$tmp/"
"$go" mod edit -replace "github.com/scionproto/scion=$scion" "$tmp/go.mod"

mkdir -p "$out"
cd "$repo"
CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH:-amd64}" "$go" build -trimpath \
    -modfile="$tmp/go.mod" -o "$out/" ./cmd/snap-server ./internal/cmd/snap-token

describe() { git -C "$1" describe --always --dirty --abbrev=12 2>/dev/null || echo unknown; }
echo "Built with $("$go" env GOVERSION), snap-go $(describe "$repo"), scion $(describe "$scion"):"
ls -l "$out/snap-server" "$out/snap-token"
