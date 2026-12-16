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
#              downloaded for the scion checkout)
#   SCION_DIR  scion checkout to build against (default: ../scion next to the
#              repository, as in go.mod)
#   SCION_REF  branch or commit of that checkout to build
#              (default: snet-underlay-dialer-upstream, which go.mod is tidied
#              for). The files checked out do not matter and stay unchanged.
#              Empty: build the files as they are checked out. scion-snap
#              needs the snet underlay hook; the other two do not.
#   GOARCH     target architecture (default: amd64)
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
out="$(realpath -m "${1:-$repo/dist}")"
scion="$(cd "${SCION_DIR:-$repo/../scion}" && pwd)"
ref="${SCION_REF-snet-underlay-dialer-upstream}"

go="${GO:-$(command -v go || true)}"
if [ -z "$go" ] && command -v bazel >/dev/null; then
    base="$(cd "$scion" && bazel info output_base 2>/dev/null || true)"
    go="$(compgen -G "$base/external/*go_sdk*/bin/go" | head -n 1 || true)"
fi
if [ -z "$go" ]; then
    echo "No Go found; set GO." >&2
    exit 1
fi

describe() { git -C "$1" describe --always --abbrev=12 "${@:2}" 2>/dev/null || echo unknown; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
if [ -n "$ref" ]; then
    if ! commit="$(git -C "$scion" rev-parse --verify --quiet "$ref^{commit}")"; then
        echo "$scion has no branch or commit $ref; set SCION_REF." >&2
        exit 1
    fi
    src="$tmp/scion"
    mkdir "$src"
    git -C "$scion" archive "$commit" | tar -x -C "$src"
    version="$(describe "$scion" "$commit") ($ref)"
else
    src="$scion"
    version="$(describe "$scion" --dirty) (as checked out)"
fi
if ! grep -rqs 'UnderlayDialer interface' "$src/pkg/snet"; then
    echo "scion $version lacks the snet underlay hook, which scion-snap needs." >&2
    exit 1
fi

# A copy of go.mod that points to $src, so that the repository's own stays
# unchanged.
cp "$repo/go.mod" "$repo/go.sum" "$tmp/"
"$go" mod edit -replace "github.com/scionproto/scion=$src" "$tmp/go.mod"

mkdir -p "$out"
cd "$repo"
CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH:-amd64}" "$go" build -trimpath \
    -modfile="$tmp/go.mod" -o "$out/" ./cmd/snap-server ./cmd/scion-snap \
    ./internal/cmd/snap-token

echo "Built with $("$go" env GOVERSION), snap-go $(describe "$repo" --dirty), scion $version:"
ls -l "$out/snap-server" "$out/scion-snap" "$out/snap-token"
