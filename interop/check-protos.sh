#!/usr/bin/env bash
# Compares our protobuf definitions of the shared APIs with Anapaya's.
#
#   check-protos.sh <scion-sdk checkout>
#
# Every difference that buf's breaking change detection finds, in either
# direction, must be in known-differences.txt: a message or RPC that only one
# side has, another field number, name or type, and so on. Comments and file
# names do not matter.
#
# Needs jq, and buf or Go.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(dirname "$here")"
sdk="$(cd "${1:?usage: check-protos.sh <scion-sdk checkout>}" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

buf=(buf)
command -v buf >/dev/null || buf=(go run github.com/bufbuild/buf/cmd/buf@v1.53.0)

# Collects the files of both sides at the same paths: those of the packages in
# proto/, and the files that they import.
mkdir -p "$work/ours" "$work/theirs"
cp -R "$repo/proto/." "$repo/third_party/scion/." "$work/ours/"
packages="$(grep -rh '^package ' "$repo/proto" | sort -u)"
while read -r line; do
    dir="$(tr . / <<<"${line//[ ;]/}" | sed 's/^package//')"
    files="$(grep -rlFx --include='*.proto' --exclude-dir={target,node_modules} "$line" "$sdk" || true)"
    if [ -z "$files" ]; then
        echo "FAIL: scion-sdk no longer has '$line'" >&2
        exit 1
    fi
    mkdir -p "$work/theirs/$dir"
    while read -r file; do cp "$file" "$work/theirs/$dir/"; done <<<"$files"
done <<<"$packages"
while read -r file; do
    theirs="$(find "$sdk" -path "*/${file#./}" -not -path '*/target/*' -print -quit)"
    if [ -z "$theirs" ]; then
        echo "FAIL: scion-sdk no longer has ${file#./}" >&2
        exit 1
    fi
    install -D -m 644 "$theirs" "$work/theirs/$file"
done < <(cd "$repo/third_party/scion" && find . -name '*.proto')
for side in ours theirs; do
    printf 'version: v2\nbreaking:\n  use: [PACKAGE]\n  except: [FILE_SAME_GO_PACKAGE]\n' >"$work/$side/buf.yaml"
done

# compare <prefix> <new> <old>: what <new> lacks or has changed, compared with
# <old>.
compare() {
    local status=0
    (cd "$work" && "${buf[@]}" breaking "$2" --against "$3" --error-format=json) \
        >"$work/out.json" 2>"$work/err.txt" || status=$?
    if [ "$status" != 0 ] && [ "$status" != 100 ]; then # 100: found differences
        cat "$work/err.txt" "$work/out.json" >&2
        exit 1
    fi
    jq -r --arg prefix "$1" '"\($prefix): \(.message)"' "$work/out.json"
}
{
    compare "from theirs to ours" ours theirs
    compare "from ours to theirs" theirs ours
} | sort -u >"$work/differences.txt"
sed '/^#/d;/^$/d' "$here/known-differences.txt" | sort -u >"$work/known.txt"

gone="$(comm -13 "$work/differences.txt" "$work/known.txt")"
if [ -n "$gone" ]; then
    printf 'No longer different, remove from known-differences.txt:\n%s\n' "$gone"
fi
new="$(comm -23 "$work/differences.txt" "$work/known.txt")"
if [ -n "$new" ]; then
    printf 'FAIL: new differences between our API definitions and those of scion-sdk:\n%s\n' "$new" >&2
    exit 1
fi
echo "OK: no new differences"
