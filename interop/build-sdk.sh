#!/usr/bin/env bash
# Builds the Rust side of the interoperability tests against a checkout of
# Anapaya's scion-sdk: pocketscion_network and stack_client.
#
#   build-sdk.sh <scion-sdk checkout>
#
# The programs are compiled as examples of the scion-stack crate, so that they
# use the dependency versions that the SDK itself is locked to. This adds two
# files to crates/scion-stack/examples of the checkout.
#
# Needs rustup, cmake, clang and protoc.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
sdk="$(cd "${1:?usage: build-sdk.sh <scion-sdk checkout>}" && pwd)"

cp "$here/pocketscion_network.rs" "$here/stack_client.rs" "$sdk/crates/scion-stack/examples/"
cd "$sdk"
cargo build --locked -p scion-stack --example pocketscion_network --example stack_client
