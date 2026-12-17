# Interoperability with scion-sdk

These tests check that snap-go stays compatible with Anapaya's
[scion-sdk](https://github.com/Anapaya/scion-sdk), in both directions:

| Script | What it checks |
| --- | --- |
| `check-protos.sh` | Our protobuf definitions of the shared APIs against theirs |
| `go-client.sh` | Our client with their servers: endhost API, discovery service and SNAP of PocketSCION (`snap/interop_test.go`) |
| `go-server.sh` | Their client (`scion-stack`, as applications use it) with our `snap-server`: two SNAPs in a local SCION network |

Both directions cover the API calls, the tunnel, SCION packets, a tunnel that
outlives its first token, and the refusal of an invalid token.

The workflow [`interop.yml`](../.github/workflows/interop.yml) runs them for
every push, against the latest release of scion-sdk and against its `main`
branch. It takes the version of that moment, so a change in scion-sdk shows up
in the next run. To check without a push, start the workflow by hand ("Run
workflow" on GitHub; this needs the workflow on the default branch).

## When it fails

- **API definitions match**: the output lists what changed. Update `proto/` and
  the code, or, if the difference is harmless, add the line with the reason to
  `known-differences.txt`.
- **Build Anapaya's client and servers**: the Rust API that
  `pocketscion_network.rs` or `stack_client.rs` uses has changed. This says
  nothing about the protocol; adapt the two programs. They must compile with
  the latest release and with `main`.
- **Our client with Anapaya's servers**, **Anapaya's client with our server**:
  the two do not work together any more. If only `main` fails, the next release
  will break it.

## Run locally

This needs Linux, Go, jq, rustup, cmake, clang, and Python 3.

```sh
git clone https://github.com/Anapaya/scion-sdk /tmp/scion-sdk
pip install plumbum==1.6.9 pyyaml==6.0.1 toml==0.10.2
interop/check-protos.sh /tmp/scion-sdk
interop/build-sdk.sh /tmp/scion-sdk
interop/go-client.sh /tmp/scion-sdk/target/debug/examples/pocketscion_network
interop/go-server.sh /tmp/scion-sdk/target/debug/examples/stack_client
```

## Not covered

- The AA: scion-sdk has a client for Anapaya's AA, but not the AA itself, so
  `aa` is only compared by its protobuf definitions.
- The Java client (JPAN).
- TLS, jumbo packets, and the session renewal of a tunnel after 120 s.
