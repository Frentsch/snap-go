# snap-go

A Go client for SNAP, Anapaya's SCION access tunnel, for the Go SCION stack
([scionproto/scion](https://github.com/scionproto/scion)). With it, Go
applications on hosts without a local SCION installation reach SCION through
a SNAP, as Rust (`scion-stack`) and Java
([JPAN](https://github.com/scionproto-contrib/jpan)) applications already can.

SNAP is not a core SCION component, so this client lives outside
scionproto/scion. It plugs into `snet` through the underlay hook
(`snet.SCIONNetwork.Underlay`), which knows nothing about SNAP.

Working name; meant for the scionproto-contrib organization.

## Packages

| Package | Contents |
| --- | --- |
| `snap` | `snap.Dialer`: an `snet.UnderlayDialer` that opens SCION sockets through a SNAP tunnel; the SNAP control client (`GetSnapDataPlaneAddress`, `RegisterSnapTunIdentity`) |
| `snap/snaptun` | The WireGuard-format tunnel: handshake, transport, replay window, sessions |
| `underlay` | `underlay.Select`: picks a SNAP or the UDP underlay from what the endhost API reports |
| `endhost` | **Interim** SCION endhost API client (`ListUnderlays`, `ListSegments`) and `endhost.Connector`, a `daemon.Connector` that replaces the daemon |
| `endhost/endhosttest` | A fake endhost API server for tests |
| `cmd/scion-snap` | `ping`, `showpaths`, `traceroute` and `address` of the `scion` tool, with `--endhost-api` and `--underlay` |
| `gen/` | Generated protobuf and ConnectRPC code |

## Use in an application

```go
client, err := endhost.NewClient(apiURL, endhost.WithTokenSource(endhost.StaticToken(token)))
conn, err := endhost.NewConnector(ctx, client)          // paths, instead of the daemon
dialer, err := underlay.Select(ctx, conn, underlay.Auto, endhost.StaticToken(token))
network := &snet.SCIONNetwork{Topology: topo, Underlay: dialer} // nil dialer: UDP
```

## The interim endhost API client

The SCION endhost API is being implemented in scionproto itself
([#5037](https://github.com/scionproto/scion/pull/5037) and the split-up
[#5013](https://github.com/scionproto/scion/pull/5013)). Until it is merged,
`endhost` and `proto/scion/endhost/v1` stand in for it. They use the same
protobuf package (`scion.endhost.v1`), services and field numbers, so they
talk to the same servers.

When the official client is merged, switch to it and delete `endhost`,
`proto/scion/endhost` and `gen/scion/endhost` in the same change. The two
generated copies of `scion.endhost.v1` must never be linked into one binary:
protobuf-go panics on duplicate registrations.

## Build and test

```sh
go build ./...
go test ./...
```

`go.mod` replaces `github.com/scionproto/scion` with `../scion`, a checkout
that has the `snet` underlay hook, until the hook is merged upstream.

The hook is not published yet. Until it is, building snap-go needs a local
scionproto checkout with the hook next to this repository.

The interoperability test against Anapaya's Rust SNAP (PocketSCION) runs when
`SNAP_INTEROP_ENDHOST_API` and `SNAP_INTEROP_AA` are set; see
`snap/interop_test.go`.

## Generated code

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.9
go install connectrpc.com/connect/cmd/protoc-gen-connect-go@v1.19.0
go run github.com/bufbuild/buf/cmd/buf@v1.53.0 lint
go run github.com/bufbuild/buf/cmd/buf@v1.53.0 generate
```

`proto/anapaya/snap/v1` is the SNAP control API of Anapaya's
[scion-sdk](https://github.com/Anapaya/scion-sdk). `third_party/scion` holds
unmodified copies of the scionproto definitions that the endhost API imports;
they only resolve imports, and their Go code comes from scionproto.

## License

Apache 2.0, see [LICENSE](LICENSE).
