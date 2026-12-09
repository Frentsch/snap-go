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
| `snap` | `snap.Dialer`: an `snet.UnderlayDialer` that opens SCION sockets through a SNAP tunnel and keeps the tunnel identity registered; the SNAP control client (`GetSnapDataPlaneAddress`, `RegisterSnapTunIdentity`) |
| `discovery` | Client of Anapaya's endhost API discovery service, and `discovery.Select`, which picks an endhost API from the discovered groups as scion-stack does |
| `aa` | `aa.TokenSource`: SNAP tokens from the Anapaya AA in exchange for an API key, renewed before they expire |
| `snap/snaptun` | The WireGuard-format tunnel: handshake, transport, replay window, sessions. `snaptun.Tunnel` is the client; `snaptun.Server` is the responder of a SNAP data plane (first part of the Go SNAP server) |
| `snap/server` | The SNAP control plane (server side of `SnapControl`): SNAP token verification with a static Ed25519 key and/or a JWKS URL, and the identity registry, which is the tunnel server's authorizer. Follows the Rust SNAP's `snap-control` |
| `snap/gateway` | The SNAP data plane gateway: gives each tunnel the SNAP's IP and a port of its own, checks the source address of client packets, and forwards empty, standard and Hummingbird paths into the AS and replies back into the tunnels; answers SCMP echo and traceroute requests to its own address |
| `underlay` | `underlay.Select`: picks a SNAP or the UDP underlay from what the endhost API reports; with a SNAP, wraps the connector so that its paths lead to the SNAP and fit through the tunnel |
| `endhost` | **Interim** SCION endhost API client (`ListUnderlays`, `ListSegments`) and `endhost.Connector`, a `daemon.Connector` that replaces the daemon |
| `endhost/server` | **Interim** endhost API server for a SNAP's AS: `ListUnderlays` announces the SNAP, `ListSegments` asks the AS's control service |
| `endhost/endhosttest` | A fake endhost API server for tests |
| `cmd/scion-snap` | `ping`, `showpaths`, `traceroute` and `address` of the `scion` tool, with `--endhost-api` or `--endhost-discovery`, `--underlay` and `--aa` |
| `cmd/snap-server` | A SNAP: tunnel server, gateway, control plane and optionally the interim endhost API, configured by a TOML file |
| `gen/` | Generated protobuf and ConnectRPC code |

## Use in an application

```go
aaClient, err := aa.NewClient(aaURL)
tokens, err := aa.NewTokenSource(ctx, aaClient, apiKey) // or endhost.StaticToken(token)
defer tokens.Close()
client, err := endhost.NewClient(apiURL, endhost.WithTokenSource(tokens))
conn, err := endhost.NewConnector(ctx, client)          // paths, instead of the daemon
dialer, conn, err := underlay.Select(ctx, conn, underlay.Auto, tokens, 0) // 0: 1500-byte link
network := &snet.SCIONNetwork{Topology: topo, Underlay: dialer} // nil dialer: UDP
// Take the paths from the returned conn.
```

## MTU

The tunnel adds 60 bytes to every SCION packet: outer IPv4 (20) and UDP (8)
headers, the data message header (16) and the Poly1305 tag (16). On a
1500-byte link to the SNAP, it carries SCION packets of up to 1440 bytes.
The connector that `underlay.Select` returns for a SNAP caps the MTU of every
path and of the local AS at that, and a larger packet fails with
`snaptun.ErrPacketTooBig` instead of being sent. For a smaller link, pass its
MTU to `Select` (`--snap-link-mtu` in `scion-snap`).

Packets towards the host are not covered: a remote sender still uses the
SCION path MTU, which can be larger than what the tunnel carries.

## Tokens and the tunnel identity

The API key is the long-lived credential of a host. The AA exchanges it for
short-lived SNAP tokens (JWTs; 3600 s by default). The host sends the token
with every request to the endhost API and the SNAP control plane.

`snap.Dialer` registers the static public key of its tunnel identity with the
SNAP control plane. The registration expires with the token it was made with,
and the data plane checks it for every packet, so a tunnel stops carrying
packets when the token expires unless the identity is registered again with a
new token.

`aa.TokenSource` renews the token 60 s before it expires, retries every 5 s
on failure, and ignores tokens that live less than 10 s. With a token source
that renews (`snap.RenewingTokenSource`), the dialer registers the identity
again after every renewal, with up to 10 attempts and exponential backoff
(1 s, factor 1.2, at most 20 s, jitter 0.1 s); the first registration uses 5
attempts. A fixed token (`endhost.StaticToken`) is never renewed, so tunnels
stop working when it expires. The values are those of the Rust client in
scion-sdk. Close the dialer to stop the registrations.

`scion-snap` reads the API key from `SCION_AA_API_KEY` and the AA URL from
`--aa` or `SCION_AA_URL`, as an alternative to a fixed token in
`SCION_ENDHOST_TOKEN`.

## Endhost API discovery

A host does not need to know its endhost API. Anapaya's endhost API discovery
service lists them in groups, ordered by priority; the AA sends the URL of the
service for the API key with each token, and
`https://discovery.scion.anapaya.net` (`discovery.GlobalURL`) is the global
one. The discovery service needs no token.

```go
dc, err := discovery.NewClient(ts.DiscoveryURL()) // or discovery.GlobalURL
groups, err := dc.EndhostAPIs(ctx)
apiURL, conn, err := discovery.Select(ctx, groups, discovery.SelectConfig{},
	func(ctx context.Context, url string) (endhost.Connector, error) {
		client, err := endhost.NewClient(url, endhost.WithTokenSource(ts))
		if err != nil {
			return nil, err
		}
		return endhost.NewConnector(ctx, client)
	})
```

`discovery.Select` tries two random APIs of each of the first five groups,
starting group k after k × 500 ms or as soon as all tried APIs of group k-1
have failed, and returns the first that answers; it closes the others. The
values are those of scion-stack in scion-sdk.

`scion-snap` discovers the endhost API when `--endhost-api` is not set and
either `--aa` (with the AA's discovery URL, else the global one) or
`--endhost-discovery` (`SCION_ENDHOST_DISCOVERY`) is. `--log.level info` shows
the selected API.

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

`proto/anapaya/snap/v1` is the SNAP control API and `proto/anapaya/aa/v1` the
AA authentication API of Anapaya's
[scion-sdk](https://github.com/Anapaya/scion-sdk). `third_party/scion` holds
unmodified copies of the scionproto definitions that the endhost API imports;
they only resolve imports, and their Go code comes from scionproto.

## License

Apache 2.0, see [LICENSE](LICENSE).
