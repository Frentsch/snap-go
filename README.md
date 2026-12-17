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
| `snap/server` | The SNAP control plane (server side of `SnapControl`): SNAP token verification with a static Ed25519 key and/or a JWKS URL, and the identity registry, which is the tunnel server's authorizer and holds the limits of each subscription. Follows the Rust SNAP's `snap-control` |
| `snap/gateway` | The SNAP data plane gateway: gives each tunnel the SNAP's IP and a port of its own, checks the source address of client packets, and forwards empty, standard and Hummingbird paths into the AS and replies back into the tunnels; answers SCMP echo and traceroute requests to its own address |
| `underlay` | `underlay.Select`: picks a SNAP or the UDP underlay from what the endhost API reports; with a SNAP, wraps the connector so that its paths lead to the SNAP and fit through the tunnel |
| `endhost` | **Interim** SCION endhost API client (`ListUnderlays`, `ListSegments`) and `endhost.Connector`, a `daemon.Connector` that replaces the daemon |
| `endhost/server` | **Interim** endhost API server for a SNAP's AS: `ListUnderlays` announces the SNAP, `ListSegments` asks the AS's control service |
| `endhost/endhosttest` | A fake endhost API server for tests |
| `cmd/scion-snap` | `ping`, `showpaths`, `traceroute` and `address` of the `scion` tool, and `snaps`, which lists the SNAPs of all discovered endhost APIs; with `--endhost-api` or `--endhost-discovery`, `--underlay` and `--aa` |
| `cmd/snap-server` | A SNAP: tunnel server, gateway, control plane and optionally the interim endhost API, configured by a TOML file |
| `internal/udpsock` | UDP sockets for the data path: batches of datagrams without memory allocation (`recvmmsg`, `sendmmsg`), receive buffers beyond `net.core.rmem_max` where permitted, and several sockets on one address (`SO_REUSEPORT`) |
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

### Jumbo frames

The tunnel has no MTU of its own: set the link MTU to that of a jumbo link
(`snap.Config.LinkMTU`, the `linkMTU` of `underlay.Select`,
`--snap-link-mtu 9000`) and it carries SCION packets of up to the link MTU
minus 60 bytes, 8940 bytes on a 9000-byte link. The limits are:

- The Go tunnel, server and gateway carry SCION packets of up to 9440 bytes
  (`snaptun.MaxPacket`), whatever the link MTU, and drop larger ones.
- snet sends and receives SCION packets of up to 9188 bytes
  (`common.SupportedMTU`), so a link MTU above 9248 gains nothing.
- Anapaya's Rust data plane receives and sends datagrams of up to 9216 bytes
  (`PACKET_BUF_SIZE` in `snap-dataplane`), SCION packets of up to 9184 bytes.
  Interoperability with jumbo packets is not tested.
- The connector caps every path's MTU at the tunnel's, not the other way
  round: the paths must allow jumbo packets too. Their MTU comes from the
  topologies of the ASes on the path (`mtu` of the AS and of each link;
  topogen's default is 1472), and the AS's internal network between the
  gateway and the border routers must carry them.
- Neither the endhost API (`Snap` has no MTU) nor the SNAP control plane
  announces the link MTU, so the host has to be configured with it. The Go
  SNAP does not know a client's link MTU either and sends every packet for a
  client as it arrives.
- If the link MTU is set higher than the network path to the SNAP carries,
  Linux fragments the outer UDP datagrams to the route's MTU (snaptun leaves
  `IP_MTU_DISCOVER` at the kernel's default). This works on loopback with a
  1500-byte MTU (`BenchmarkThroughput` in a network namespace), but a lost
  fragment loses the whole packet, and middleboxes on the Internet often drop
  fragments. Use jumbo frames only where the link to the SNAP carries them.

## Throughput

Without a [rate limit](#limits-per-subscription), the tunnel limits throughput
only through CPU: the protocol itself has no limit on data (only handshakes are
limited, to 51,200 per second before the server asks for cookies). On the wire, a tunneled packet is 32 bytes larger than the
same SCION packet over the UDP underlay (data message header and tag; the
outer IPv4 and UDP headers are the same), 2.2% of a 1440-byte packet.

`BenchmarkThroughput` measures snet sockets on loopback, either both on the
UDP underlay (`udp`) or one of them behind a tunnel to an in-process data
plane, wired as in `snap-server` (`snap-up`: the client sends, `snap-down`:
it receives):

```sh
go test ./snap -run '^$' -bench Throughput -benchtime 100000x
```

Each flow keeps at most 64 packets in flight (`-snapbench.window`; 0 sends as
fast as possible). The data plane has as many sockets as `snap-server` by
default (`-snapbench.sockets`), and all SNAP sockets ask for 4 MiB receive
buffers (`-snapbench.readbuffer`; -1 keeps the kernel's default). On an
i7-7820X (16 threads), without `CAP_NET_ADMIN` and with
`net.core.rmem_max` at 208 KiB, SCION payload in Mbit/s (median of five runs
for UDP and eight for SNAP, loss where there was any):

| Payload | Flows | UDP | SNAP up | SNAP down |
| --- | --- | --- | --- | --- |
| 64 B | 1 | 47 | 49 | 52 |
| 1396 B (1440-byte packets) | 1 | 893 | 896 | 976 |
| 8896 B (jumbo, 9000-byte link) | 1 | 3500 | 2950 (5.5% loss) | 3740 (1.9% loss) |
| 64 B | 4 | 148 | 94 | 143 |
| 1396 B | 4 | 2230 | 1950 (5.0% loss) | 2720 |
| 8896 B | 4 | 5720 | 5350 (8.6% loss) | 6180 (0.7% loss) |

SNAP can be faster than the UDP underlay here because its receivers take
several packets per system call, and snet one. What is left is mostly snet's
own work: 46 to 48 allocations per packet on either underlay. Jumbo packets
carry three to four times as much as 1440-byte packets, since most of the cost
is per packet. The numbers compare the CPU cost of the two paths on one
machine; they depend on the machine and its packet filter, and are not what a
real link carries.

The loss with jumbo packets comes from the capped receive buffers: 64 of them
do not fit. With 16 in flight (`-snapbench.window 16`) it is at most 0.5%.
With four flows on 16 sockets, whether two flows share a socket depends on
their ports, and the uplink results vary by up to a factor of three between
runs. For comparisons, `-snapbench.sockets 1` is steadier.

With one socket and the kernel's default buffers (`-snapbench.sockets 1
-snapbench.readbuffer -1`, as before the data plane had either), SNAP did
not scale with flows: four flows of 1396-byte packets carried 472 Mbit/s up
with 63% loss and 725 Mbit/s down, jumbo packets about 1.8 and 2.0 Gbit/s
with over 60% loss. The data plane received all clients' packets in one
goroutine, and those it could not take in time overflowed the socket's
receive buffer (the kernel's `RcvbufErrors` matched the loss). Larger buffers
alone cut the loss of small packets, but not of large ones: they absorb
bursts, not a lack of CPU.

### Sockets and receive buffers

The data plane reads several sockets on its address (`snaptun.Listen` with
`ServerConfig.Sockets`; `tunnel.sockets` in `snap-server`, by default the
number of CPUs), each in a goroutine of its own. The sockets share the
address with `SO_REUSEPORT`, and the kernel spreads the clients across them
by address and port: the packets of one tunnel always arrive on the same
socket, in order, and the server answers on it. One tunnel therefore gains
nothing; many tunnels use several cores. Only processes of the same user can
bind to the address too. Several sockets are supported on Linux only.

Every socket on the data path asks for a 4 MiB receive buffer: the data
plane's (`ServerConfig.ReadBuffer`, `tunnel.read_buffer`), the gateway's
tunnel sockets (`gateway.Config.ReadBuffer`, `gateway.read_buffer`), and the
client's (`snaptun.Config.ReadBuffer`, `snap.Config.ReadBuffer`). -1 keeps the
kernel's default. Linux grants at most `net.core.rmem_max` (often 208 KiB)
unless the process has `CAP_NET_ADMIN`, in which case the sockets use
`SO_RCVBUFFORCE`; the data plane and the gateway log when they got less. To
give `snap-server` the full buffers, raise the limit:

```sh
sysctl -w net.core.rmem_max=4194304
```

or run it with `CAP_NET_ADMIN` (`AmbientCapabilities=CAP_NET_ADMIN` in a
systemd unit).

### Locking

Data messages take no lock that tunnels share, so the sockets' goroutines do
not wait for each other:

- The server finds a tunnel in a `sync.Map` and its sessions and socket
  through an atomic pointer to an immutable snapshot. A handshake or the
  client's confirmation of a new session replaces the snapshot under the
  tunnel's own mutex; the server's mutex only orders handshakes, expiry and
  `Close`. The times of the last packet in each direction are atomics.
- With an `snaptun.ExpiringAuthorizer`, which `server.Registry` is, the
  server caches until when a tunnel's identity is authorized, and its account,
  and asks again
  only when that time has passed or the registry's revocation epoch has
  changed. The registry changes the epoch whenever an identity loses its
  authorization early: another identity took its token key, or it was
  registered again with an earlier expiry. A tunnel therefore still stops at
  the first packet after its registration ends. Other authorizers are asked
  for every packet, as before.
- The gateway finds a tunnel's socket in an array indexed by port, with
  atomic pointers, instead of a map behind its mutex.

`BenchmarkServerDataPath` (in `snap/snaptun`) hands sealed 64-byte data
messages to the server from 16 goroutines, one tunnel each, without I/O:

```sh
go test ./snap/snaptun -run '^$' -bench ServerDataPath -benchtime 1000000x
```

On the machine above, a packet took 478 ns of wall time with the server's
mutex and the registry's lock on every packet, 134 ns without the mutex, and
110 ns with the cached authorization as well. Without memory allocation (see
below), it takes 52 ns. `BenchmarkThroughput` does not show the effect of the
locking, because its results vary more than that between runs.

### Buffers and batches

- **No allocation per packet.** The tunnel and the server decrypt messages in
  the buffer that they were received in, and encrypt into recycled buffers.
- **Batches.** On Linux, the tunnel, the server and the gateway receive with
  `recvmmsg`, and the server and the gateway send with `sendmmsg`
  (`internal/udpsock`; `golang.org/x/net` has the same calls, but allocates
  for every received packet). A batch is what has arrived, at most 64
  messages, so nothing waits for a batch to fill. The server hands the packets
  that arrived from a client in a row to `ServerConfig.OnPackets`, and
  `Server.WritePackets` sends several. The client still sends one packet per
  system call, because snet hands it one at a time.
- **Memory.** Each socket of the server holds 64 buffers of 9.25 KiB. The
  gateway's and the client's sockets start with one and grow to 32 under load.
- **Waiting for the reader.** The client decrypts into a queue of 256 packets.
  When it is full, the tunnel stops receiving until the application reads, so
  that more packets wait in the socket's receive buffer, as with a plain UDP
  socket. It does not wait during a handshake, or if nobody has read for
  100 ms; then it drops packets. Otherwise the handshake responses, which come
  through the same socket, would be stuck, and the session of an application
  that only sends would end. Decrypting in `ReadPacket` instead of in a
  goroutine has the same problem.

### Possible improvements

- **UDP segmentation offload (GSO, GRO).** The kernel still handles every
  datagram of a batch on its own. With `UDP_SEGMENT`, packets of the same
  size to one client pass through its UDP stack as one; `UDP_GRO` does the
  same for receiving. The server already encrypts a batch into one piece of
  memory, as `UDP_SEGMENT` needs it. It does not work for datagrams larger
  than the route's MTU and needs a fallback.
- **snet.** It allocates about 46 times per packet and makes one system call
  for each. Improving that helps both underlays and belongs in scionproto.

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

### Token checks of the SNAP

`snap-server` verifies tokens as Anapaya's SNAP does: signature, `exp`, and the
audience `snap`. It also checks `nbf`. With an AA of your own, turn on the other
checks too:

```toml
[tokens]
jwks_url = "https://keys.example.org/jwks.json"
audience = "snap-zrh1"         # this SNAP's ID; default: "snap"
issuers = ["aa.example.org"]   # default: not checked
require_rate = true            # default: limits.default_rate_mbps applies
```

- **`audience`** keeps tokens for one SNAP from working at another. `aud` can be
  an array, for tokens that are valid at several SNAPs, but Anapaya's SNAP does
  not accept one.
- **`require_rate`** rejects tokens without a rate in
  [`snap_limits`](#limits-per-subscription).
- **Without `public_key`,** tokens need a key ID (`kid`) from the key set.

**Revoking a key.** Remove it from the key set. At the next fetch, every
`jwks_refresh` (10 minutes by default), the SNAP stops accepting its tokens and
ends the tunnels that were registered with them, whatever their expiry. So when
you rotate keys, keep the old one in the set until its last token has expired. If
the key set cannot be fetched or has no usable key, the SNAP keeps the keys that
it has: to revoke the only key, put a new one in its place. A changed
`public_key` takes effect at the restart, also for the registrations in
`state_file`.

## Limits per subscription

A subscription (a purchase of SCION access) grants a rate in each direction and
a number of tunnels. The SNAP enforces them for all tunnels of the subscription
together, whichever identity or host they belong to, so more tunnels or hosts
do not get more bandwidth. The rate is a maximum, not a guarantee: the operator
must not sell more than the SNAP and its links carry.

The token's `pssid` identifies the subscription. Its limits are in an optional
private claim, so the SNAP needs no customer database, and clients and other
SNAPs need not know about it:

```json
"snap_limits": {"up_bps": 5000000, "down_bps": 20000000, "tunnels": 8}
```

`up_bps` is from the client, `down_bps` to the client, in bit/s; if only one is
given, it applies to each direction. `snap-server` rejects a token whose claim
is malformed. For what a token does not set, the configuration has defaults:

```toml
[limits]
default_rate_mbps = 10   # the default, in each direction; -1: no limit
default_tunnels = 32     # the default; -1: no limit
burst = "1s"             # the default
min_packet = 256         # the default, in bytes; -1: actual sizes
```

Tokens of the Anapaya AA have no such claim, so the defaults apply. If one
Anapaya subscription covers the users of a whole organization, they share its
limits, and both defaults are probably too low.

With several valid tokens, the limits of the one issued last apply (`iat`,
version 1 tokens only), so an older token does not undo a change.

- **What counts.** The size of the packets between client and SNAP, including
  the overhead of the tunnel: the SCION packet plus 60 bytes with IPv4, or 80
  with IPv6. Every packet that the SNAP forwards counts, Hummingbird packets
  included: border routers do not drop what exceeds a reservation but forward it
  as best effort, so exempt packets would have no limit. Smaller packets count as `min_packet`, because most of the cost of
  forwarding is per packet: at 256 bytes, 20 Mbit/s allow 9,766 packets per
  second. Handshakes do not count.
- **Bursts.** A subscription that was idle can send what its rate allows in
  `burst` at once, 2.5 MB at 20 Mbit/s and 1 s. Over a longer time, it gets
  its rate.
- **Excess packets are dropped,** not queued, so they add no delay and need no
  memory. The server drops packets from clients before decrypting them, and
  packets to clients before encrypting them. Packets that fail to decrypt do
  not use up the rate, so nobody else can exhaust it from outside the tunnel.
  Anybody can use up the rate to a client by sending packets to it, however.
  Keepalives are never dropped.
- **Tunnels.** Every SCION socket of a client needs a tunnel and a port of the
  SNAP. Clients do not tell the SNAP when they close a tunnel. At the limit, a
  new tunnel therefore replaces the one that has been silent for longest, if
  that is at least 30 s; clients send a keepalive every 10 s. If all tunnels
  are in use, the SNAP does not answer the handshake. The client repeats it, so
  its connection takes up to 30 s, or times out.
- **Identities.** An identity belongs to the subscription that registered it
  until the registration expires. Another subscription that registers it gets
  the error `already_exists`.

`Registry.Accounts` returns the current subscriptions with their limits and
usage: packets and bytes forwarded and dropped in each direction, and refused
tunnels. `snap-server` exports them as [metrics](#metrics).

To try it, `snap-token` signs tokens with limits (rates in Mbit/s). Tokens
without `-subscription` get a random one, each with limits of its own:

```sh
go run ./internal/cmd/snap-token sign -subscription "$(uuidgen)" -up 5 -down 20 -tunnels 8 token.key 24h
```

Checking the limits takes no lock. In `BenchmarkServerDataPath`, a packet takes
about 60 ns with a limit (`up-accounts`) and without one (`up`), and 42 ns if
the limit drops it. With one subscription on all 16 threads at once, it takes
about 280 ns, because they all update the same counters; that is still 3.6
million packets per second.

## Restarting the SNAP

A client registers its identity only when its token is renewed, and gives its
tunnel up if the SNAP assigns another address. `snap-server` therefore keeps
two things across restarts if `state_file` is set:

- **The registrations,** with their expiry and the limits from the token. The
  defaults in `[limits]` are not stored, so changed ones apply after the
  restart.
- **The port of each tunnel.** For 10 minutes after the restart, a port is
  reserved for the client that had it, recognized by its address and identity.
  Others get it only if no other port is free.

The sessions are not kept, because their keys should not be on disk. Clients
have to notice that the SNAP no longer answers and handshake again: the Go and
Rust clients do so 15 s after they sent a packet without an answer, the rule of
WireGuard, and JPAN when its session is 2 minutes old. Packets in between are
lost. A Go or Rust client that only waits for packets also takes up to 2
minutes. Usage counters start at zero.

The file is replaced atomically, at most once per second and when the server
stops; a crash loses the changes of the last second. It holds no keys or
tokens, but the clients' addresses, and only its owner can read it. If it
cannot be read, the server renames it to `.bad` and starts without it. To
disconnect all clients, stop the server and delete the file.

## Address log

To trace abuse, the operator has to know which subscription used a SCION address
and port at a certain time. `snap-server` records that if `address_log` is set:

```toml
address_log = "/var/lib/snap-server/addresses.log"
```

Each line is a JSON object:

```json
{"time":"2026-12-17T12:18:38.14Z","event":"assigned","subscription":"cbccb09b-fe89-49e6-8504-6aa77a222d02","address":"1-ff00:0:110,10.0.0.5","port":31001}
{"time":"2026-12-17T12:40:45.18Z","event":"released","subscription":"cbccb09b-fe89-49e6-8504-6aa77a222d02","address":"1-ff00:0:110,10.0.0.5","port":31001,"since":"2026-12-17T12:18:38.14Z"}
```

- **Release.** Clients do not tell when they close a tunnel, so it keeps its port
  until it expires, up to 9 minutes after its last handshake.
- **Crashes.** The server writes `{"event":"started"}` when it starts. Assignments
  before that without a `released` record ended by then.
- **Privacy.** The log has no client IP addresses, but together with the
  customer database it identifies people. Only its owner can read it.
- **Retention.** The server never deletes records. It opens the file for every
  record, so rename it to rotate it, and delete old files when your retention
  period ends. A `released` record has the start time too, so it is complete
  even if the `assigned` one is already deleted.
- **Failures.** If the file cannot be written at the start, the server does not
  start. Later, it logs an error and keeps working without the records.

## Metrics

`snap-server` serves Prometheus metrics at `/metrics` on an address of their
own:

```toml
[metrics]
listen = "127.0.0.1:40002"
```

**There is no access control, and the metrics show the usage of every
subscription:** listen only where the operator can reach it. Without the
option, there are no metrics.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `snap_to_scion_router_packets_total`, `_bytes_total` | | Packets from clients sent into the AS |
| `snap_to_endhost_packets_total`, `_bytes_total` | | Packets sent to clients |
| `snap_to_scion_router_dropped_packets_total` | `reason`: `rate_limited`, `policy`, `no_route`, `send_failed` | Packets from clients dropped |
| `snap_to_endhost_dropped_packets_total` | `reason`: `rate_limited`, `send_failed` | Packets to clients dropped |
| `snap_to_scion_router_dropped_datagrams_total` | `reason`: `wireguard_error`, `unauthorized` | Tunnel messages without a valid session or registration |
| `snap_handshakes_total` | `result`: `accepted`, `invalid`, `unauthorized`, `tunnel_limit`, `failed`, `cookie` | Handshakes; `failed` usually means that no port was free |
| `snap_tunnels`, `snap_tunnel_ports` | | Tunnels, and how many are possible |
| `snap_registered_identities`, `snap_scmp_replies_total` | | Registrations; replies to pings of the SNAP |
| `snap_subscription_packets_total`, `_bytes_total` | `subscription`, `direction` | Usage within the rate |
| `snap_subscription_dropped_packets_total`, `_dropped_bytes_total` | `subscription`, `direction` | What exceeded the rate |
| `snap_subscription_rate_limit_bits_per_second` | `subscription`, `direction` | The rate |
| `snap_subscription_tunnels`, `_tunnel_limit`, `_refused_handshakes_total` | `subscription` | Tunnels, their limit, and handshakes refused by it |

`direction` is `up` (from the client) or `down`. Bytes of subscriptions are on
the wire with the overhead of the tunnel, as the rate counts them; the other
bytes are those of the SCION packets. The names without `subscription` are
those of Anapaya's data plane where it has the same metric, but not all reasons
are the same. The metrics of the process and the Go runtime are there too.

A subscription has metrics while it has a registered identity. Its counters
start at zero when it comes back, and all counters do when the server restarts;
`rate` and `increase` in PromQL handle that. Some queries:

```promql
# Average and busiest 5 minutes of each subscription over a week, in bit/s
8 * rate(snap_subscription_bytes_total[7d])
max_over_time((8 * rate(snap_subscription_bytes_total[5m]))[7d:5m])

# How much of its rate each subscription uses, from 0 to 1
8 * rate(snap_subscription_bytes_total[5m]) / snap_subscription_rate_limit_bits_per_second

# Bandwidth sold to the subscriptions that are connected: keep it below what
# the SNAP and its links carry. Those that are not connected are missing.
sum by (direction) (snap_subscription_rate_limit_bits_per_second)

# Subscriptions that lose more than 1% of their packets to their rate
rate(snap_subscription_dropped_packets_total[1h]) > 0.01 * rate(snap_subscription_packets_total[1h])

# Less than 10% of the tunnel ports left
snap_tunnels > 0.9 * snap_tunnel_ports
```

The counters behind the metrics are always on; `snap-server` reads them only
when Prometheus asks.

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

Until the `snet` underlay hook is merged upstream, `go.mod` replaces
`github.com/scionproto/scion` with a commit of the branch
`snet-underlay-dialer-upstream` in
[Frentsch/scion](https://github.com/Frentsch/scion). To move to a newer commit:

```sh
go mod edit -replace github.com/scionproto/scion=github.com/Frentsch/scion@snet-underlay-dialer-upstream
go mod tidy
```

Go ignores the `replace` of a dependency, so a module that imports snap-go
needs the same line in its own `go.mod`.

To build against a local scion checkout, use a `go.work` file or, for the
deployment binaries, `SCION_DIR=/path/to/scion deploy/build.sh`.

The interoperability tests with Anapaya's scion-sdk, our client with its SNAP
and its client with our SNAP, are in [`interop/`](interop/README.md). CI runs
them against the latest release and the `main` branch of scion-sdk.

## Deploy a SNAP

### Quick test

This runs a SNAP from a directory on a host in the SCION AS, without root,
systemd or a certificate. The host needs neither Go nor a SCION installation.

1. Build the binaries and copy the server, the test configuration and the AS's
   `topology.json` to the host:

   ```sh
   deploy/build.sh
   scp dist/snap-server <host>:
   scp deploy/snap-test.toml <host>:snap.toml
   scp topology.json <host>:
   ```

2. On the host, replace `CLIENT_IP` and `AS_IP` in `snap.toml`, create the
   tunnel key once, and start the server:

   ```sh
   (umask 077; ./snap-server keygen > tunnel.key)
   ./snap-server --config snap.toml
   ```

   With Go and this repository on the host,
   `go run ./cmd/snap-server --config snap.toml` does the same.

3. On a client, with a token signed with the secret key of `tokens.public_key`:

   ```sh
   export SCION_ENDHOST_TOKEN=<token>
   snap="--endhost-api http://<CLIENT_IP>:40001 --underlay snap"
   dist/scion-snap showpaths <ISD-AS> $snap
   dist/scion-snap ping <ISD-AS>,<IP> $snap
   ```

   Every client needs a token of its own. The configuration contains the key of
   our team, which issues the tokens for it. To issue them yourself, see step 2
   of [Permanent installation](#permanent-installation).

The control plane uses plain HTTP here; see
[Without a certificate](#without-a-certificate) for the risks, and step 5 of the
permanent installation for the ports to open.

### Permanent installation

`snap-server` runs as a systemd service. The host needs:

- an IP address of its own in the AS, with UDP connectivity to the internal
  addresses of all border routers and no NAT in between, and TCP connectivity
  to the control service;
- an address that clients can reach, which may be the same one;
- the AS's `topology.json`;
- a TLS certificate for the host name that clients use.

1. **Build** static binaries into `dist/` (`GOARCH=arm64` for ARM hosts):

   ```sh
   deploy/build.sh
   ```

2. **Create the token key.** The SNAP accepts every token that is signed with
   the secret key `token.key`, so keep it off the SNAP host:

   ```sh
   mkdir -m 700 secrets
   dist/snap-token keygen secrets
   ```

3. **Configure.** Copy [`deploy/snap.toml`](deploy/snap.toml), change the values
   marked `CHANGE`, and replace `tokens.public_key` with the contents of
   `secrets/token.pub`. With the key of the sample, the SNAP would accept
   tokens that others issue.

4. **Install.** Copy `dist/snap-server`, `deploy/snap-server.service`, your
   `snap.toml`, `topology.json`, and the certificate and its key as `tls.crt`
   and `tls.key` to the host. Then, as root in the directory with these files:

   ```sh
   install -m 755 snap-server /usr/local/bin/
   install -d /etc/snap-server
   install -m 644 snap.toml topology.json /etc/snap-server/
   install -m 600 tls.crt tls.key /etc/snap-server/
   (umask 077; snap-server keygen > /etc/snap-server/tunnel.key)
   install -m 644 snap-server.service /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now snap-server
   ```

   `journalctl -u snap-server` shows the log. Restart the service after
   changing the configuration, `topology.json` or the certificate.

5. **Open the ports** (those of the sample configuration):

   | Port | From |
   | --- | --- |
   | UDP 40000 (`tunnel.listen`) | Clients |
   | TCP 40001 (`control.listen`) | Clients |
   | UDP 31000-32767 (`gateway.ports`) | The AS's internal network only |
   | UDP 30041 (SCMP requests) | The AS's internal network only |

   Clients do not connect to the last two. The gateway does not check who sent
   the packets that arrive there.

6. **Test** from a client. Give every client a token of its own, because the
   SNAP keeps one tunnel identity per token:

   ```sh
   export SCION_ENDHOST_TOKEN=$(dist/snap-token sign secrets/token.key 24h)
   snap="--endhost-api https://snap.example.org:40001 --underlay snap"
   dist/scion-snap showpaths <ISD-AS> $snap
   dist/scion-snap ping <ISD-AS>,<IP> $snap
   ```

### Without a certificate

For a test, the control plane can run over plain HTTP: remove `tls_cert` and
`tls_key` from `snap.toml` and the two `LoadCredential=tls` lines from the unit,
skip `tls.crt` and `tls.key` in step 4, and use `http://` in `control.url` and
`--endhost-api`. The tunnels are still encrypted, but whoever can read the
control plane's traffic can steal the tokens, and whoever can change it can
intercept the tunnels.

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
