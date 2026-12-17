// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package gateway implements the data plane of a SNAP between its tunnels
// and the SCION network of its AS.
//
// Each tunnel gets the SNAP's own IP address and a port of its own, with a
// UDP socket bound to that address. A packet from a client leaves through
// the tunnel's socket: to the border router that owns the first egress
// interface, or for an empty path to the destination host. Border routers
// deliver the packets for a client to its address, like those of any other
// end host, and the socket hands them to the tunnel. So the SNAP works with
// unmodified routers.
//
// The gateway checks that the packets from a client carry its assigned
// address as the source, in the SCION header and in the UDP port or SCMP
// identifier, so that a client cannot receive the replies of another. It
// accepts empty, standard and Hummingbird paths. It does not check
// Hummingbird reservations: the exit border router of the AS does.
//
// The ports must be in the AS's dispatched port range (topology.json
// "dispatched_ports"), because routers deliver to other ports at the end
// host port 30041 instead.
//
// With ListenEndhost, the gateway also answers SCMP echo and traceroute
// requests to its address, which routers deliver to port 30041.
package gateway

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/frentsch/snap-go/internal/udpsock"
	"github.com/frentsch/snap-go/snap/snaptun"
)

// EndhostPort is the port at which routers deliver packets to end hosts
// that are not in the dispatched port range, and SCMP requests.
const EndhostPort = 30041

// PortRange is an inclusive range of ports.
type PortRange struct {
	First, Last uint16
}

// Contains reports whether port is in the range.
func (r PortRange) Contains(port uint16) bool {
	return r.First <= port && port <= r.Last
}

// Size returns the number of ports in the range.
func (r PortRange) Size() int {
	return int(r.Last) - int(r.First) + 1
}

// Writer sends packets into the tunnel of the client at remote.
// snaptun.Server implements it.
type Writer interface {
	WritePacket(remote netip.AddrPort, pkt []byte) error
	// WritePackets sends packets in order. It returns the number of packets
	// sent, and an error if that is not all of them:
	// snaptun.ErrRateLimited if the others exceeded a rate limit. pkts is
	// only valid during the call.
	WritePackets(remote netip.AddrPort, pkts [][]byte) (int, error)
}

// Config configures a Gateway.
type Config struct {
	// IA is the ISD-AS of the SNAP.
	IA addr.IA
	// IP is the SNAP's address in the AS. Clients get it as their address.
	IP netip.Addr
	// Ports are the ports to assign to tunnels, one per tunnel.
	Ports PortRange
	// DispatchedPorts is the dispatched port range of the AS. A packet with
	// an empty path goes to the destination's port if it is in the range,
	// and to EndhostPort otherwise, as in snet. The zero value means that
	// every port is in the range.
	DispatchedPorts PortRange
	// Interfaces maps the AS's interface IDs to the internal addresses of the
	// border routers that own them.
	Interfaces map[uint16]netip.AddrPort
	// Logger logs dropped packets at debug level. The default discards.
	Logger *slog.Logger
	// ReadBuffer is the receive buffer, in bytes, of each tunnel's socket,
	// on which the packets for the client arrive. Zero takes
	// snaptun.DefaultReadBuffer; a negative value keeps the kernel's
	// default.
	ReadBuffer int
}

// Gateway connects the tunnels of a snaptun.Server to the SCION network.
// Use its methods as the server's Assign, OnPackets and OnRemove, and set the
// server as the writer.
type Gateway struct {
	cfg    Config
	log    *slog.Logger
	writer atomic.Pointer[Writer]

	// tunnels holds the tunnel of each port of the range, at the port's
	// offset from Ports.First. The data path reads it without locks; only
	// holders of mu change it.
	tunnels []atomic.Pointer[tunnel]

	mu      sync.Mutex
	next    uint16       // the next port to try
	endhost *net.UDPConn // see ListenEndhost
	// endhostPort is EndhostPort; tests change it.
	endhostPort uint16
	closed      bool
	// reserved holds the ports reserved by Reserve.
	reserved map[uint16]reservation
	// version changes with every change of the assignments, under mu.
	version atomic.Uint64

	counters Counters
	// smallBuffer is set once a socket got a smaller receive buffer than
	// requested, so that it is logged once.
	smallBuffer atomic.Bool
}

// Counters count the packets that the gateway forwards and drops.
type Counters struct {
	FromClients, ToClients atomic.Uint64
	// BytesFromClients is the size of the SCION packets in FromClients.
	BytesFromClients atomic.Uint64
	// DroppedPolicy and DroppedNoRoute count packets from clients.
	DroppedPolicy, DroppedNoRoute atomic.Uint64
	// DroppedFromClients and DroppedToClients count the packets that could
	// not be sent into the AS, and through a tunnel: the socket refused them,
	// or the client has no usable tunnel.
	DroppedFromClients, DroppedToClients atomic.Uint64
	// DroppedLimit counts the packets to clients above the rate of their
	// account. The tunnel server drops those from clients.
	DroppedLimit atomic.Uint64
	// SCMPReplies counts the replies to SCMP echo and traceroute requests
	// to the gateway's address, DroppedEndhost the packets at the endhost
	// port without a reply (see ListenEndhost).
	SCMPReplies, DroppedEndhost atomic.Uint64
}

type tunnel struct {
	peer snaptun.Peer
	conn *udpsock.Conn
}

// New creates a gateway.
func New(cfg Config) (*Gateway, error) {
	switch {
	case !cfg.IP.IsValid():
		return nil, errors.New("gateway needs an IP address")
	case cfg.Ports.First == 0 || cfg.Ports.Last < cfg.Ports.First:
		return nil, fmt.Errorf("invalid port range %d-%d", cfg.Ports.First, cfg.Ports.Last)
	}
	if cfg.DispatchedPorts == (PortRange{}) {
		cfg.DispatchedPorts = PortRange{First: 1, Last: 65535}
	}
	if !cfg.DispatchedPorts.Contains(cfg.Ports.First) ||
		!cfg.DispatchedPorts.Contains(cfg.Ports.Last) {
		return nil, fmt.Errorf("tunnel ports %d-%d are not in the dispatched ports %d-%d",
			cfg.Ports.First, cfg.Ports.Last, cfg.DispatchedPorts.First, cfg.DispatchedPorts.Last)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	return &Gateway{
		cfg:         cfg,
		log:         cfg.Logger,
		next:        cfg.Ports.First,
		tunnels:     make([]atomic.Pointer[tunnel], cfg.Ports.Size()),
		endhostPort: EndhostPort,
		reserved:    map[uint16]reservation{},
	}, nil
}

// tunnel returns the tunnel of a port, or nil.
func (g *Gateway) tunnel(port uint16) *tunnel {
	if !g.cfg.Ports.Contains(port) {
		return nil
	}
	return g.tunnels[port-g.cfg.Ports.First].Load()
}

// SetWriter sets where packets for clients go, usually the snaptun.Server.
// Packets for clients that arrive before are dropped.
func (g *Gateway) SetWriter(w Writer) {
	g.writer.Store(&w)
}

// Ports returns the range of ports for tunnels.
func (g *Gateway) Ports() PortRange {
	return g.cfg.Ports
}

// Counters returns the gateway's packet counters.
func (g *Gateway) Counters() *Counters {
	return &g.counters
}

// Assignment is a port that is assigned to the tunnel of a client.
type Assignment struct {
	Port     uint16
	Remote   netip.AddrPort
	Identity snaptun.Key
}

// reservation is an Assignment from before a restart that the client has not
// claimed yet.
type reservation struct {
	remote   netip.AddrPort
	identity snaptun.Key
	until    time.Time
}

// Version returns a number that changes whenever Assignments does, except
// when reservations expire.
func (g *Gateway) Version() uint64 {
	return g.version.Load()
}

// Assignments returns the ports of all tunnels, and those that are reserved at
// now, for Reserve after a restart.
func (g *Gateway) Assignments(now time.Time) []Assignment {
	g.mu.Lock()
	defer g.mu.Unlock()
	var as []Assignment
	for i := range g.tunnels {
		if t := g.tunnels[i].Load(); t != nil {
			as = append(as, Assignment{
				Port:     g.cfg.Ports.First + uint16(i),
				Remote:   t.peer.Remote,
				Identity: t.peer.Identity,
			})
		}
	}
	for port, r := range g.reserved {
		if r.until.After(now) {
			as = append(as, Assignment{Port: port, Remote: r.remote, Identity: r.identity})
		}
	}
	return as
}

// Reserve reserves ports until a time for the clients that had them before a
// restart: a client gets its port again when its tunnel comes back from the
// same address with the same identity. This matters because its port is part
// of its SCION address, and clients give a tunnel up if the address changes.
// Other tunnels get a reserved port only if no other is free. Ports outside
// the gateway's range are ignored.
func (g *Gateway) Reserve(until time.Time, as []Assignment) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, a := range as {
		if !g.cfg.Ports.Contains(a.Port) || g.tunnel(a.Port) != nil {
			continue
		}
		g.reserved[a.Port] = reservation{remote: a.Remote, identity: a.Identity, until: until}
	}
	g.version.Add(1)
}

// Assign opens a socket on a free port for a new tunnel and returns the
// address: on the port that Reserve reserved for the client, if any. It is
// the server's Assign.
func (g *Gateway) Assign(remote netip.AddrPort, identity snaptun.Key) (netip.AddrPort, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return netip.AddrPort{}, errors.New("gateway closed")
	}
	now := time.Now()
	for port, r := range g.reserved {
		switch {
		case !r.until.After(now):
			delete(g.reserved, port)
		case r.remote == remote && r.identity == identity:
			if local, ok, err := g.open(port, remote, identity); ok || err != nil {
				return local, err
			}
		}
	}
	size := g.cfg.Ports.Size()
	for _, useReserved := range []bool{false, true} {
		if useReserved && len(g.reserved) == 0 {
			break
		}
		for range size {
			port := g.next
			if g.next == g.cfg.Ports.Last {
				g.next = g.cfg.Ports.First
			} else {
				g.next++
			}
			if _, reserved := g.reserved[port]; reserved != useReserved {
				continue
			}
			if local, ok, err := g.open(port, remote, identity); ok || err != nil {
				return local, err
			}
		}
	}
	return netip.AddrPort{}, errors.New("no free tunnel port")
}

// open opens the socket of a new tunnel on port. It returns false if the port
// is not free. The caller holds mu.
func (g *Gateway) open(port uint16, remote netip.AddrPort, identity snaptun.Key) (netip.AddrPort,
	bool, error) {

	if g.tunnel(port) != nil {
		return netip.AddrPort{}, false, nil
	}
	local := netip.AddrPortFrom(g.cfg.IP, port)
	udpConn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(local))
	if err != nil {
		// The port is taken by another program.
		return netip.AddrPort{}, false, nil
	}
	g.setReadBuffer(udpConn)
	conn, err := udpsock.NewConn(udpConn)
	if err != nil {
		_ = udpConn.Close()
		return netip.AddrPort{}, false, err
	}
	t := &tunnel{
		peer: snaptun.Peer{Remote: remote, Identity: identity, Assigned: local},
		conn: conn,
	}
	g.tunnels[port-g.cfg.Ports.First].Store(t)
	delete(g.reserved, port)
	g.version.Add(1)
	go g.receive(t)
	return local, true, nil
}

// setReadBuffer sets the configured receive buffer on a tunnel's socket. A
// failure is logged; the socket works with the kernel's default.
func (g *Gateway) setReadBuffer(conn *net.UDPConn) {
	size := udpsock.ReadBufferSize(g.cfg.ReadBuffer)
	if size == 0 {
		return
	}
	granted, err := udpsock.SetReadBuffer(conn, size)
	switch {
	case err != nil:
		g.log.Warn("Cannot set the receive buffer of a tunnel socket", "err", err)
	case granted < size && !g.smallBuffer.Swap(true):
		g.log.Info("Receive buffer of the tunnel sockets smaller than requested; "+
			"raise net.core.rmem_max or grant CAP_NET_ADMIN",
			"requested", size, "granted", granted)
	}
}

// Remove closes the socket of a tunnel. It is the server's OnRemove.
func (g *Gateway) Remove(peer snaptun.Peer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	port := peer.Assigned.Port()
	t := g.tunnel(port)
	if t == nil || t.peer.Remote != peer.Remote {
		return
	}
	g.tunnels[port-g.cfg.Ports.First].Store(nil)
	g.version.Add(1)
	_ = t.conn.Close()
}

// Close closes all tunnel sockets and the endhost socket.
func (g *Gateway) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	if g.endhost != nil {
		_ = g.endhost.Close()
	}
	for i := range g.tunnels {
		if t := g.tunnels[i].Swap(nil); t != nil {
			_ = t.conn.Close()
		}
	}
	return nil
}

const (
	// maxPacket is the largest SCION packet that the gateway hands to a
	// tunnel. It drops larger ones.
	maxPacket = snaptun.MaxPacket
	// receiveBatch is the largest number of packets that the gateway
	// receives at once for a tunnel.
	receiveBatch = 32
)

// receive hands the packets that arrive at a tunnel's socket to the tunnel.
func (g *Gateway) receive(t *tunnel) {
	// The batch grows while more packets arrive than it takes, so that an
	// idle tunnel holds a single buffer.
	msgs := []udpsock.Message{{Buf: make([]byte, maxPacket)}}
	var pkts [][]byte
	for {
		n, err := t.conn.ReadBatch(msgs)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		w := g.writer.Load()
		if w == nil {
			continue
		}
		pkts = pkts[:0]
		for _, m := range msgs[:n] {
			if m.N > 0 {
				pkts = append(pkts, m.Buf[:m.N])
			}
		}
		sent, err := (*w).WritePackets(t.peer.Remote, pkts)
		g.counters.ToClients.Add(uint64(sent))
		if dropped := n - sent; dropped > 0 {
			if errors.Is(err, snaptun.ErrRateLimited) {
				g.counters.DroppedLimit.Add(uint64(dropped))
			} else {
				g.counters.DroppedToClients.Add(uint64(dropped))
				g.log.Debug("Dropping packets for client", "client", t.peer.Assigned,
					"packets", dropped, "err", err)
			}
		}
		if n == len(msgs) && n < receiveBatch {
			for range n {
				msgs = append(msgs, udpsock.Message{Buf: make([]byte, maxPacket)})
			}
		}
	}
}

// forwardBuffers recycles the batches of HandlePackets.
var forwardBuffers = sync.Pool{New: func() any { return new([]udpsock.Message) }}

// HandlePacket forwards a packet from a client into the AS. It can be the
// server's OnPacket; HandlePackets forwards several packets with less work.
func (g *Gateway) HandlePacket(peer snaptun.Peer, pkt []byte) {
	g.HandlePackets(peer, [][]byte{pkt})
}

// HandlePackets forwards packets from a client into the AS, in order. It is
// the server's OnPackets.
func (g *Gateway) HandlePackets(peer snaptun.Peer, pkts [][]byte) {
	t := g.tunnel(peer.Assigned.Port())
	if t == nil || t.peer.Remote != peer.Remote {
		return
	}
	buf := forwardBuffers.Get().(*[]udpsock.Message)
	defer forwardBuffers.Put(buf)
	msgs := (*buf)[:0]
	for _, pkt := range pkts {
		if next, ok := g.route(t, pkt); ok {
			msgs = append(msgs, udpsock.Message{Buf: pkt, Addr: next})
		}
	}
	if len(msgs) == 0 {
		return
	}
	sent, err := t.conn.WriteBatch(msgs)
	bytes := 0
	for _, m := range msgs {
		bytes += len(m.Buf)
	}
	g.counters.FromClients.Add(uint64(sent))
	// If a few were not sent, which ones is not known: take the average.
	g.counters.BytesFromClients.Add(uint64(bytes * sent / len(msgs)))
	if dropped := len(msgs) - sent; dropped > 0 {
		g.counters.DroppedFromClients.Add(uint64(dropped))
		g.log.Debug("Sending packets from client", "client", peer.Assigned,
			"dropped", dropped, "err", err)
	}
	clear(msgs) // do not keep the packets alive
	*buf = msgs
}

// route checks a packet from a client and returns its next hop, or false if
// the packet is dropped.
func (g *Gateway) route(t *tunnel, pkt []byte) (netip.AddrPort, bool) {
	p, err := parse(pkt)
	if err == nil {
		err = g.check(t.peer, p)
	}
	if err != nil {
		g.counters.DroppedPolicy.Add(1)
		g.log.Debug("Dropping packet from client", "client", t.peer.Assigned, "err", err)
		g.reject(t, pkt, err)
		return netip.AddrPort{}, false
	}
	next, err := g.nextHop(p)
	if err != nil {
		g.counters.DroppedNoRoute.Add(1)
		g.log.Debug("Dropping packet from client", "client", t.peer.Assigned, "err", err)
		return netip.AddrPort{}, false
	}
	return next, true
}

// policyError is a packet that the gateway rejects, with the SCMP parameter
// problem code and pointer to answer it with.
type policyError struct {
	msg     string
	code    uint8
	pointer int
}

func (e *policyError) Error() string { return e.msg }

// SCMP parameter problem codes.
const (
	codeInvalidCommonHeader  = 0
	codeUnknownPathType      = 3
	codeInvalidSourceAddress = 33
)

// check applies the packet policy: a supported path type, and the client's
// assigned address as the source: IA, host, and UDP port or SCMP identifier.
func (g *Gateway) check(peer snaptun.Peer, p packet) error {
	switch p.pathType {
	case PathTypeEmpty, PathTypeSCION, PathTypeHummingbird:
	default:
		return &policyError{fmt.Sprintf("path type %d", p.pathType),
			codeUnknownPathType, pathTypeOffset}
	}
	if p.srcIA != g.cfg.IA || p.srcHost != peer.Assigned.Addr() {
		return &policyError{fmt.Sprintf("source %s,%s", p.srcIA, p.srcHost),
			codeInvalidSourceAddress, p.srcHostOffset}
	}
	port, ok := srcPort(p)
	if !ok {
		return &policyError{fmt.Sprintf("protocol %d", p.l4Proto),
			codeInvalidCommonHeader, 4}
	}
	if port >= 0 && uint16(port) != peer.Assigned.Port() {
		return &policyError{fmt.Sprintf("source port %d", port),
			codeInvalidSourceAddress, p.l4Offset}
	}
	return nil
}

// srcPort returns the source port of a packet: the UDP source port, or the
// identifier of an SCMP echo or traceroute request; -1 for other SCMP
// messages, which carry no port. It reports false for other protocols.
func srcPort(p packet) (int, bool) {
	switch p.l4Proto {
	case protoUDP:
		if len(p.l4) < 8 {
			return 0, false
		}
		return int(binary.BigEndian.Uint16(p.l4)), true
	case protoSCMP:
		if len(p.l4) < 4 {
			return 0, false
		}
		switch p.l4[0] {
		case scmpEchoRequest, scmpTracerouteRequest:
			if len(p.l4) < 6 {
				return 0, false
			}
			return int(binary.BigEndian.Uint16(p.l4[4:6])), true
		}
		return -1, true
	}
	return 0, false
}

// nextHop returns the underlay address to send a packet to.
func (g *Gateway) nextHop(p packet) (netip.AddrPort, error) {
	if p.pathType != PathTypeEmpty {
		next, ok := g.cfg.Interfaces[p.egress]
		if !ok {
			return netip.AddrPort{}, fmt.Errorf("unknown egress interface %d", p.egress)
		}
		return next, nil
	}
	if p.dstIA != g.cfg.IA {
		return netip.AddrPort{}, fmt.Errorf("empty path to %s", p.dstIA)
	}
	if !p.dstHost.IsValid() {
		return netip.AddrPort{}, errors.New("empty path to a service address")
	}
	port := uint16(EndhostPort)
	if dst, ok := dstPort(p); ok && g.cfg.DispatchedPorts.Contains(dst) {
		port = dst
	}
	return netip.AddrPortFrom(p.dstHost, port), nil
}

// dstPort returns the destination port of a packet for a local host, as the
// router determines it: the UDP destination port, or the identifier of an
// SCMP echo or traceroute reply.
func dstPort(p packet) (uint16, bool) {
	switch {
	case p.l4Proto == protoUDP && len(p.l4) >= 8:
		return binary.BigEndian.Uint16(p.l4[2:4]), true
	case p.l4Proto == protoSCMP && len(p.l4) >= 6 &&
		(p.l4[0] == scmpEchoReply || p.l4[0] == scmpTracerouteReply):
		return binary.BigEndian.Uint16(p.l4[4:6]), true
	}
	return 0, false
}
