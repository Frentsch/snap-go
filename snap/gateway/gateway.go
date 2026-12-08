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

	"github.com/scionproto/scion/pkg/addr"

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

// Writer sends a packet into the tunnel of the client at remote.
// snaptun.Server implements it.
type Writer interface {
	WritePacket(remote netip.AddrPort, pkt []byte) error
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
}

// Gateway connects the tunnels of a snaptun.Server to the SCION network.
// Use its methods as the server's Assign, OnPacket and OnRemove, and set the
// server as the writer.
type Gateway struct {
	cfg    Config
	log    *slog.Logger
	writer atomic.Pointer[Writer]

	mu      sync.Mutex
	next    uint16 // the next port to try
	tunnels map[uint16]*tunnel
	endhost *net.UDPConn // see ListenEndhost
	// endhostPort is EndhostPort; tests change it.
	endhostPort uint16
	closed      bool

	counters Counters
}

// Counters count the packets that the gateway forwards and drops.
type Counters struct {
	FromClients, ToClients        atomic.Uint64
	DroppedPolicy, DroppedNoRoute atomic.Uint64
	DroppedSend                   atomic.Uint64
	// SCMPReplies counts the replies to SCMP echo and traceroute requests
	// to the gateway's address, DroppedEndhost the other packets at the
	// endhost port (see ListenEndhost).
	SCMPReplies, DroppedEndhost atomic.Uint64
}

type tunnel struct {
	peer snaptun.Peer
	conn *net.UDPConn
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
		tunnels:     map[uint16]*tunnel{},
		endhostPort: EndhostPort,
	}, nil
}

// SetWriter sets where packets for clients go, usually the snaptun.Server.
// Packets for clients that arrive before are dropped.
func (g *Gateway) SetWriter(w Writer) {
	g.writer.Store(&w)
}

// Counters returns the gateway's packet counters.
func (g *Gateway) Counters() *Counters {
	return &g.counters
}

// Assign opens a socket on a free port for a new tunnel and returns the
// address. It is the server's Assign.
func (g *Gateway) Assign(remote netip.AddrPort, identity snaptun.Key) (netip.AddrPort, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return netip.AddrPort{}, errors.New("gateway closed")
	}
	size := int(g.cfg.Ports.Last-g.cfg.Ports.First) + 1
	for range size {
		port := g.next
		if g.next == g.cfg.Ports.Last {
			g.next = g.cfg.Ports.First
		} else {
			g.next++
		}
		if g.tunnels[port] != nil {
			continue
		}
		local := netip.AddrPortFrom(g.cfg.IP, port)
		conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(local))
		if err != nil {
			// The port is taken by another program.
			continue
		}
		t := &tunnel{
			peer: snaptun.Peer{Remote: remote, Identity: identity, Assigned: local},
			conn: conn,
		}
		g.tunnels[port] = t
		go g.receive(t)
		return local, nil
	}
	return netip.AddrPort{}, errors.New("no free tunnel port")
}

// Remove closes the socket of a tunnel. It is the server's OnRemove.
func (g *Gateway) Remove(peer snaptun.Peer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	t := g.tunnels[peer.Assigned.Port()]
	if t == nil || t.peer.Remote != peer.Remote {
		return
	}
	delete(g.tunnels, peer.Assigned.Port())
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
	for port, t := range g.tunnels {
		_ = t.conn.Close()
		delete(g.tunnels, port)
	}
	return nil
}

// receive hands the packets that arrive at a tunnel's socket to the tunnel.
func (g *Gateway) receive(t *tunnel) {
	buf := make([]byte, 65535)
	for {
		n, _, err := t.conn.ReadFromUDPAddrPort(buf)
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
		if err := (*w).WritePacket(t.peer.Remote, buf[:n]); err != nil {
			g.counters.DroppedSend.Add(1)
			g.log.Debug("Dropping packet for client", "client", t.peer.Assigned, "err", err)
			continue
		}
		g.counters.ToClients.Add(1)
	}
}

// HandlePacket forwards a packet from a client into the AS. It is the
// server's OnPacket.
func (g *Gateway) HandlePacket(peer snaptun.Peer, pkt []byte) {
	g.mu.Lock()
	t := g.tunnels[peer.Assigned.Port()]
	g.mu.Unlock()
	if t == nil || t.peer.Remote != peer.Remote {
		return
	}
	p, err := parse(pkt)
	if err == nil {
		err = g.check(peer, p)
	}
	if err != nil {
		g.counters.DroppedPolicy.Add(1)
		g.log.Debug("Dropping packet from client", "client", peer.Assigned, "err", err)
		g.reject(t, pkt, err)
		return
	}
	next, err := g.nextHop(p)
	if err != nil {
		g.counters.DroppedNoRoute.Add(1)
		g.log.Debug("Dropping packet from client", "client", peer.Assigned, "err", err)
		return
	}
	if _, err := t.conn.WriteToUDPAddrPort(pkt, next); err != nil {
		g.counters.DroppedSend.Add(1)
		g.log.Debug("Sending packet from client", "client", peer.Assigned, "err", err)
		return
	}
	g.counters.FromClients.Add(1)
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
