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

package snaptun

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
)

// Server defaults. They follow the Rust SNAP data plane (snap-tun server and
// ana-gotatun).
const (
	// DefaultHandshakeLimit is the number of handshake initiations per
	// second above which the server requires a cookie (mac2). It is the
	// limit of the Rust data plane.
	DefaultHandshakeLimit = 50 * 1024
	// DefaultTunnelExpiry is how long a tunnel lives after its last
	// handshake: three times the reject-after time, as in WireGuard.
	DefaultTunnelExpiry = 3 * DefaultRejectAfter

	// cookieRotation is the lifetime of the server's cookies.
	cookieRotation = 128 * time.Second
	// rateLimitPeriod is the period of the handshake counter.
	rateLimitPeriod = time.Second
	// serverTick is the period of the server's timers.
	serverTick = 250 * time.Millisecond
)

// ErrNoTunnel is returned by Server.WritePacket if no usable tunnel exists
// for the address.
var ErrNoTunnel = errors.New("no usable SNAP tunnel for the address")

// Authorizer decides whether a client identity may use the tunnel. The
// server asks for every packet, so that a tunnel stops as soon as the
// registration of its identity expires.
type Authorizer interface {
	Authorized(now time.Time, identity Key) bool
}

// AuthorizerFunc adapts a function to an Authorizer.
type AuthorizerFunc func(now time.Time, identity Key) bool

// Authorized calls f.
func (f AuthorizerFunc) Authorized(now time.Time, identity Key) bool {
	return f(now, identity)
}

// Peer describes the client of a tunnel.
type Peer struct {
	// Remote is the client's socket address, as the server observes it. It
	// identifies the tunnel.
	Remote netip.AddrPort
	// Identity is the client's static public key.
	Identity Key
	// Assigned is the address that the server assigned to the client. The
	// client uses it as its SCION host address.
	Assigned netip.AddrPort
}

// ServerConfig configures a Server.
type ServerConfig struct {
	// Identity is the static key pair of the server. Clients learn the
	// public key from the SNAP control plane.
	Identity Identity
	// Authorizer decides which client identities may use tunnels. It is
	// required.
	Authorizer Authorizer
	// Assign returns the address to assign to a new tunnel. It is called
	// once per tunnel; re-handshakes keep the address. An error rejects the
	// handshake. If Assign is nil, the server assigns the client's observed
	// address, as the Rust data plane does.
	Assign func(remote netip.AddrPort, identity Key) (netip.AddrPort, error)
	// OnPacket receives the SCION packets that clients send. It is called
	// from the server's receive loop; pkt is only valid during the call.
	OnPacket func(peer Peer, pkt []byte)
	// OnRemove is called when a tunnel expires or the server closes. It is
	// called exactly once for every address that Assign returned, also if
	// the handshake fails after Assign. It must not call the server.
	OnRemove func(peer Peer)
	// PresharedKey is the WireGuard PSK. The SNAP data plane uses none,
	// which is the zero key.
	PresharedKey Key
	// HandshakeLimit is the number of handshake initiations per second
	// above which a cookie is required. Zero takes DefaultHandshakeLimit.
	HandshakeLimit uint64
	// RejectAfter is the session age after which a session is not used.
	// Zero takes DefaultRejectAfter.
	RejectAfter time.Duration
	// Keepalive is the time after which the server answers received data
	// with a keepalive if it sent nothing. Zero takes DefaultKeepalive.
	Keepalive time.Duration
	// TunnelExpiry is the time after the last handshake after which a
	// tunnel is removed. Zero takes DefaultTunnelExpiry.
	TunnelExpiry time.Duration
}

// Server is the responder side of SNAP tunnels: the tunnel endpoint of a
// SNAP data plane. It holds one tunnel per remote socket address and binds
// the tunnel to the identity that established it. The client initiates all
// handshakes; the server never does. It is safe for concurrent use.
type Server struct {
	cfg  ServerConfig
	conn *net.UDPConn

	done chan struct{}
	wg   sync.WaitGroup

	// handshakes counts the handshake initiations in the current period.
	handshakes atomic.Uint64

	cookieSecret [16]byte
	start        time.Time

	mu        sync.Mutex
	tunnels   map[netip.AddrPort]*serverTunnel
	lastReset time.Time
	closed    bool

	// Counters for tests.
	cookieReplies atomic.Uint64
	keepalives    atomic.Uint64
}

// serverTunnel is the state of one tunnel. The server's mutex protects it.
type serverTunnel struct {
	peer          Peer
	lastTimestamp [12]byte
	// next is the session of the last handshake until the client confirms
	// it with a data message; then it becomes current.
	next, current, previous *session
	established             time.Time
	lastSent                time.Time
	lastReceived            time.Time
}

// NewServer starts a server on conn. The server takes ownership of conn and
// closes it when it is closed.
func NewServer(conn *net.UDPConn, cfg ServerConfig) (*Server, error) {
	if cfg.Authorizer == nil {
		return nil, serrors.New("SNAP tunnel server requires an authorizer")
	}
	if cfg.HandshakeLimit == 0 {
		cfg.HandshakeLimit = DefaultHandshakeLimit
	}
	if cfg.RejectAfter <= 0 {
		cfg.RejectAfter = DefaultRejectAfter
	}
	if cfg.Keepalive <= 0 {
		cfg.Keepalive = DefaultKeepalive
	}
	if cfg.TunnelExpiry <= 0 {
		cfg.TunnelExpiry = DefaultTunnelExpiry
	}
	s := &Server{
		cfg:       cfg,
		conn:      conn,
		done:      make(chan struct{}),
		tunnels:   map[netip.AddrPort]*serverTunnel{},
		start:     time.Now(),
		lastReset: time.Now(),
	}
	if _, err := rand.Read(s.cookieSecret[:]); err != nil {
		return nil, serrors.Wrap("generating cookie secret", err)
	}
	s.wg.Add(2)
	go func() {
		defer log.HandlePanic()
		defer s.wg.Done()
		s.readLoop()
	}()
	go func() {
		defer log.HandlePanic()
		defer s.wg.Done()
		s.timerLoop()
	}()
	return s, nil
}

// LocalAddr returns the address of the server's socket.
func (s *Server) LocalAddr() netip.AddrPort {
	return s.conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// PublicKey returns the server's static public key.
func (s *Server) PublicKey() Key {
	return s.cfg.Identity.Public
}

// Close closes the server and its socket. OnRemove is called for every
// tunnel.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	tunnels := s.tunnels
	s.tunnels = map[netip.AddrPort]*serverTunnel{}
	s.mu.Unlock()
	close(s.done)
	err := s.conn.Close()
	s.wg.Wait()
	if s.cfg.OnRemove != nil {
		for _, t := range tunnels {
			s.cfg.OnRemove(t.peer)
		}
	}
	return err
}

// Peers returns the clients of all tunnels.
func (s *Server) Peers() []Peer {
	s.mu.Lock()
	defer s.mu.Unlock()
	peers := make([]Peer, 0, len(s.tunnels))
	for _, t := range s.tunnels {
		peers = append(peers, t.peer)
	}
	return peers
}

// WritePacket sends a SCION packet through the tunnel of the client at
// remote. It fails with ErrNoTunnel if there is no tunnel, its identity is
// not authorized, or it has no usable session.
func (s *Server) WritePacket(remote netip.AddrPort, pkt []byte) error {
	now := time.Now()
	s.mu.Lock()
	t := s.tunnels[remote]
	if t == nil || t.current == nil || now.Sub(t.current.created) >= s.cfg.RejectAfter {
		s.mu.Unlock()
		return ErrNoTunnel
	}
	sess, identity := t.current, t.peer.Identity
	s.mu.Unlock()
	if !s.cfg.Authorizer.Authorized(now, identity) {
		return ErrNoTunnel
	}
	out, err := sess.seal(pkt)
	if err != nil {
		return err
	}
	if _, err := s.conn.WriteToUDPAddrPort(out, remote); err != nil {
		return err
	}
	s.mu.Lock()
	if t := s.tunnels[remote]; t != nil {
		t.lastSent = now
	}
	s.mu.Unlock()
	return nil
}

func (s *Server) readLoop() {
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.Error("SNAP tunnel server: reading from socket", "err", err)
			return
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		pkt := buf[:n]
		switch messageType(pkt) {
		case typeHandshakeInit:
			s.handleInit(pkt, from)
		case typeData:
			s.handleData(pkt, from)
		default:
			// Clients send no other messages.
		}
	}
}

// cookie returns the current cookie for the IP of addr, as ana-gotatun
// computes it.
func (s *Server) cookie(addr netip.AddrPort) []byte {
	var msg [24]byte
	counter := uint64(time.Since(s.start) / cookieRotation)
	binary.LittleEndian.PutUint64(msg[:8], counter)
	ip := addr.Addr()
	if ip.Is4() {
		v4 := ip.As4()
		copy(msg[8:], v4[:])
	} else {
		v6 := ip.As16()
		copy(msg[8:], v6[:])
	}
	c := mac16(s.cookieSecret[:], msg[:])
	return c[:]
}

func (s *Server) handleInit(pkt []byte, from netip.AddrPort) {
	mac1, ok := verifyInitMAC1(pkt, s.cfg.Identity.Public)
	if !ok {
		return
	}
	if s.handshakes.Add(1) > s.cfg.HandshakeLimit {
		// Under load: require a valid cookie.
		cookie := s.cookie(from)
		if !verifyMAC2(pkt, cookie) {
			senderIndex := binary.LittleEndian.Uint32(pkt[4:])
			reply := cookieReplyPacket(senderIndex, cookie, mac1, s.cfg.Identity.Public)
			if _, err := s.conn.WriteToUDPAddrPort(reply, from); err == nil {
				s.cookieReplies.Add(1)
			}
			return
		}
	}

	init, err := consumeInitiation(s.cfg.Identity, pkt)
	if err != nil {
		log.Debug("SNAP tunnel server: invalid handshake initiation", "remote", from, "err", err)
		return
	}
	now := time.Now()
	if !s.cfg.Authorizer.Authorized(now, init.peer) {
		log.Debug("SNAP tunnel server: handshake from unauthorized identity", "remote", from)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	t := s.tunnels[from]
	fresh := t == nil
	switch {
	case fresh:
		assigned := from
		if s.cfg.Assign != nil {
			// Assign is called under the lock, so that two handshakes from
			// one address cannot both create a tunnel.
			if assigned, err = s.cfg.Assign(from, init.peer); err != nil {
				log.Info("SNAP tunnel server: cannot assign address", "remote", from, "err", err)
				return
			}
		}
		t = &serverTunnel{peer: Peer{Remote: from, Identity: init.peer, Assigned: assigned}}
	case t.peer.Identity != init.peer:
		// The address belongs to the identity that established the tunnel
		// until the tunnel expires.
		log.Debug("SNAP tunnel server: handshake from another identity on a bound address",
			"remote", from)
		return
	case bytes.Compare(init.timestamp[:], t.lastTimestamp[:]) <= 0:
		log.Debug("SNAP tunnel server: replayed handshake initiation", "remote", from)
		return
	}

	// A new tunnel that fails here is not stored; release its address.
	failed := func() {
		if fresh && s.cfg.Assign != nil && s.cfg.OnRemove != nil {
			s.cfg.OnRemove(t.peer)
		}
	}
	localIndex, err := s.newIndexLocked(t)
	if err != nil {
		failed()
		return
	}
	resp, keys, err := init.respond(localIndex, s.cfg.PresharedKey,
		encodeAddrPort20(t.peer.Assigned))
	if err != nil {
		log.Debug("SNAP tunnel server: creating handshake response", "err", err)
		failed()
		return
	}
	if _, err := s.conn.WriteToUDPAddrPort(resp, from); err != nil {
		log.Debug("SNAP tunnel server: sending handshake response", "err", err)
		failed()
		return
	}
	t.lastTimestamp = init.timestamp
	t.next = newSession(localIndex, init.senderIndex, keys, now)
	t.established = now
	t.lastSent = now
	t.lastReceived = now
	s.tunnels[from] = t
}

// newIndexLocked returns a random session index that no session of the
// tunnel uses.
func (s *Server) newIndexLocked(t *serverTunnel) (uint32, error) {
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return 0, serrors.Wrap("generating index", err)
		}
		idx := binary.LittleEndian.Uint32(b[:])
		inUse := false
		for _, sess := range []*session{t.next, t.current, t.previous} {
			if sess != nil && sess.localIndex == idx {
				inUse = true
			}
		}
		if !inUse {
			return idx, nil
		}
	}
}

func (s *Server) handleData(pkt []byte, from netip.AddrPort) {
	hdr, ok := parseDataHeader(pkt)
	if !ok {
		return
	}
	now := time.Now()
	s.mu.Lock()
	t := s.tunnels[from]
	if t == nil {
		s.mu.Unlock()
		return
	}
	var sess *session
	for _, c := range []*session{t.next, t.current, t.previous} {
		if c != nil && c.localIndex == hdr.receiverIndex {
			sess = c
			break
		}
	}
	peer := t.peer
	s.mu.Unlock()
	if sess == nil || now.Sub(sess.created) >= s.cfg.RejectAfter {
		return
	}
	if !s.cfg.Authorizer.Authorized(now, peer.Identity) {
		return
	}
	plain, err := sess.open(pkt, hdr)
	if err != nil {
		return
	}

	s.mu.Lock()
	if t := s.tunnels[from]; t != nil {
		t.lastReceived = now
		if t.next == sess {
			// The client confirmed the new session.
			t.previous, t.current, t.next = t.current, sess, nil
		}
	}
	s.mu.Unlock()

	if len(plain) == 0 {
		return // keepalive
	}
	if s.cfg.OnPacket != nil {
		s.cfg.OnPacket(peer, plain)
	}
}

func (s *Server) timerLoop() {
	ticker := time.NewTicker(serverTick)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-ticker.C:
			s.onTick(now)
		}
	}
}

func (s *Server) onTick(now time.Time) {
	type keepalive struct {
		to  netip.AddrPort
		pkt []byte
	}
	var removed []Peer
	var keepalives []keepalive

	s.mu.Lock()
	if now.Sub(s.lastReset) >= rateLimitPeriod {
		s.handshakes.Store(0)
		s.lastReset = now
	}
	for remote, t := range s.tunnels {
		if now.Sub(t.established) >= s.cfg.TunnelExpiry {
			delete(s.tunnels, remote)
			removed = append(removed, t.peer)
			continue
		}
		// Answer received data with a keepalive if nothing was sent, so that
		// the client knows that the tunnel works.
		if t.current != nil && t.lastReceived.After(t.lastSent) &&
			now.Sub(t.lastSent) >= s.cfg.Keepalive &&
			now.Sub(t.current.created) < s.cfg.RejectAfter {
			if pkt, err := t.current.seal(nil); err == nil {
				keepalives = append(keepalives, keepalive{to: remote, pkt: pkt})
				t.lastSent = now
			}
		}
	}
	s.mu.Unlock()

	for _, k := range keepalives {
		if _, err := s.conn.WriteToUDPAddrPort(k.pkt, k.to); err == nil {
			s.keepalives.Add(1)
		}
	}
	if s.cfg.OnRemove != nil {
		for _, p := range removed {
			log.Debug("SNAP tunnel expired", "remote", p.Remote)
			s.cfg.OnRemove(p)
		}
	}
}
