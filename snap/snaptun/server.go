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

	"github.com/frentsch/snap-go/internal/udpsock"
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
	// idleKeepalives is the number of keepalive periods without a message
	// from the client after which its tunnel can make room for another one
	// of the same account. The Go, Rust and Java clients send a keepalive
	// after 10 s without other messages.
	idleKeepalives = 3
)

// ErrNoTunnel is returned by Server.WritePacket if no usable tunnel exists
// for the address.
var ErrNoTunnel = errors.New("no usable SNAP tunnel for the address")

// ErrRateLimited is returned by Server.WritePacket if the packet exceeds the
// rate of the client's account.
var ErrRateLimited = errors.New("rate limit of the SNAP account exceeded")

// Authorizer decides whether a client identity may use the tunnel. The
// server asks for every packet, so that a tunnel stops as soon as the
// registration of its identity expires, unless the authorizer is an
// ExpiringAuthorizer.
type Authorizer interface {
	Authorized(now time.Time, identity Key) bool
}

// Authorization is the answer of an ExpiringAuthorizer for an identity.
type Authorization struct {
	// Until is when the authorization ends.
	Until time.Time
	// Account is the account whose limits apply to the identity's tunnels.
	// Nil means no limits.
	Account *Account
}

// ExpiringAuthorizer is an Authorizer that also tells until when an identity
// is authorized, and its account. The server then asks it once per tunnel,
// and again only when that time has passed or the revocation epoch has
// changed, instead of for every packet: a tunnel still stops as soon as its
// authorization ends.
type ExpiringAuthorizer interface {
	Authorizer
	// Authorization returns the authorization of identity, and false if it
	// is not authorized at now.
	Authorization(now time.Time, identity Key) (Authorization, bool)
	// RevocationEpoch returns a number that changes whenever an
	// authorization ends before the time that Authorization returned for it,
	// or its account changes, and before Authorization reports the change.
	// It is called for every packet and must be cheap, such as an atomic
	// load.
	RevocationEpoch() uint64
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
	// from the receive loops of the server's sockets, concurrently if the
	// server has several, but in order for each tunnel. pkt is only valid
	// during the call.
	OnPacket func(peer Peer, pkt []byte)
	// OnPackets, if set, is called instead of OnPacket, with one or more
	// packets that arrived from a client in a row, so that they can be
	// forwarded together. pkts is only valid during the call, too.
	OnPackets func(peer Peer, pkts [][]byte)
	// OnRemove is called when a tunnel expires, makes room for another one of
	// its account, or the server closes. It is
	// called exactly once for every address that Assign returned, also if
	// the handshake fails after Assign. It must not call the server.
	OnRemove func(peer Peer)
	// OnAccount is called when a tunnel is established for an account, and
	// when a later handshake finds that its identity belongs to another one.
	// It comes after Assign and before OnRemove for the tunnel, but not for
	// tunnels without an account. It is called with the server locked: it
	// must not call the server, and handshakes wait for it.
	OnAccount func(peer Peer, account *Account)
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
	// Sockets is the number of sockets that Listen opens on the address,
	// each read by a goroutine of its own, so that the server decrypts and
	// forwards on several cores. The kernel spreads the tunnels across the
	// sockets by the client's address (SO_REUSEPORT); the packets of one
	// tunnel stay on one socket and in order. Zero means one. More than one
	// is supported on Linux only. NewServer ignores it.
	Sockets int
	// ReadBuffer is the receive buffer, in bytes, to ask for on each socket.
	// Zero takes DefaultReadBuffer; a negative value keeps
	// the kernel's default. Linux grants at most net.core.rmem_max unless
	// the process has CAP_NET_ADMIN.
	ReadBuffer int
}

// Server is the responder side of SNAP tunnels: the tunnel endpoint of a
// SNAP data plane. It holds one tunnel per remote socket address and binds
// the tunnel to the identity that established it. The client initiates all
// handshakes; the server never does. It reads each of its sockets (see
// ServerConfig.Sockets) in a goroutine of its own and answers a tunnel on
// the socket that the tunnel's packets arrive on. It is safe for concurrent
// use.
//
// Data messages take no lock shared between tunnels: the tunnels and their
// sessions are read without locks, and mu only orders handshakes, expiry and
// Close.
type Server struct {
	cfg ServerConfig
	// conns are the server's sockets, all bound to the same address.
	conns []*udpsock.Conn
	// expiring is cfg.Authorizer if it is an ExpiringAuthorizer.
	expiring ExpiringAuthorizer

	done chan struct{}
	wg   sync.WaitGroup

	// handshakes counts the handshake initiations in the current period.
	handshakes atomic.Uint64

	cookieSecret [16]byte
	start        time.Time

	// tunnels maps the client's address (netip.AddrPort) to its
	// *serverTunnel. Only holders of mu change it, so that a handshake
	// creates at most one tunnel per address.
	tunnels sync.Map

	mu        sync.Mutex
	lastReset time.Time
	closed    bool
	// accounts holds the tunnels of each account, by its ID.
	accounts map[string]map[*serverTunnel]struct{}

	counters Counters
	// keepalives counts the keepalives sent, for tests.
	keepalives atomic.Uint64
}

// Counters count what a Server does, for all tunnels together. Account has
// the usage per account.
type Counters struct {
	// BytesToClients is the size of the SCION packets that WritePacket and
	// WritePackets sent.
	BytesToClients atomic.Uint64

	// DroppedRate counts the packets from clients above the rate of their
	// account. The caller of WritePacket learns of those to clients.
	DroppedRate atomic.Uint64
	// DroppedInvalid counts the data messages without a session or that
	// cannot be decrypted. Anybody can send them, and clients do after a
	// restart of the server, until they handshake again.
	DroppedInvalid atomic.Uint64
	// DroppedUnauthorized counts the data messages of clients whose identity
	// is no longer authorized.
	DroppedUnauthorized atomic.Uint64

	Handshakes HandshakeCounters
}

// HandshakeCounters count handshake initiations by their result.
type HandshakeCounters struct {
	// Accepted handshakes created a tunnel or renewed its session.
	Accepted atomic.Uint64
	// Invalid ones are malformed, replayed, or from the address of another
	// identity's tunnel.
	Invalid atomic.Uint64
	// Unauthorized ones are from an identity that is not registered.
	Unauthorized atomic.Uint64
	// TunnelLimit counts those of accounts that have their number of
	// tunnels.
	TunnelLimit atomic.Uint64
	// Failed ones failed at the server, usually because ServerConfig.Assign
	// had no address left.
	Failed atomic.Uint64
	// Cookie counts those answered with a cookie, because the server is
	// under load.
	Cookie atomic.Uint64
}

// Counters returns the server's counters.
func (s *Server) Counters() *Counters {
	return &s.counters
}

// TunnelCounts returns the number of tunnels, and that of each account by its
// ID. A tunnel exists until it expires, also if the client has closed it.
func (s *Server) TunnelCounts() (total int, accounts map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tunnels.Range(func(any, any) bool {
		total++
		return true
	})
	accounts = make(map[string]int, len(s.accounts))
	for id, tunnels := range s.accounts {
		accounts[id] = len(tunnels)
	}
	return total, accounts
}

// serverTunnel is the state of one tunnel. peer does not change. The data
// path reads sessions, auth, lastSent and lastReceived without locks.
type serverTunnel struct {
	peer Peer

	// sessions are the tunnel's sessions and socket. A change replaces
	// them whole, under mu.
	sessions atomic.Pointer[tunnelSessions]
	mu       sync.Mutex
	// auth caches the answer of an ExpiringAuthorizer.
	auth atomic.Pointer[authorization]
	// lastSent and lastReceived are the times of the last data message in
	// each direction, in nanoseconds since the server started.
	lastSent, lastReceived atomic.Int64

	// The server's mu protects the handshake state.
	lastTimestamp [12]byte
	established   time.Time
	// account is the ID of the account that the tunnel counts for, if
	// counted is set.
	account string
	counted bool
}

// tunnelSessions are the sessions of a tunnel. They are not changed once
// published.
type tunnelSessions struct {
	// conn is the socket on which the client's packets arrive. The server
	// answers on it.
	conn *udpsock.Conn
	// next is the session of the last handshake until the client confirms
	// it with a data message; then it becomes current.
	next, current, previous *session
}

// find returns the session with the local index, or nil.
func (ts *tunnelSessions) find(localIndex uint32) *session {
	for _, sess := range []*session{ts.next, ts.current, ts.previous} {
		if sess != nil && sess.localIndex == localIndex {
			return sess
		}
	}
	return nil
}

// authorization is a cached answer of an ExpiringAuthorizer: the identity
// is authorized until Until, unless the revocation epoch is no longer
// epoch.
type authorization struct {
	Authorization
	epoch uint64
}

// Listen opens cfg.Sockets sockets on addr and starts a server on them.
func Listen(network string, addr *net.UDPAddr, cfg ServerConfig) (*Server, error) {
	if cfg.Authorizer == nil {
		return nil, serrors.New("SNAP tunnel server requires an authorizer")
	}
	conns, err := udpsock.ListenReusePort(network, addr, cfg.Sockets)
	if err != nil {
		return nil, serrors.Wrap("opening SNAP tunnel server sockets", err,
			"address", addr, "sockets", cfg.Sockets)
	}
	s, err := newServer(conns, cfg)
	if err != nil {
		for _, c := range conns {
			_ = c.Close()
		}
		return nil, err
	}
	return s, nil
}

// NewServer starts a server on conn. The server takes ownership of conn and
// closes it when it is closed.
func NewServer(conn *net.UDPConn, cfg ServerConfig) (*Server, error) {
	return newServer([]*net.UDPConn{conn}, cfg)
}

func newServer(conns []*net.UDPConn, cfg ServerConfig) (*Server, error) {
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
	if size := udpsock.ReadBufferSize(cfg.ReadBuffer); size > 0 {
		for _, c := range conns {
			granted, err := udpsock.SetReadBuffer(c, size)
			if err != nil {
				return nil, serrors.Wrap("setting the receive buffer", err)
			}
			if granted < size {
				// The same for every socket; log it once.
				log.Info("SNAP tunnel server: receive buffer smaller than requested; "+
					"raise net.core.rmem_max or grant CAP_NET_ADMIN",
					"requested", size, "granted", granted)
				break
			}
		}
	}
	batchConns := make([]*udpsock.Conn, len(conns))
	for i, c := range conns {
		var err error
		if batchConns[i], err = udpsock.NewConn(c); err != nil {
			return nil, serrors.Wrap("preparing the socket", err)
		}
	}
	s := &Server{
		cfg:       cfg,
		conns:     batchConns,
		done:      make(chan struct{}),
		start:     time.Now(),
		lastReset: time.Now(),
		accounts:  map[string]map[*serverTunnel]struct{}{},
	}
	s.expiring, _ = cfg.Authorizer.(ExpiringAuthorizer)
	if _, err := rand.Read(s.cookieSecret[:]); err != nil {
		return nil, serrors.Wrap("generating cookie secret", err)
	}
	s.wg.Add(len(conns) + 1)
	for _, c := range s.conns {
		go func() {
			defer log.HandlePanic()
			defer s.wg.Done()
			s.readLoop(c)
		}()
	}
	go func() {
		defer log.HandlePanic()
		defer s.wg.Done()
		s.timerLoop()
	}()
	return s, nil
}

// LocalAddr returns the address of the server's sockets.
func (s *Server) LocalAddr() netip.AddrPort {
	return s.conns[0].LocalAddr().(*net.UDPAddr).AddrPort()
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
	var tunnels []*serverTunnel
	s.tunnels.Range(func(_, v any) bool {
		tunnels = append(tunnels, v.(*serverTunnel))
		return true
	})
	s.tunnels.Clear()
	s.mu.Unlock()
	close(s.done)
	var errs []error
	for _, c := range s.conns {
		errs = append(errs, c.Close())
	}
	s.wg.Wait()
	if s.cfg.OnRemove != nil {
		for _, t := range tunnels {
			s.cfg.OnRemove(t.peer)
		}
	}
	return errors.Join(errs...)
}

// Peers returns the clients of all tunnels.
func (s *Server) Peers() []Peer {
	var peers []Peer
	s.tunnels.Range(func(_, v any) bool {
		peers = append(peers, v.(*serverTunnel).peer)
		return true
	})
	return peers
}

// tunnel returns the tunnel of the client at remote, or nil.
func (s *Server) tunnel(remote netip.AddrPort) *serverTunnel {
	v, ok := s.tunnels.Load(remote)
	if !ok {
		return nil
	}
	return v.(*serverTunnel)
}

// sinceStart returns now as nanoseconds since the server started, the
// format of lastSent and lastReceived.
func (s *Server) sinceStart(now time.Time) int64 {
	return int64(now.Sub(s.start))
}

// authorization asks the authorizer for the account of an identity and
// whether it is authorized at now.
func (s *Server) authorization(now time.Time, identity Key) (Authorization, bool) {
	if s.expiring == nil {
		return Authorization{}, s.cfg.Authorizer.Authorized(now, identity)
	}
	a, ok := s.expiring.Authorization(now, identity)
	return a, ok && now.Before(a.Until)
}

// authorized reports whether the tunnel's identity is authorized at now, and
// returns its account, or nil if it has none. With an ExpiringAuthorizer, it
// asks only when the cached answer has expired or the revocation epoch has
// changed.
func (s *Server) authorized(t *serverTunnel, now time.Time) (*Account, bool) {
	if s.expiring == nil {
		return nil, s.cfg.Authorizer.Authorized(now, t.peer.Identity)
	}
	// Load the epoch before asking: a revocation after this load changes
	// the epoch, so that the answer is not used past it.
	epoch := s.expiring.RevocationEpoch()
	if a := t.auth.Load(); a != nil && a.epoch == epoch && now.Before(a.Until) {
		return a.Account, true
	}
	a, ok := s.authorization(now, t.peer.Identity)
	if !ok {
		return nil, false
	}
	t.auth.Store(&authorization{Authorization: a, epoch: epoch})
	return a.Account, true
}

// admit makes room for one more tunnel of the account. If the account has its
// number of tunnels, it removes those that have been idle for longest:
// clients do not tell when they close a tunnel, and it would count until it
// expires. It reports false if there are not enough idle ones. The caller
// holds mu.
func (s *Server) admit(a *Account, now time.Time) bool {
	tunnels := s.accounts[a.ID()]
	idleSince := s.sinceStart(now.Add(-idleKeepalives * s.cfg.Keepalive))
	for limit := a.maxTunnels(); len(tunnels) >= limit; {
		var oldest *serverTunnel
		for t := range tunnels {
			if oldest == nil || t.lastReceived.Load() < oldest.lastReceived.Load() {
				oldest = t
			}
		}
		if oldest.lastReceived.Load() > idleSince {
			a.refused.Add(1)
			return false
		}
		s.remove(oldest)
		if s.cfg.OnRemove != nil {
			s.cfg.OnRemove(oldest.peer)
		}
	}
	return true
}

// count makes the tunnel count for the account, or for none if a is nil. The
// caller holds mu.
func (s *Server) count(t *serverTunnel, a *Account) {
	s.uncount(t)
	if a == nil {
		return
	}
	t.account, t.counted = a.ID(), true
	if s.accounts[t.account] == nil {
		s.accounts[t.account] = map[*serverTunnel]struct{}{}
	}
	s.accounts[t.account][t] = struct{}{}
}

func (s *Server) uncount(t *serverTunnel) {
	if !t.counted {
		return
	}
	delete(s.accounts[t.account], t)
	if len(s.accounts[t.account]) == 0 {
		delete(s.accounts, t.account)
	}
	t.counted = false
}

// remove deletes the tunnel. The caller holds mu and calls OnRemove.
func (s *Server) remove(t *serverTunnel) {
	s.tunnels.Delete(t.peer.Remote)
	s.uncount(t)
}

// sendBuffer is the memory for sending packets to a client. sendBuffers
// recycles it, so that packets do not allocate.
type sendBuffer struct {
	one    [1][]byte
	sealed []byte
	msgs   []udpsock.Message
}

var sendBuffers = sync.Pool{New: func() any { return new(sendBuffer) }}

// WritePacket sends a SCION packet through the tunnel of the client at
// remote. It fails with ErrNoTunnel if there is no tunnel, its identity is
// not authorized, or it has no usable session, and with ErrRateLimited if the
// packet exceeds the rate of the client's account.
func (s *Server) WritePacket(remote netip.AddrPort, pkt []byte) error {
	b := sendBuffers.Get().(*sendBuffer)
	defer sendBuffers.Put(b)
	b.one[0] = pkt
	_, err := s.writePackets(remote, b.one[:], b)
	b.one[0] = nil
	return err
}

// WritePackets sends SCION packets through the tunnel of the client at
// remote, in order. It returns the number of packets sent, and an error if
// that is not all of them; the errors are those of WritePacket. Packets that
// exceed the account's rate are left out, and later ones that do not are
// still sent; the error is ErrRateLimited only if there was no other.
func (s *Server) WritePackets(remote netip.AddrPort, pkts [][]byte) (int, error) {
	b := sendBuffers.Get().(*sendBuffer)
	defer sendBuffers.Put(b)
	return s.writePackets(remote, pkts, b)
}

func (s *Server) writePackets(remote netip.AddrPort, pkts [][]byte, b *sendBuffer) (int, error) {
	now := time.Now()
	t := s.tunnel(remote)
	if t == nil {
		return 0, ErrNoTunnel
	}
	ts := t.sessions.Load()
	if ts == nil || ts.current == nil || now.Sub(ts.current.created) >= s.cfg.RejectAfter {
		return 0, ErrNoTunnel
	}
	account, ok := s.authorized(t, now)
	if !ok {
		return 0, ErrNoTunnel
	}

	size := 0
	for _, pkt := range pkts {
		size += len(pkt) + dataOverhead
	}
	if cap(b.sealed) < size {
		b.sealed = make([]byte, 0, size)
	}
	sealed := b.sealed[:0]
	b.msgs = b.msgs[:0]
	for _, pkt := range pkts {
		if account != nil {
			// Before encrypting, so that dropping costs little.
			size := wireSize(remote, len(pkt)+dataOverhead)
			if !account.take(&account.down, now, size) {
				account.down.drop(size)
				continue
			}
		}
		start := len(sealed)
		var err error
		if sealed, err = ts.current.appendSealed(sealed, pkt); err != nil {
			return 0, err // the session is used up
		}
		b.msgs = append(b.msgs, udpsock.Message{Buf: sealed[start:], Addr: remote})
	}
	if len(b.msgs) == 0 && len(pkts) > 0 {
		return 0, ErrRateLimited
	}
	sent, err := ts.conn.WriteBatch(b.msgs)
	if sent > 0 {
		t.lastSent.Store(s.sinceStart(now))
	}
	if n := len(b.msgs); n > 0 {
		// If a few were not sent, which ones is not known: take the average.
		bytes := len(sealed) - n*dataOverhead
		s.counters.BytesToClients.Add(uint64(bytes * sent / n))
	}
	if err == nil && sent < len(pkts) {
		err = ErrRateLimited
	}
	return sent, err
}

// packetRun collects packets that arrived from one tunnel in a row.
type packetRun struct {
	t    *serverTunnel
	pkts [][]byte
}

// flush hands the collected packets to the server's user.
func (s *Server) flush(r *packetRun) {
	if len(r.pkts) == 0 {
		return
	}
	switch {
	case s.cfg.OnPackets != nil:
		s.cfg.OnPackets(r.t.peer, r.pkts)
	case s.cfg.OnPacket != nil:
		for _, pkt := range r.pkts {
			s.cfg.OnPacket(r.t.peer, pkt)
		}
	}
	r.t, r.pkts = nil, r.pkts[:0]
}

func (s *Server) readLoop(conn *udpsock.Conn) {
	msgs := make([]udpsock.Message, udpsock.MaxBatch)
	for i := range msgs {
		msgs[i].Buf = make([]byte, maxMessage)
	}
	run := &packetRun{pkts: make([][]byte, 0, len(msgs))}
	for {
		n, err := conn.ReadBatch(msgs)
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
		s.handleBatch(conn, msgs[:n], run)
	}
}

// handleBatch handles received messages. run is empty before and after; it
// is passed to reuse its memory.
func (s *Server) handleBatch(conn *udpsock.Conn, msgs []udpsock.Message, run *packetRun) {
	for _, m := range msgs {
		pkt := m.Buf[:m.N]
		switch messageType(pkt) {
		case typeHandshakeInit:
			s.handleInit(conn, pkt, m.Addr)
		case typeData:
			t, plain := s.openData(pkt, m.Addr)
			if len(plain) == 0 {
				continue // dropped, or a keepalive
			}
			if run.t != t {
				s.flush(run)
				run.t = t
			}
			run.pkts = append(run.pkts, plain)
		default:
			// Clients send no other messages.
		}
	}
	s.flush(run)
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

func (s *Server) handleInit(conn *udpsock.Conn, pkt []byte, from netip.AddrPort) {
	results := &s.counters.Handshakes
	mac1, ok := verifyInitMAC1(pkt, s.cfg.Identity.Public)
	if !ok {
		results.Invalid.Add(1)
		return
	}
	if s.handshakes.Add(1) > s.cfg.HandshakeLimit {
		// Under load: require a valid cookie.
		cookie := s.cookie(from)
		if !verifyMAC2(pkt, cookie) {
			senderIndex := binary.LittleEndian.Uint32(pkt[4:])
			reply := cookieReplyPacket(senderIndex, cookie, mac1, s.cfg.Identity.Public)
			if _, err := conn.WriteToUDPAddrPort(reply, from); err == nil {
				results.Cookie.Add(1)
			}
			return
		}
	}

	init, err := consumeInitiation(s.cfg.Identity, pkt)
	if err != nil {
		results.Invalid.Add(1)
		log.Debug("SNAP tunnel server: invalid handshake initiation", "remote", from, "err", err)
		return
	}
	now := time.Now()
	auth, ok := s.authorization(now, init.peer)
	if !ok {
		results.Unauthorized.Add(1)
		log.Debug("SNAP tunnel server: handshake from unauthorized identity", "remote", from)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	t := s.tunnel(from)
	fresh := t == nil
	if !fresh {
		if t.peer.Identity != init.peer {
			// The address belongs to the identity that established the
			// tunnel until the tunnel expires.
			results.Invalid.Add(1)
			log.Debug("SNAP tunnel server: handshake from another identity on a bound address",
				"remote", from)
			return
		}
		if bytes.Compare(init.timestamp[:], t.lastTimestamp[:]) <= 0 {
			results.Invalid.Add(1)
			log.Debug("SNAP tunnel server: replayed handshake initiation", "remote", from)
			return
		}
	}
	account := auth.Account
	if account != nil && (fresh || !t.counted || t.account != account.ID()) &&
		!s.admit(account, now) {
		results.TunnelLimit.Add(1)
		log.Debug("SNAP tunnel server: the account has its number of tunnels",
			"remote", from, "account", account.ID(), "limit", account.Limits().Tunnels)
		return
	}
	if fresh {
		assigned := from
		if s.cfg.Assign != nil {
			// Assign is called under the lock, so that two handshakes from
			// one address cannot both create a tunnel.
			if assigned, err = s.cfg.Assign(from, init.peer); err != nil {
				results.Failed.Add(1)
				log.Info("SNAP tunnel server: cannot assign address", "remote", from, "err", err)
				return
			}
		}
		t = &serverTunnel{peer: Peer{Remote: from, Identity: init.peer, Assigned: assigned}}
	}

	// A new tunnel that fails here is not stored; release its address.
	failed := func() {
		results.Failed.Add(1)
		if fresh && s.cfg.Assign != nil && s.cfg.OnRemove != nil {
			s.cfg.OnRemove(t.peer)
		}
	}
	localIndex, err := newIndex(t)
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
	if _, err := conn.WriteToUDPAddrPort(resp, from); err != nil {
		log.Debug("SNAP tunnel server: sending handshake response", "err", err)
		failed()
		return
	}
	t.lastTimestamp = init.timestamp
	t.established = now
	t.lastSent.Store(s.sinceStart(now))
	t.lastReceived.Store(s.sinceStart(now))
	t.mu.Lock()
	next := &tunnelSessions{conn: conn, next: newSession(localIndex, init.senderIndex, keys, now)}
	if prev := t.sessions.Load(); prev != nil {
		next.current, next.previous = prev.current, prev.previous
	}
	t.sessions.Store(next)
	t.mu.Unlock()
	if account != nil && (!t.counted || t.account != account.ID()) && s.cfg.OnAccount != nil {
		s.cfg.OnAccount(t.peer, account)
	}
	s.count(t, account)
	if fresh {
		s.tunnels.Store(from, t)
	}
	results.Accepted.Add(1)
}

// newIndex returns a random session index that no session of the tunnel
// uses.
func newIndex(t *serverTunnel) (uint32, error) {
	ts := t.sessions.Load()
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return 0, serrors.Wrap("generating index", err)
		}
		idx := binary.LittleEndian.Uint32(b[:])
		if ts == nil || ts.find(idx) == nil {
			return idx, nil
		}
	}
}

// openData decrypts a data message in place and returns its tunnel and the
// packet. The packet is nil if the message is to be dropped, and empty for a
// keepalive.
func (s *Server) openData(pkt []byte, from netip.AddrPort) (*serverTunnel, []byte) {
	hdr, ok := parseDataHeader(pkt)
	if !ok {
		s.counters.DroppedInvalid.Add(1)
		return nil, nil
	}
	now := time.Now()
	t := s.tunnel(from)
	if t == nil {
		s.counters.DroppedInvalid.Add(1)
		return nil, nil
	}
	ts := t.sessions.Load()
	if ts == nil {
		s.counters.DroppedInvalid.Add(1)
		return nil, nil
	}
	sess := ts.find(hdr.receiverIndex)
	if sess == nil || now.Sub(sess.created) >= s.cfg.RejectAfter {
		s.counters.DroppedInvalid.Add(1)
		return nil, nil
	}
	account, ok := s.authorized(t, now)
	if !ok {
		s.counters.DroppedUnauthorized.Add(1)
		return nil, nil
	}
	size, keepalive := wireSize(from, len(pkt)), len(pkt) == dataOverhead
	if account != nil && !keepalive && ts.next != sess && !account.fits(&account.up, now, size) {
		// Do not spend time on decrypting a packet that the rate does not
		// allow. This does not count it towards the rate: it may be forged.
		// The first message of a new session is an exception, because it
		// confirms the session.
		account.up.drop(size)
		s.counters.DroppedRate.Add(1)
		return nil, nil
	}
	plain, err := sess.open(pkt, hdr)
	if err != nil {
		s.counters.DroppedInvalid.Add(1)
		return nil, nil
	}
	t.lastReceived.Store(s.sinceStart(now))
	if ts.next == sess {
		t.confirm(sess)
	}
	if account != nil && !account.take(&account.up, now, size) && !keepalive {
		account.up.drop(size)
		s.counters.DroppedRate.Add(1)
		return nil, nil
	}
	return t, plain
}

// confirm makes sess, which the client used, the current session if it is
// still the next one.
func (t *serverTunnel) confirm(sess *session) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ts := t.sessions.Load()
	if ts.next != sess {
		return
	}
	t.sessions.Store(&tunnelSessions{conn: ts.conn, current: sess, previous: ts.current})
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
		conn *udpsock.Conn
		to   netip.AddrPort
		pkt  []byte
	}
	var removed []Peer
	var keepalives []keepalive
	nowNanos := s.sinceStart(now)

	s.mu.Lock()
	if now.Sub(s.lastReset) >= rateLimitPeriod {
		s.handshakes.Store(0)
		s.lastReset = now
	}
	s.tunnels.Range(func(k, v any) bool {
		remote, t := k.(netip.AddrPort), v.(*serverTunnel)
		if now.Sub(t.established) >= s.cfg.TunnelExpiry {
			s.remove(t)
			removed = append(removed, t.peer)
			return true
		}
		// Answer received data with a keepalive if nothing was sent, so that
		// the client knows that the tunnel works.
		ts := t.sessions.Load()
		lastSent := t.lastSent.Load()
		if ts.current != nil && t.lastReceived.Load() > lastSent &&
			time.Duration(nowNanos-lastSent) >= s.cfg.Keepalive &&
			now.Sub(ts.current.created) < s.cfg.RejectAfter {
			if pkt, err := ts.current.seal(nil); err == nil {
				keepalives = append(keepalives, keepalive{conn: ts.conn, to: remote, pkt: pkt})
				t.lastSent.Store(nowNanos)
				if a := t.auth.Load(); a != nil && a.Account != nil {
					a.Account.take(&a.Account.down, now, wireSize(remote, len(pkt)))
				}
			}
		}
		return true
	})
	s.mu.Unlock()

	for _, k := range keepalives {
		if _, err := k.conn.WriteToUDPAddrPort(k.pkt, k.to); err == nil {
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
