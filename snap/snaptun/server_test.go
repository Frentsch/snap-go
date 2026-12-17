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
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frentsch/snap-go/internal/udpsock"
)

// allowList is an Authorizer for tests.
type allowList struct {
	mu      sync.Mutex
	allowed map[Key]bool
}

func newAllowList(ids ...Identity) *allowList {
	a := &allowList{allowed: map[Key]bool{}}
	for _, id := range ids {
		a.allowed[id.Public] = true
	}
	return a
}

func (a *allowList) Authorized(_ time.Time, id Key) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.allowed[id]
}

func (a *allowList) set(id Key, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.allowed[id] = ok
}

// testServer is a Server with a channel for the packets that clients send.
type testServer struct {
	*Server
	packets chan serverPacket
	removed chan Peer
}

type serverPacket struct {
	peer Peer
	pkt  []byte
}

func startServer(t *testing.T, auth Authorizer, mod func(*ServerConfig)) *testServer {
	t.Helper()
	id, err := NewIdentity()
	require.NoError(t, err)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	ts := &testServer{packets: make(chan serverPacket, 16), removed: make(chan Peer, 16)}
	cfg := ServerConfig{
		Identity:   id,
		Authorizer: auth,
		OnPacket: func(peer Peer, pkt []byte) {
			ts.packets <- serverPacket{peer: peer, pkt: append([]byte(nil), pkt...)}
		},
		OnRemove: func(peer Peer) { ts.removed <- peer },
	}
	if mod != nil {
		mod(&cfg)
	}
	ts.Server, err = NewServer(conn, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ts.Close() })
	return ts
}

func dialServer(
	t *testing.T,
	ctx context.Context,
	s *testServer,
	id Identity,
	local *net.UDPAddr,
	timers Timers,
) (*Tunnel, error) {
	t.Helper()
	if local == nil {
		local = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	}
	conn, err := net.ListenUDP("udp4", local)
	require.NoError(t, err)
	tun, err := Dial(ctx, conn, Config{
		Identity:  id,
		ServerKey: s.PublicKey(),
		DataPlane: s.LocalAddr(),
		Timers:    timers,
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	t.Cleanup(func() { _ = tun.Close() })
	return tun, nil
}

func newID(t *testing.T) Identity {
	t.Helper()
	id, err := NewIdentity()
	require.NoError(t, err)
	return id
}

func receive(t *testing.T, s *testServer) serverPacket {
	t.Helper()
	select {
	case p := <-s.packets:
		return p
	case <-time.After(2 * time.Second):
		t.Fatal("no packet at the server")
		return serverPacket{}
	}
}

func readClient(t *testing.T, tun *Tunnel) []byte {
	t.Helper()
	tun.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2000)
	n, err := tun.ReadPacket(buf)
	require.NoError(t, err)
	return buf[:n]
}

func TestServerExchange(t *testing.T) {
	id := newID(t)
	s := startServer(t, newAllowList(id), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.NoError(t, err)

	// Without Assign, the server assigns the observed address.
	local := tun.Conn().LocalAddr().(*net.UDPAddr).AddrPort()
	assert.Equal(t, local, tun.LocalAddr())

	require.NoError(t, tun.WritePacket([]byte("to server")))
	p := receive(t, s)
	assert.Equal(t, "to server", string(p.pkt))
	assert.Equal(t, Peer{Remote: local, Identity: id.Public, Assigned: local}, p.peer)

	require.NoError(t, s.WritePacket(local, []byte("to client")))
	assert.Equal(t, "to client", string(readClient(t, tun)))
	assert.Equal(t, []Peer{p.peer}, s.Peers())
}

func TestServerAssign(t *testing.T) {
	id := newID(t)
	var calls atomic.Int32
	assigned := netip.MustParseAddrPort("192.0.2.10:40001")
	s := startServer(t, newAllowList(id), func(c *ServerConfig) {
		c.Assign = func(netip.AddrPort, Key) (netip.AddrPort, error) {
			calls.Add(1)
			return assigned, nil
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Short timers make the client re-handshake every 300 ms.
	tun, err := dialServer(t, ctx, s, id, nil, Timers{
		RekeyAfter: 300 * time.Millisecond, RejectAfter: 2 * time.Second,
		RekeyTimeout: 200 * time.Millisecond, Keepalive: 100 * time.Millisecond,
	})
	require.NoError(t, err)
	assert.Equal(t, assigned, tun.LocalAddr())

	time.Sleep(time.Second)
	require.NoError(t, tun.WritePacket([]byte("after rekey")))
	assert.Equal(t, "after rekey", string(receive(t, s).pkt))
	require.NoError(t, tun.Err())
	assert.Equal(t, assigned, tun.LocalAddr(), "re-handshakes keep the address")
	assert.Equal(t, int32(1), calls.Load(), "Assign is called once per tunnel")

	local := tun.Conn().LocalAddr().(*net.UDPAddr).AddrPort()
	require.NoError(t, s.WritePacket(local, []byte("back")))
	assert.Equal(t, "back", string(readClient(t, tun)))
}

func TestServerUnauthorized(t *testing.T) {
	id := newID(t)
	auth := newAllowList()
	s := startServer(t, auth, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.Error(t, err, "an unregistered identity gets no handshake response")
	assert.Empty(t, s.Peers())

	// Once registered, it connects; when the registration ends, packets are
	// dropped in both directions.
	auth.set(id.Public, true)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	tun, err := dialServer(t, ctx2, s, id, nil, Timers{})
	require.NoError(t, err)
	auth.set(id.Public, false)

	require.NoError(t, tun.WritePacket([]byte("dropped")))
	select {
	case p := <-s.packets:
		t.Fatalf("unexpected packet %q", p.pkt)
	case <-time.After(200 * time.Millisecond):
	}
	local := tun.Conn().LocalAddr().(*net.UDPAddr).AddrPort()
	assert.ErrorIs(t, s.WritePacket(local, []byte("x")), ErrNoTunnel)
}

func TestServerAssignError(t *testing.T) {
	id := newID(t)
	s := startServer(t, newAllowList(id), func(c *ServerConfig) {
		c.Assign = func(netip.AddrPort, Key) (netip.AddrPort, error) {
			return netip.AddrPort{}, assert.AnError
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.Error(t, err)
	assert.Empty(t, s.Peers())
}

func TestServerAddressBoundToIdentity(t *testing.T) {
	first, second := newID(t), newID(t)
	s := startServer(t, newAllowList(first, second), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, first, nil, Timers{})
	require.NoError(t, err)
	local := tun.Conn().LocalAddr().(*net.UDPAddr)
	require.NoError(t, tun.Close())

	// Another identity on the same address gets no answer while the tunnel
	// of the first identity exists.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel2()
	_, err = dialServer(t, ctx2, s, second, local, Timers{})
	require.Error(t, err)

	// The first identity reconnects on the same address.
	ctx3, cancel3 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel3()
	tun, err = dialServer(t, ctx3, s, first, local, Timers{})
	require.NoError(t, err)
	require.NoError(t, tun.WritePacket([]byte("again")))
	assert.Equal(t, first.Public, receive(t, s).peer.Identity)
}

func TestServerRejectsReplayedInitiation(t *testing.T) {
	id := newID(t)
	s := startServer(t, newAllowList(id), nil)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()

	init, err := newInitiation(7, id, s.PublicKey(), Key{}, nil, time.Now())
	require.NoError(t, err)
	responses := func() int {
		n := 0
		buf := make([]byte, 200)
		for {
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
			m, _, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return n
			}
			if messageType(buf[:m]) == typeHandshakeResponse {
				n++
			}
		}
	}
	_, err = conn.WriteToUDPAddrPort(init.packet, s.LocalAddr())
	require.NoError(t, err)
	assert.Equal(t, 1, responses())
	_, err = conn.WriteToUDPAddrPort(init.packet, s.LocalAddr())
	require.NoError(t, err)
	assert.Equal(t, 0, responses(), "a replayed initiation is not answered")
}

func TestServerCookieUnderLoad(t *testing.T) {
	id := newID(t)
	s := startServer(t, newAllowList(id), func(c *ServerConfig) { c.HandshakeLimit = 1 })
	// Put the server under load and keep it there: the counter is above
	// the limit and is not reset during the test.
	s.mu.Lock()
	s.handshakes.Store(10)
	s.lastReset = time.Now().Add(time.Hour)
	s.mu.Unlock()

	// The client gets a cookie reply, resends the initiation with mac2 and
	// connects.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), s.Counters().Handshakes.Cookie.Load())
	require.NoError(t, tun.WritePacket([]byte("with cookie")))
	assert.Equal(t, "with cookie", string(receive(t, s).pkt))
}

func TestServerExpiry(t *testing.T) {
	id := newID(t)
	s := startServer(t, newAllowList(id), func(c *ServerConfig) {
		c.TunnelExpiry = 500 * time.Millisecond
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.NoError(t, err)
	select {
	case p := <-s.removed:
		assert.Equal(t, tun.LocalAddr(), p.Assigned)
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel did not expire")
	}
	assert.Empty(t, s.Peers())
}

func TestServerKeepalive(t *testing.T) {
	id := newID(t)
	s := startServer(t, newAllowList(id), func(c *ServerConfig) {
		c.Keepalive = 300 * time.Millisecond
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.NoError(t, err)
	require.NoError(t, tun.WritePacket([]byte("data")))
	receive(t, s)
	require.Eventually(t, func() bool { return s.keepalives.Load() > 0 },
		2*time.Second, 20*time.Millisecond)
}

func TestServerCloseRemovesTunnels(t *testing.T) {
	id := newID(t)
	s := startServer(t, newAllowList(id), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.NoError(t, err)
	require.NoError(t, s.Close())
	select {
	case <-s.removed:
	case <-time.After(time.Second):
		t.Fatal("OnRemove not called on Close")
	}
	require.NoError(t, s.Close(), "Close is idempotent")
}

func TestNewServerRequiresAuthorizer(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()
	_, err = NewServer(conn, ServerConfig{Identity: newID(t)})
	assert.Error(t, err)
}

// TestServerSockets checks that a server on several sockets carries the
// packets of many tunnels in both directions, and that the tunnels are
// spread across the sockets.
func TestServerSockets(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("several sockets are supported on Linux only")
	}
	const sockets, clients = 4, 16
	id := newID(t)
	ts := &testServer{packets: make(chan serverPacket, clients), removed: make(chan Peer, clients)}
	var err error
	ts.Server, err = Listen("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, ServerConfig{
		Identity:   newID(t),
		Authorizer: newAllowList(id),
		OnPacket: func(peer Peer, pkt []byte) {
			ts.packets <- serverPacket{peer: peer, pkt: append([]byte(nil), pkt...)}
		},
		Sockets: sockets,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ts.Close() })
	require.Len(t, ts.conns, sockets)
	for _, c := range ts.conns {
		assert.Equal(t, ts.LocalAddr(), c.LocalAddr().(*net.UDPAddr).AddrPort())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tuns := make([]*Tunnel, clients)
	for i := range tuns {
		tuns[i], err = dialServer(t, ctx, ts, id, nil, Timers{})
		require.NoError(t, err)
	}
	for i, tun := range tuns {
		msg := fmt.Sprintf("from client %d", i)
		require.NoError(t, tun.WritePacket([]byte(msg)))
		p := receive(t, ts)
		assert.Equal(t, msg, string(p.pkt))
		assert.Equal(t, tun.LocalAddr(), p.peer.Remote)

		msg = fmt.Sprintf("to client %d", i)
		require.NoError(t, ts.WritePacket(tun.LocalAddr(), []byte(msg)))
		assert.Equal(t, msg, string(readClient(t, tun)))
	}

	used := map[*udpsock.Conn]bool{}
	ts.tunnels.Range(func(_, v any) bool {
		used[v.(*serverTunnel).sessions.Load().conn] = true
		return true
	})
	// All 16 tunnels on one of 4 sockets has a probability of 4^-15.
	assert.Greater(t, len(used), 1, "tunnels spread across the sockets")
}

// expiringAuth is an ExpiringAuthorizer for tests that counts the queries.
type expiringAuth struct {
	mu      sync.Mutex
	expiry  map[Key]time.Time
	epoch   atomic.Uint64
	queries atomic.Int64
	// accounts are the accounts of identities; none by default.
	accounts map[Key]*Account
}

func newExpiringAuth() *expiringAuth {
	return &expiringAuth{expiry: map[Key]time.Time{}}
}

func (a *expiringAuth) Authorized(now time.Time, id Key) bool {
	_, ok := a.Authorization(now, id)
	return ok
}

func (a *expiringAuth) Authorization(now time.Time, id Key) (Authorization, bool) {
	a.queries.Add(1)
	a.mu.Lock()
	defer a.mu.Unlock()
	until, ok := a.expiry[id]
	return Authorization{Until: until, Account: a.accounts[id]}, ok && now.Before(until)
}

func (a *expiringAuth) RevocationEpoch() uint64 { return a.epoch.Load() }

// set authorizes id until until; an earlier time than before revokes.
func (a *expiringAuth) set(id Key, until time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if old, ok := a.expiry[id]; ok && until.Before(old) {
		a.epoch.Add(1)
	}
	a.expiry[id] = until
}

// exchange sends a packet each way and reports which arrived.
func exchange(t *testing.T, s *testServer, tun *Tunnel) (up, down bool) {
	t.Helper()
	require.NoError(t, tun.WritePacket([]byte("up")))
	select {
	case <-s.packets:
		up = true
	case <-time.After(200 * time.Millisecond):
	}
	if s.WritePacket(tun.LocalAddr(), []byte("down")) == nil {
		tun.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, err := tun.ReadPacket(make([]byte, 100))
		down = err == nil
	}
	return up, down
}

func TestServerCachesAuthorization(t *testing.T) {
	id := newID(t)
	auth := newExpiringAuth()
	auth.set(id.Public, time.Now().Add(time.Hour))
	s := startServer(t, auth, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.NoError(t, err)

	before := auth.queries.Load()
	for range 20 {
		up, down := exchange(t, s, tun)
		require.True(t, up)
		require.True(t, down)
	}
	assert.LessOrEqual(t, auth.queries.Load()-before, int64(2),
		"the server asks once per tunnel, not per packet")

	// A revocation stops the tunnel at once, in both directions.
	auth.set(id.Public, time.Now())
	up, down := exchange(t, s, tun)
	assert.False(t, up)
	assert.False(t, down)
}

func TestServerAuthorizationExpires(t *testing.T) {
	id := newID(t)
	auth := newExpiringAuth()
	auth.set(id.Public, time.Now().Add(time.Hour))
	s := startServer(t, auth, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.NoError(t, err)

	// Shorten the authorization, which the server notices through the
	// epoch, and let it run out: the cached answer ends with it, without
	// another revocation.
	auth.set(id.Public, time.Now().Add(300*time.Millisecond))
	up, down := exchange(t, s, tun)
	require.True(t, up)
	require.True(t, down)
	time.Sleep(400 * time.Millisecond)
	up, down = exchange(t, s, tun)
	assert.False(t, up, "expired")
	assert.False(t, down, "expired")
}

// TestServerRekeyUnderTraffic rekeys every 100 ms while packets flow in
// both directions, so that the race detector sees session changes on the
// data path.
func TestServerRekeyUnderTraffic(t *testing.T) {
	id := newID(t)
	s := startServer(t, newAllowList(id), func(c *ServerConfig) {
		c.OnPacket = func(Peer, []byte) {}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, id, nil, Timers{
		RekeyAfter: 100 * time.Millisecond, RejectAfter: 2 * time.Second,
		RekeyTimeout: 50 * time.Millisecond,
	})
	require.NoError(t, err)

	var received atomic.Int64
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 100)
		for {
			tun.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			if _, err := tun.ReadPacket(buf); err == nil {
				received.Add(1)
			}
			select {
			case <-done:
				return
			default:
			}
		}
	})
	for _, send := range []func() error{
		func() error { return tun.WritePacket([]byte("up")) },
		func() error { return s.WritePacket(tun.LocalAddr(), []byte("down")) },
	} {
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				_ = send()
				time.Sleep(time.Millisecond)
			}
		})
	}
	time.Sleep(600 * time.Millisecond)
	before := received.Load()
	time.Sleep(200 * time.Millisecond)
	close(done)
	wg.Wait()
	assert.Greater(t, received.Load(), before, "packets still arrive after several rekeys")
}

// TestServerBatches checks that packets sent and received in batches arrive
// completely, in order and with the right tunnel.
func TestServerBatches(t *testing.T) {
	const clients, count = 3, 150
	id := newID(t)
	var mu sync.Mutex
	got := map[netip.AddrPort][]string{}
	s := startServer(t, newAllowList(id), func(c *ServerConfig) {
		c.OnPacket = func(Peer, []byte) { t.Error("OnPacket called although OnPackets is set") }
		c.OnPackets = func(peer Peer, pkts [][]byte) {
			mu.Lock()
			defer mu.Unlock()
			for _, pkt := range pkts {
				got[peer.Remote] = append(got[peer.Remote], string(pkt))
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	want := map[netip.AddrPort][]string{}
	tuns := make([]*Tunnel, clients)
	for i := range tuns {
		var err error
		tuns[i], err = dialServer(t, ctx, s, id, nil, Timers{})
		require.NoError(t, err)
	}
	for n := range count {
		for i, tun := range tuns {
			msg := fmt.Sprintf("client %d packet %d", i, n)
			want[tun.LocalAddr()] = append(want[tun.LocalAddr()], msg)
			require.NoError(t, tun.WritePacket([]byte(msg)))
		}
	}
	assert.EventuallyWithT(t, func(t *assert.CollectT) {
		mu.Lock()
		defer mu.Unlock()
		assert.Equal(t, want, got)
	}, 2*time.Second, 10*time.Millisecond)

	for remote, msgs := range want {
		var pkts [][]byte
		for _, msg := range msgs {
			pkts = append(pkts, []byte(msg))
		}
		sent, err := s.WritePackets(remote, pkts)
		require.NoError(t, err)
		assert.Equal(t, count, sent)
	}
	for _, tun := range tuns {
		for _, msg := range want[tun.LocalAddr()] {
			require.Equal(t, msg, string(readClient(t, tun)))
		}
	}
	_, err := s.WritePackets(netip.MustParseAddrPort("127.0.0.1:1"), [][]byte{{1}, {2}})
	assert.ErrorIs(t, err, ErrNoTunnel)
}

// TestMaxPacket checks both ends of the tunnel with the largest packet.
func TestMaxPacket(t *testing.T) {
	id := newID(t)
	s := startServer(t, newAllowList(id), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := Dial(ctx, listenLocal(t), Config{Identity: id, ServerKey: s.PublicKey(),
		DataPlane: s.LocalAddr(), LinkMTU: 65535})
	require.NoError(t, err)
	defer tun.Close()
	require.Equal(t, uint16(MaxPacket), tun.MTU())

	pkt := make([]byte, MaxPacket)
	for i := range pkt {
		pkt[i] = byte(i % 251)
	}
	require.NoError(t, tun.WritePacket(pkt))
	assert.Equal(t, pkt, receive(t, s).pkt)
	require.NoError(t, s.WritePacket(tun.LocalAddr(), pkt))
	tun.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, MaxPacket+1)
	n, err := tun.ReadPacket(buf)
	require.NoError(t, err)
	assert.Equal(t, pkt, buf[:n])
	assert.ErrorIs(t, tun.WritePacket(buf), ErrPacketTooBig)
}

// TestTunnelWaitsForReader checks that packets which do not fit into the
// receive queue wait in the socket's receive buffer for a slow reader.
func TestTunnelWaitsForReader(t *testing.T) {
	const count = receiveQueueLen + 150
	id := newID(t)
	s := startServer(t, newAllowList(id), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.NoError(t, err)
	require.NoError(t, tun.WritePacket([]byte("confirm")))
	receive(t, s)

	for i := range count {
		require.NoError(t, s.WritePacket(tun.LocalAddr(), []byte{byte(i >> 8), byte(i)}))
	}
	time.Sleep(readerTimeout / 4)
	for i := range count {
		require.Equal(t, []byte{byte(i >> 8), byte(i)}, readClient(t, tun), "packet %d", i)
	}
}

// TestTunnelRekeysWithoutReader checks that a tunnel whose user does not read
// renews its session although more packets arrive than the queue takes, and
// that reading works again afterwards.
func TestTunnelRekeysWithoutReader(t *testing.T) {
	id := newID(t)
	s := startServer(t, newAllowList(id), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, id, nil, Timers{
		RekeyAfter: 300 * time.Millisecond, RejectAfter: 900 * time.Millisecond,
		RekeyTimeout: 50 * time.Millisecond,
	})
	require.NoError(t, err)

	end := time.Now().Add(2 * time.Second)
	sent := 0
	for time.Now().Before(end) {
		for range 10 {
			if s.WritePacket(tun.LocalAddr(), []byte("flood")) == nil {
				sent++
			}
		}
		time.Sleep(time.Millisecond)
	}
	require.Greater(t, sent, 4*receiveQueueLen)
	require.NoError(t, tun.WritePacket([]byte("still up")), "the session was renewed")
	assert.Equal(t, "still up", string(receive(t, s).pkt))

	for range receiveQueueLen {
		assert.Equal(t, "flood", string(readClient(t, tun)))
	}
	require.Eventually(t, func() bool {
		return s.WritePacket(tun.LocalAddr(), []byte("after")) == nil
	}, time.Second, 10*time.Millisecond)
	for string(readClient(t, tun)) != "after" {
	}
}

// TestPacketsDoNotAllocate sends packets through a tunnel in both directions.
func TestPacketsDoNotAllocate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("batches are used on Linux only")
	}
	if raceEnabled {
		t.Skip("sync.Pool drops buffers at random under the race detector")
	}
	id := newID(t)
	received := make(chan struct{}, 1)
	s := startServer(t, &registryLike{expiry: map[Key]time.Time{id.Public: time.Now().Add(time.Hour)}},
		func(c *ServerConfig) { c.OnPacket = func(Peer, []byte) { received <- struct{}{} } })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.NoError(t, err)
	remote := tun.LocalAddr()
	pkt, buf := make([]byte, 1000), make([]byte, 2000)
	pkts := [][]byte{pkt, pkt, pkt, pkt}
	assert.Less(t, testing.AllocsPerRun(500, func() {
		if err := tun.WritePacket(pkt); err != nil {
			t.Fatal(err)
		}
		<-received
		if _, err := s.WritePackets(remote, pkts); err != nil {
			t.Fatal(err)
		}
		for range pkts {
			if _, err := tun.ReadPacket(buf); err != nil {
				t.Fatal(err)
			}
		}
	}), 1.0)
}

// TestClientReconnectsAfterServerRestart checks that a client notices soon
// that the server has lost its session, and not only when the session is due
// for a new handshake.
func TestClientReconnectsAfterServerRestart(t *testing.T) {
	id := newID(t)
	auth := newAllowList(id)
	s := startServer(t, auth, func(c *ServerConfig) { c.Keepalive = 50 * time.Millisecond })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The client waits 300 ms for an answer.
	tun, err := dialServer(t, ctx, s, id, nil, Timers{
		Keepalive: 100 * time.Millisecond, RekeyTimeout: 200 * time.Millisecond,
	})
	require.NoError(t, err)
	session := func() *session {
		tun.mu.Lock()
		defer tun.mu.Unlock()
		return tun.current
	}
	before := session()

	// The server answers packets with keepalives at least: no new handshake,
	// neither while sending nor while idle.
	for range 10 {
		require.NoError(t, tun.WritePacket([]byte("x")))
		receive(t, s)
		time.Sleep(80 * time.Millisecond)
	}
	time.Sleep(600 * time.Millisecond)
	require.Same(t, before, session())

	// Restart the server on the same address, with the same key.
	addr := net.UDPAddrFromAddrPort(s.LocalAddr())
	require.NoError(t, s.Close())
	conn, err := net.ListenUDP("udp4", addr)
	require.NoError(t, err)
	packets := make(chan string, 16)
	restarted, err := NewServer(conn, ServerConfig{
		Identity: s.cfg.Identity, Authorizer: auth,
		OnPacket: func(_ Peer, pkt []byte) { packets <- string(pkt) },
	})
	require.NoError(t, err)
	defer restarted.Close()
	require.NoError(t, tun.WritePacket([]byte("lost")))
	require.Eventually(t, func() bool { return session() != before },
		2*time.Second, 10*time.Millisecond)
	require.NoError(t, tun.WritePacket([]byte("after the restart")))
	select {
	case p := <-packets:
		assert.Equal(t, "after the restart", p)
	case <-time.After(2 * time.Second):
		t.Fatal("no packet after the restart")
	}
}
