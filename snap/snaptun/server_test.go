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
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	assert.Equal(t, uint64(1), s.cookieReplies.Load())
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
