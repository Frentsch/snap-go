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

func TestAccountRate(t *testing.T) {
	// 8 Mbit/s: 1000 bytes take 1 ms, and the burst is 100,000 bytes.
	a := NewAccount("a", AccountConfig{Burst: 100 * time.Millisecond})
	a.SetLimits(Limits{UpBPS: 8e6, DownBPS: 8e6})
	now := a.start
	send := func(size, n int) (passed int) {
		for range n {
			fits := a.fits(&a.up, now, size)
			ok := a.take(&a.up, now, size)
			assert.Equal(t, fits, ok)
			if ok {
				passed++
			}
		}
		return passed
	}
	assert.Equal(t, 100, send(1000, 500), "an idle account can send the burst at once")
	now = now.Add(10 * time.Millisecond)
	assert.Equal(t, 10, send(1000, 500), "then the rate applies")
	now = now.Add(time.Hour)
	assert.Equal(t, 100, send(1000, 500), "idle time saves up no more than the burst")

	// The other direction has a limit of its own.
	assert.True(t, a.take(&a.down, now, 1000))

	// Small packets count as 256 bytes.
	now = now.Add(time.Hour)
	assert.Equal(t, 390, send(60, 1000))
	assert.Equal(t, uint64(210*1000+390*60), a.Usage().Up.Bytes, "usage has actual sizes")
	assert.Equal(t, uint64(600), a.Usage().Up.Packets)

	// A new rate applies at once; no rate means no limit.
	a.SetLimits(Limits{UpBPS: 16e6})
	now = now.Add(time.Hour)
	assert.Equal(t, 200, send(1000, 500))
	a.SetLimits(Limits{})
	assert.Equal(t, 5000, send(1000, 5000))
}

func TestAccountLargePacketAtLowRate(t *testing.T) {
	// At 8 kbit/s, 9000 bytes take 9 s, more than the burst.
	a := NewAccount("a", AccountConfig{})
	a.SetLimits(Limits{UpBPS: 8e3})
	assert.True(t, a.take(&a.up, a.start, 9000))
	assert.False(t, a.take(&a.up, a.start.Add(8*time.Second), 9000))
	assert.True(t, a.take(&a.up, a.start.Add(9*time.Second), 9000))
}

// TestAccountConcurrent checks that goroutines do not exceed the rate
// together.
func TestAccountConcurrent(t *testing.T) {
	a := NewAccount("a", AccountConfig{})
	a.SetLimits(Limits{UpBPS: 8e6}) // the burst is 1000 packets of 1000 bytes
	var passed atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				if a.take(&a.up, a.start, 1000) {
					passed.Add(1)
				}
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int64(1000), passed.Load())
}

func TestWireSize(t *testing.T) {
	assert.Equal(t, 128, wireSize(netip.MustParseAddrPort("192.0.2.1:1"), 100))
	assert.Equal(t, 128, wireSize(netip.MustParseAddrPort("[::ffff:192.0.2.1]:1"), 100))
	assert.Equal(t, 148, wireSize(netip.MustParseAddrPort("[2001:db8::1]:1"), 100))
}

// accountAuth authorizes identities for one account.
func accountAuth(a *Account, ids ...Identity) *expiringAuth {
	auth := newExpiringAuth()
	auth.accounts = map[Key]*Account{}
	for _, id := range ids {
		auth.set(id.Public, time.Now().Add(time.Hour))
		auth.accounts[id.Public] = a
	}
	return auth
}

// TestServerRateLimit checks that all tunnels of an account share its rate,
// in each direction, and that keepalives pass.
func TestServerRateLimit(t *testing.T) {
	id1, id2 := newID(t), newID(t)
	account := NewAccount("a", AccountConfig{})
	// The test sends packets of 1060 bytes on the wire. The bucket holds ten
	// of them, and at 8 bytes a second it gets no further one during the
	// test.
	account.SetLimits(Limits{UpBPS: 64, DownBPS: 64})
	account.up.burst = int64(10 * 1060 * time.Second / 8)
	account.down.burst = account.up.burst
	var got atomic.Int64
	s := startServer(t, accountAuth(account, id1, id2), func(c *ServerConfig) {
		c.OnPacket = func(_ Peer, pkt []byte) { got.Add(int64(len(pkt))) }
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tun1, err := dialServer(t, ctx, s, id1, nil, Timers{Keepalive: 100 * time.Millisecond})
	require.NoError(t, err)
	tun2, err := dialServer(t, ctx, s, id2, nil, Timers{Keepalive: time.Hour})
	require.NoError(t, err)
	account.up.full.Store(0) // forget the keepalives that confirmed the sessions

	pkt := make([]byte, 1000)
	for range 20 {
		require.NoError(t, tun2.WritePacket(pkt))
	}
	require.Eventually(t, func() bool { return account.Usage().Up.DroppedPackets > 0 },
		2*time.Second, 10*time.Millisecond)
	up := account.Usage().Up
	require.Eventually(t, func() bool {
		up = account.Usage().Up
		return up.Packets+up.DroppedPackets >= 20
	}, 2*time.Second, 10*time.Millisecond)
	// A keepalive of the other tunnel can take the place of the tenth.
	assert.InDelta(t, 10*1000, got.Load(), 1000)

	// The other tunnel of the account has nothing left, but its keepalives
	// still arrive.
	before := got.Load()
	remote1 := tun1.LocalAddr()
	received := s.tunnel(remote1).lastReceived.Load()
	require.NoError(t, tun1.WritePacket(pkt))
	require.Eventually(t, func() bool { return s.tunnel(remote1).lastReceived.Load() > received },
		2*time.Second, 10*time.Millisecond)
	assert.Equal(t, before, got.Load())

	// To the clients: the server sends what the rate allows.
	account.down.full.Store(0)
	pkts := make([][]byte, 12)
	for i := range pkts {
		pkts[i] = pkt
	}
	sent, err := s.WritePackets(remote1, pkts)
	assert.Equal(t, 10, sent)
	require.ErrorIs(t, err, ErrRateLimited)
	require.ErrorIs(t, s.WritePacket(tun2.LocalAddr(), pkt), ErrRateLimited)
	down := account.Usage().Down
	assert.Equal(t, uint64(3), down.DroppedPackets)
	assert.Equal(t, uint64(3*1060), down.DroppedBytes)

	// Without a limit, packets pass again.
	account.SetLimits(Limits{})
	require.NoError(t, s.WritePacket(tun2.LocalAddr(), pkt))
}

// TestServerForgedPackets checks that packets that do not decrypt do not use
// up the rate.
func TestServerForgedPackets(t *testing.T) {
	id := newID(t)
	account := NewAccount("a", AccountConfig{})
	account.SetLimits(Limits{UpBPS: 8e6})
	s := startServer(t, accountAuth(account, id), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := dialServer(t, ctx, s, id, nil, Timers{})
	require.NoError(t, err)
	require.NoError(t, tun.WritePacket([]byte("confirm")))
	receive(t, s)

	before := account.Usage().Up
	remote := tun.LocalAddr()
	tun.mu.Lock()
	index := tun.current.peerIndex
	tun.mu.Unlock()
	for i := range 1000 {
		forged := make([]byte, dataHeaderLen+1000+aeadTagLen)
		putDataHeader(forged, index, uint64(100+i))
		_, plain := s.openData(forged, remote)
		require.Nil(t, plain)
	}
	assert.Equal(t, before, account.Usage().Up)
	require.NoError(t, tun.WritePacket([]byte("still works")))
	assert.Equal(t, "still works", string(receive(t, s).pkt))
}

// TestServerTunnelLimit checks the number of tunnels of an account: live
// tunnels are not removed for new ones, idle ones are, and other accounts are
// not affected.
func TestServerTunnelLimit(t *testing.T) {
	id1, id2, other := newID(t), newID(t), newID(t)
	account := NewAccount("a", AccountConfig{})
	account.SetLimits(Limits{Tunnels: 2})
	auth := accountAuth(account, id1, id2)
	auth.set(other.Public, time.Now().Add(time.Hour))
	otherAccount := NewAccount("b", AccountConfig{})
	otherAccount.SetLimits(Limits{Tunnels: 1})
	auth.accounts[other.Public] = otherAccount
	var assigned atomic.Int32
	s := startServer(t, auth, func(c *ServerConfig) {
		c.Keepalive = 200 * time.Millisecond // idle after 600 ms
		c.Assign = func(remote netip.AddrPort, _ Key) (netip.AddrPort, error) {
			assigned.Add(1)
			return remote, nil
		}
	})
	dial := func(id Identity, timeout time.Duration) (*Tunnel, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return dialServer(t, ctx, s, id, nil, Timers{Keepalive: 100 * time.Millisecond})
	}
	tun1, err := dial(id1, 2*time.Second)
	require.NoError(t, err)
	tun2, err := dial(id2, 2*time.Second)
	require.NoError(t, err)

	// Both tunnels are alive, also without data, for longer than the idle
	// time: no third one.
	time.Sleep(time.Second)
	_, err = dial(id1, 500*time.Millisecond)
	require.Error(t, err)
	assert.NotZero(t, account.Usage().RefusedTunnels)
	_, err = dial(other, 2*time.Second)
	require.NoError(t, err, "another account has its own number")
	assert.Equal(t, int32(3), assigned.Load())

	// A re-handshake on the same address needs no room.
	local := tun2.Conn().LocalAddr().(*net.UDPAddr)
	require.NoError(t, tun2.Close())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun2, err = dialServer(t, ctx, s, id2, local, Timers{Keepalive: 100 * time.Millisecond})
	require.NoError(t, err)

	// Once closed, a tunnel makes room for another one when it has been idle
	// for long enough, and its address is released first.
	require.NoError(t, tun1.Close())
	time.Sleep(800 * time.Millisecond)
	tun3, err := dial(id1, 2*time.Second)
	require.NoError(t, err)
	select {
	case p := <-s.removed:
		assert.Equal(t, tun1.LocalAddr(), p.Remote)
	case <-time.After(time.Second):
		t.Fatal("the idle tunnel was not removed")
	}
	for _, tun := range []*Tunnel{tun2, tun3} {
		require.NoError(t, tun.WritePacket([]byte("alive")))
		assert.Equal(t, tun.LocalAddr(), receive(t, s).peer.Remote)
	}
	s.mu.Lock()
	assert.Len(t, s.accounts["a"], 2)
	assert.Len(t, s.accounts["b"], 1)
	s.mu.Unlock()
}

// TestServerTunnelExpiryUncounts checks that expired tunnels do not count.
func TestServerTunnelExpiryUncounts(t *testing.T) {
	id := newID(t)
	account := NewAccount("a", AccountConfig{})
	account.SetLimits(Limits{Tunnels: 1})
	s := startServer(t, accountAuth(account, id), func(c *ServerConfig) {
		c.TunnelExpiry = 300 * time.Millisecond
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for range 2 {
		_, err := dialServer(t, ctx, s, id, nil, Timers{})
		require.NoError(t, err)
		<-s.removed
	}
	s.mu.Lock()
	assert.Empty(t, s.accounts)
	s.mu.Unlock()
}

// TestServerOnAccount checks when the server reports the account of a tunnel.
func TestServerOnAccount(t *testing.T) {
	id, plain := newID(t), newID(t)
	auth := accountAuth(NewAccount("a", AccountConfig{}), id)
	auth.set(plain.Public, time.Now().Add(time.Hour)) // has no account
	type event struct {
		peer    Peer
		account string
	}
	events := make(chan event, 16)
	s := startServer(t, auth, func(c *ServerConfig) {
		c.OnAccount = func(p Peer, a *Account) { events <- event{p, a.ID()} }
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := dialServer(t, ctx, s, plain, nil, Timers{})
	require.NoError(t, err)
	assert.Empty(t, events)

	var local *net.UDPAddr
	handshake := func() {
		tun, err := dialServer(t, ctx, s, id, local, Timers{})
		require.NoError(t, err)
		local = tun.Conn().LocalAddr().(*net.UDPAddr)
		require.NoError(t, tun.Close())
	}
	handshake()
	e := <-events
	assert.Equal(t, "a", e.account)
	assert.Equal(t, local.AddrPort(), e.peer.Assigned)
	handshake()
	assert.Empty(t, events, "the account is the same")

	auth.mu.Lock()
	auth.accounts[id.Public] = NewAccount("b", AccountConfig{})
	auth.mu.Unlock()
	handshake()
	assert.Equal(t, event{e.peer, "b"}, <-events)
}
