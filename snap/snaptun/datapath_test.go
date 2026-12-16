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
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/frentsch/snap-go/internal/udpsock"
)

// registryLike authorizes as server.Registry does: a map behind a
// sync.RWMutex, with an expiry per identity and a revocation epoch.
type registryLike struct {
	mu     sync.RWMutex
	expiry map[Key]time.Time
	// accounts are the accounts of identities; the benchmark changes them
	// while no packets flow.
	accounts map[Key]*Account
	epoch    atomic.Uint64
}

func (r *registryLike) Authorized(now time.Time, id Key) bool {
	_, ok := r.Authorization(now, id)
	return ok
}

func (r *registryLike) Authorization(now time.Time, id Key) (Authorization, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	until, ok := r.expiry[id]
	return Authorization{Until: until, Account: r.accounts[id]}, ok && now.Before(until)
}

func (r *registryLike) RevocationEpoch() uint64 { return r.epoch.Load() }

// BenchmarkServerDataPath measures the server's per-packet work for data
// messages from many goroutines at once, each with a tunnel of its own, as
// with several sockets: it hands sealed messages to the server as its
// receive loops do (find the tunnel and session, authorize, decrypt, deliver
// to OnPacket). There is no I/O, so locks that the goroutines share show.
// The client seals each message in the loop, so the time includes one
// encryption as well. One iteration is one 64-byte packet.
//
// In "up", the identities have no account, in "up-accounts" each tunnel has
// an account of its own with a rate that is never exceeded, and in
// "up-shared-account" all tunnels have the same one. In "up-dropped", the
// rate is exceeded.
func BenchmarkServerDataPath(b *testing.B) {
	tunnels := runtime.GOMAXPROCS(0)
	reg := &registryLike{expiry: map[Key]time.Time{}, accounts: map[Key]*Account{}}
	var delivered atomic.Int64
	id, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	s, err := NewServer(conn, ServerConfig{
		Identity:   id,
		Authorizer: reg,
		OnPacket:   func(Peer, []byte) { delivered.Add(1) },
	})
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type client struct {
		tun    *Tunnel
		remote netip.AddrPort
	}
	clients := make(chan client, tunnels)
	var ids []Key
	for range tunnels {
		clientID, err := NewIdentity()
		if err != nil {
			b.Fatal(err)
		}
		ids = append(ids, clientID.Public)
		reg.mu.Lock()
		reg.expiry[clientID.Public] = time.Now().Add(time.Hour)
		reg.mu.Unlock()
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			b.Fatal(err)
		}
		tun, err := Dial(ctx, c, Config{
			Identity: clientID, ServerKey: id.Public, DataPlane: s.LocalAddr(),
			// No rekeying during the benchmark.
			Timers: Timers{RekeyAfter: time.Hour, RejectAfter: 2 * time.Hour},
		})
		if err != nil {
			b.Fatal(err)
		}
		defer tun.Close()
		// The first data message confirms the session at the server.
		if err := tun.WritePacket([]byte("confirm")); err != nil {
			b.Fatal(err)
		}
		clients <- client{tun: tun, remote: tun.Conn().LocalAddr().(*net.UDPAddr).AddrPort()}
	}
	time.Sleep(100 * time.Millisecond) // let the confirmations arrive
	all := make([]client, 0, tunnels)
	for range tunnels {
		all = append(all, <-clients)
	}
	payload := make([]byte, 64)

	run := func(b *testing.B, drops bool, account func() *Account) {
		reg.mu.Lock()
		for _, id := range ids {
			reg.accounts[id] = account()
		}
		reg.mu.Unlock()
		reg.epoch.Add(1)
		next := make(chan client, tunnels)
		for _, c := range all {
			next <- c
		}
		delivered.Store(0)
		b.SetParallelism(1)
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			c := <-next
			t := c.tun
			run := &packetRun{}
			msgs := make([]udpsock.Message, 1)
			msgs[0].Addr = c.remote
			var buf messageBuf
			for pb.Next() {
				t.mu.Lock()
				sess := t.current
				t.mu.Unlock()
				pkt, err := sess.appendSealed(buf[:0], payload)
				if err != nil {
					b.Error(err)
					return
				}
				msgs[0].Buf, msgs[0].N = pkt, len(pkt)
				s.handleBatch(nil, msgs, run)
			}
		})
		b.StopTimer()
		if got := delivered.Load(); !drops && got != int64(b.N) {
			b.Fatalf("delivered %d of %d packets", got, b.N)
		}
	}
	limited := func(bps uint64) *Account {
		a := NewAccount("bench", AccountConfig{})
		a.SetLimits(Limits{UpBPS: bps})
		return a
	}
	b.Run("up", func(b *testing.B) { run(b, false, func() *Account { return nil }) })
	b.Run("up-accounts", func(b *testing.B) {
		run(b, false, func() *Account { return limited(1e12) })
	})
	b.Run("up-shared-account", func(b *testing.B) {
		a := limited(1e12)
		run(b, false, func() *Account { return a })
	})
	b.Run("up-dropped", func(b *testing.B) {
		run(b, true, func() *Account { return limited(1e3) })
	})
}
