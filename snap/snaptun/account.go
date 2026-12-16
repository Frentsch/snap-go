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
	"math"
	"net/netip"
	"sync/atomic"
	"time"
)

// Account defaults.
const (
	// DefaultBurst is the default of AccountConfig.Burst.
	DefaultBurst = time.Second
	// DefaultMinPacket is the default of AccountConfig.MinPacket.
	DefaultMinPacket = 256
)

// Limits are what the tunnels of an account may use together. Zero means no
// limit.
type Limits struct {
	// UpBPS and DownBPS are the rates from and to the clients in bit/s.
	UpBPS, DownBPS uint64
	// Tunnels is the number of tunnels at a time.
	Tunnels int
}

// AccountConfig configures how an account measures traffic.
type AccountConfig struct {
	// Burst is how long an account that was idle can exceed its rate: it can
	// send what the rate allows in this time at once. Zero takes
	// DefaultBurst.
	Burst time.Duration
	// MinPacket is the number of bytes that a smaller packet counts as,
	// because most of the cost of forwarding is per packet. Zero takes
	// DefaultMinPacket; a negative value counts the actual size.
	MinPacket int
}

// Account is what limits apply to: the tunnels of all identities with the
// same account share its rates and its number of tunnels. The server learns
// the account of an identity from its ExpiringAuthorizer.
//
// The limits apply to the size of packets on the wire between the client and
// the server: the SCION packet with the data message's header and tag and
// the outer UDP and IP headers. Each direction has its own limit. Packets
// above it are dropped, not queued. Keepalives count, but are not dropped;
// handshakes do not count.
//
// An Account is safe for concurrent use.
type Account struct {
	id        string
	start     time.Time
	minPacket int
	tunnels   atomic.Int64
	// refused counts the tunnels refused because of the limit.
	refused atomic.Uint64

	_    [64]byte // keep the directions on cache lines of their own
	up   meter
	_    [64]byte
	down meter
}

// NewAccount creates an account without limits. Accounts with the same ID
// share the number of tunnels, also if they are not the same object.
func NewAccount(id string, cfg AccountConfig) *Account {
	if cfg.Burst <= 0 {
		cfg.Burst = DefaultBurst
	}
	if cfg.MinPacket == 0 {
		cfg.MinPacket = DefaultMinPacket
	}
	a := &Account{id: id, start: time.Now(), minPacket: max(cfg.MinPacket, 1)}
	a.up.burst, a.down.burst = int64(cfg.Burst), int64(cfg.Burst)
	return a
}

// ID returns the account's ID.
func (a *Account) ID() string { return a.id }

// SetLimits changes the limits. They apply at once, except that tunnels above
// a lower number stay until they end.
func (a *Account) SetLimits(l Limits) {
	a.up.rate.Store(l.UpBPS)
	a.down.rate.Store(l.DownBPS)
	a.tunnels.Store(int64(l.Tunnels))
}

// Limits returns the limits.
func (a *Account) Limits() Limits {
	return Limits{
		UpBPS:   a.up.rate.Load(),
		DownBPS: a.down.rate.Load(),
		Tunnels: int(a.tunnels.Load()),
	}
}

// Usage is the traffic of an account since it was created.
type Usage struct {
	Up, Down DirectionUsage
	// RefusedTunnels is the number of handshakes refused because the
	// account had its number of tunnels. Clients repeat their handshakes.
	RefusedTunnels uint64
}

// DirectionUsage is the traffic in one direction. Bytes are actual sizes on
// the wire, as described at Account, without MinPacket.
type DirectionUsage struct {
	Packets, Bytes uint64
	// DroppedPackets and DroppedBytes exceeded the rate. They are not in
	// Packets and Bytes.
	DroppedPackets, DroppedBytes uint64
}

// Usage returns the account's traffic so far.
func (a *Account) Usage() Usage {
	return Usage{
		Up:             a.up.usage(),
		Down:           a.down.usage(),
		RefusedTunnels: a.refused.Load(),
	}
}

// take counts a packet of size bytes on the wire in a direction of the
// account. It reports whether the rate allows it.
func (a *Account) take(m *meter, now time.Time, size int) bool {
	if !m.take(int64(now.Sub(a.start)), uint64(max(size, a.minPacket))) {
		return false
	}
	m.packets.Add(1)
	m.bytes.Add(uint64(size))
	return true
}

// fits reports whether take would allow the packet, without counting it.
func (a *Account) fits(m *meter, now time.Time, size int) bool {
	_, _, ok := m.next(int64(now.Sub(a.start)), uint64(max(size, a.minPacket)))
	return ok
}

// meter is the rate limit of one direction: a token bucket in the form of
// the generic cell rate algorithm, whose only state is one number, so that
// it needs no lock.
type meter struct {
	// rate is in bit/s; zero means no limit.
	rate atomic.Uint64
	// burst is the bucket's size, in nanoseconds at the rate.
	burst int64
	// full is the time at which the bucket is full again, in nanoseconds
	// since the account's start: each packet moves it by the time that the
	// packet takes at the rate.
	full atomic.Int64

	packets, bytes               atomic.Uint64
	droppedPackets, droppedBytes atomic.Uint64
}

// next returns the bucket's state and its next one after size bytes at now,
// and false if the bucket does not hold them.
func (m *meter) next(now int64, size uint64) (old, next int64, ok bool) {
	old = m.full.Load()
	rate := m.rate.Load()
	if rate == 0 {
		return old, old, true
	}
	// The largest packets have less than 2^16 bytes: no overflow.
	cost := int64(size * 8 * uint64(time.Second) / rate)
	next = max(old, now) + cost
	// A packet larger than the bucket passes if the bucket is full, so that
	// low rates do not block large packets forever.
	return old, next, next-now <= max(m.burst, cost)
}

func (m *meter) take(now int64, size uint64) bool {
	for {
		old, next, ok := m.next(now, size)
		if !ok {
			return false
		}
		if old == next || m.full.CompareAndSwap(old, next) {
			return true
		}
	}
}

func (m *meter) drop(size int) {
	m.droppedPackets.Add(1)
	m.droppedBytes.Add(uint64(size))
}

func (m *meter) usage() DirectionUsage {
	return DirectionUsage{
		Packets:        m.packets.Load(),
		Bytes:          m.bytes.Load(),
		DroppedPackets: m.droppedPackets.Load(),
		DroppedBytes:   m.droppedBytes.Load(),
	}
}

// wireSize returns the size on the wire of a message to or from remote: with
// the outer UDP and IP headers.
func wireSize(remote netip.AddrPort, message int) int {
	if remote.Addr().Unmap().Is4() {
		return message + 20 + 8
	}
	return message + 40 + 8
}

// maxTunnels returns the number of tunnels that the account may have.
func (a *Account) maxTunnels() int {
	if n := a.tunnels.Load(); n > 0 {
		return int(n)
	}
	return math.MaxInt
}
