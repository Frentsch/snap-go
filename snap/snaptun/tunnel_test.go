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
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var nowFunc = time.Now

func listenLocal(t *testing.T) *net.UDPConn {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	return conn
}

func dialTest(t *testing.T, r *testResponder, timers Timers) (*Tunnel, error) {
	id, err := NewIdentity()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := Dial(ctx, listenLocal(t), Config{
		Identity:  id,
		ServerKey: r.id.Public,
		DataPlane: r.addr(),
		Timers:    timers,
	})
	if tun != nil {
		t.Cleanup(func() { _ = tun.Close() })
	}
	return tun, err
}

func roundTrip(t *testing.T, tun *Tunnel, payload string) {
	t.Helper()
	require.NoError(t, tun.WritePacket([]byte(payload)))
	tun.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1500)
	n, err := tun.ReadPacket(buf)
	require.NoError(t, err)
	assert.Equal(t, payload, string(buf[:n]))
}

func TestHandshakeAndEcho(t *testing.T) {
	r := newTestResponder(t)
	tun, err := dialTest(t, r, Timers{})
	require.NoError(t, err)

	// The data plane assigns the address it observes.
	assert.Equal(t, tun.Conn().LocalAddr().(*net.UDPAddr).AddrPort(), tun.LocalAddr())

	roundTrip(t, tun, "first SCION packet")
	roundTrip(t, tun, "second SCION packet")

	// The client confirms the session with a keepalive after the handshake.
	_, handshakes, keepalives := r.stats()
	assert.Equal(t, 1, handshakes)
	assert.GreaterOrEqual(t, keepalives, 1)
}

func TestWrongServerKey(t *testing.T) {
	r := newTestResponder(t)
	other, err := NewIdentity()
	require.NoError(t, err)
	id, err := NewIdentity()
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err = Dial(ctx, listenLocal(t), Config{
		Identity:  id,
		ServerKey: other.Public,
		DataPlane: r.addr(),
	})
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	inits, _, _ := r.stats()
	assert.Zero(t, inits, "the responder must reject the initiation by mac1")
}

func TestRetransmit(t *testing.T) {
	r := newTestResponder(t, func(r *testResponder) { r.dropInits = 2 })
	tun, err := dialTest(t, r, Timers{RekeyTimeout: 50 * time.Millisecond})
	require.NoError(t, err)
	roundTrip(t, tun, "after retransmissions")
	inits, handshakes, _ := r.stats()
	assert.Equal(t, 3, inits)
	assert.Equal(t, 1, handshakes)
}

func TestCookieReply(t *testing.T) {
	r := newTestResponder(t, func(r *testResponder) { r.requireCookie = true })
	tun, err := dialTest(t, r, Timers{})
	require.NoError(t, err)
	roundTrip(t, tun, "with cookie")
	inits, handshakes, _ := r.stats()
	assert.Equal(t, 2, inits)
	assert.Equal(t, 1, handshakes)
}

func TestRekey(t *testing.T) {
	r := newTestResponder(t)
	tun, err := dialTest(t, r, Timers{
		RekeyAfter:   100 * time.Millisecond,
		RejectAfter:  1 * time.Second,
		RekeyTimeout: 50 * time.Millisecond,
	})
	require.NoError(t, err)
	assigned := tun.LocalAddr()

	require.Eventually(t, func() bool {
		_, handshakes, _ := r.stats()
		return handshakes >= 3
	}, 2*time.Second, 10*time.Millisecond)
	roundTrip(t, tun, "after rekey")
	assert.Equal(t, assigned, tun.LocalAddr())
	assert.NoError(t, tun.Err())
}

func TestAddressChanged(t *testing.T) {
	r := newTestResponder(t, func(r *testResponder) {
		r.assign = func(n int, observed netip.AddrPort) netip.AddrPort {
			if n == 1 {
				return observed
			}
			return netip.MustParseAddrPort("192.0.2.1:4242")
		}
	})
	tun, err := dialTest(t, r, Timers{
		RekeyAfter:   100 * time.Millisecond,
		RekeyTimeout: 50 * time.Millisecond,
	})
	require.NoError(t, err)
	select {
	case <-tun.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel did not close after the address changed")
	}
	assert.ErrorIs(t, tun.Err(), ErrAddressChanged)
	assert.ErrorIs(t, tun.WritePacket([]byte("x")), ErrAddressChanged)
}

func TestKeepalive(t *testing.T) {
	r := newTestResponder(t)
	_, err := dialTest(t, r, Timers{Keepalive: 50 * time.Millisecond})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		_, _, keepalives := r.stats()
		return keepalives >= 4
	}, 2*time.Second, 10*time.Millisecond)
}

func TestReadDeadline(t *testing.T) {
	r := newTestResponder(t, func(r *testResponder) { r.echo = false })
	tun, err := dialTest(t, r, Timers{})
	require.NoError(t, err)

	tun.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, err = tun.ReadPacket(make([]byte, 10))
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
	var ne net.Error
	require.True(t, errors.As(err, &ne))
	assert.True(t, ne.Timeout())

	// Moving the deadline wakes a blocked reader.
	tun.SetReadDeadline(time.Time{})
	done := make(chan error, 1)
	go func() {
		_, err := tun.ReadPacket(make([]byte, 10))
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	tun.SetReadDeadline(time.Now())
	select {
	case err := <-done:
		assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(time.Second):
		t.Fatal("reader was not woken")
	}

	require.NoError(t, tun.Close())
	_, err = tun.ReadPacket(make([]byte, 10))
	assert.ErrorIs(t, err, net.ErrClosed)
}

func TestHandshakeTimeout(t *testing.T) {
	r := newTestResponder(t, func(r *testResponder) { r.dropInits = 1000 })
	_, err := dialTest(t, r, Timers{
		RekeyTimeout:     20 * time.Millisecond,
		RekeyAttemptTime: 200 * time.Millisecond,
	})
	assert.ErrorIs(t, err, ErrHandshakeTimeout)
}

func TestAddrPort20(t *testing.T) {
	for _, s := range []string{"192.0.2.1:31000", "[2001:db8::1]:443"} {
		ap := netip.MustParseAddrPort(s)
		got, err := encodeAddrPort20(ap).AddrPort()
		require.NoError(t, err)
		assert.Equal(t, ap, got)
	}
	enc := encodeAddrPort20(netip.MustParseAddrPort("192.0.2.1:31000"))
	assert.Equal(t, byte(4), enc[0])
	assert.Equal(t, []byte{0x79, 0x18}, enc[2:4])
	assert.Equal(t, []byte{192, 0, 2, 1}, enc[16:20])

	bad := enc
	bad[1] = 1
	_, err := bad.AddrPort()
	assert.Error(t, err)
	bad = enc
	bad[0] = 5
	_, err = bad.AddrPort()
	assert.Error(t, err)
}

func TestReplayWindow(t *testing.T) {
	var w replayWindow
	assert.True(t, w.accept(0))
	assert.False(t, w.accept(0), "replay")
	assert.True(t, w.accept(5))
	assert.True(t, w.accept(3), "out of order inside the window")
	assert.False(t, w.accept(3))

	assert.True(t, w.accept(replayWindowSize+100))
	assert.False(t, w.check(5), "too old")
	assert.True(t, w.check(replayWindowSize+99))
	assert.True(t, w.accept(101), "oldest counter inside the window")
	assert.False(t, w.check(100))

	// A big jump clears the whole bitmap.
	assert.True(t, w.accept(10*ringBits))
	assert.True(t, w.check(10*ringBits-1))
	assert.False(t, w.check(10*ringBits))
	assert.False(t, w.check(rejectAfterMessages))
}

func TestMTU(t *testing.T) {
	assert.Equal(t, uint16(1440), MTU(0))
	assert.Equal(t, uint16(1220), MTU(1280))

	r := newTestResponder(t)
	tun, err := dialTest(t, r, Timers{})
	require.NoError(t, err)
	require.Equal(t, uint16(1440), tun.MTU(), "a 1500-byte link by default")

	// A packet of exactly the MTU goes through; one byte more is refused
	// before it is sent.
	roundTrip(t, tun, strings.Repeat("x", int(tun.MTU())))
	r.mu.Lock()
	sent := len(r.received)
	r.mu.Unlock()
	err = tun.WritePacket(make([]byte, tun.MTU()+1))
	assert.ErrorIs(t, err, ErrPacketTooBig)
	time.Sleep(50 * time.Millisecond)
	r.mu.Lock()
	assert.Equal(t, sent, len(r.received), "the oversized packet is not sent")
	r.mu.Unlock()
}

func TestLinkMTU(t *testing.T) {
	r := newTestResponder(t)
	id, err := NewIdentity()
	require.NoError(t, err)
	cfg := Config{Identity: id, ServerKey: r.id.Public, DataPlane: r.addr(), LinkMTU: 1280}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, err := Dial(ctx, listenLocal(t), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tun.Close() })
	assert.Equal(t, uint16(1220), tun.MTU())
	assert.ErrorIs(t, tun.WritePacket(make([]byte, 1221)), ErrPacketTooBig)

	cfg.LinkMTU = 500
	_, err = Dial(ctx, listenLocal(t), cfg)
	assert.Error(t, err, "link MTU below IPv4's minimum")
}
