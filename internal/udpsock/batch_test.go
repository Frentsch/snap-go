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

package udpsock

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func listenBatch(t *testing.T, network string, addr *net.UDPAddr) *Conn {
	t.Helper()
	conn, err := net.ListenUDP(network, addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	c, err := NewConn(conn)
	require.NoError(t, err)
	return c
}

func localPort(c *Conn) uint16 { return uint16(c.LocalAddr().(*net.UDPAddr).Port) }

func messages(n, size int) []Message {
	ms := make([]Message, n)
	for i := range ms {
		ms[i].Buf = make([]byte, size)
	}
	return ms
}

// readAll reads batches until n datagrams have arrived.
func readAll(t *testing.T, c *Conn, n int) (pkts []string, from []netip.AddrPort) {
	t.Helper()
	require.NoError(t, c.SetReadDeadline(time.Now().Add(2*time.Second)))
	ms := messages(MaxBatch, 100)
	for len(pkts) < n {
		got, err := c.ReadBatch(ms)
		require.NoError(t, err)
		for _, m := range ms[:got] {
			pkts = append(pkts, string(m.Buf[:m.N]))
			from = append(from, m.Addr)
		}
	}
	return pkts, from
}

func TestBatch(t *testing.T) {
	v4 := netip.MustParseAddr("127.0.0.1")
	v6 := netip.MustParseAddr("::1")
	for name, tc := range map[string]struct {
		network string
		listen  net.IP
		to      netip.Addr
	}{
		"IPv4":                {"udp4", net.IPv4(127, 0, 0, 1), v4},
		"IPv6":                {"udp6", net.IPv6loopback, v6},
		"IPv4 on dual-stack":  {"udp", net.IPv6unspecified, v4},
		"IPv6 on dual-stack":  {"udp", net.IPv6unspecified, v6},
		"IPv4-mapped address": {"udp4", net.IPv4(127, 0, 0, 1), netip.AddrFrom16(v4.As16())},
	} {
		t.Run(name, func(t *testing.T) {
			if probe, err := net.ListenUDP(tc.network, &net.UDPAddr{IP: tc.listen}); err != nil {
				t.Skip("not supported here: ", err)
			} else {
				_ = probe.Close()
			}
			a := listenBatch(t, tc.network, &net.UDPAddr{IP: tc.listen})
			b := listenBatch(t, tc.network, &net.UDPAddr{IP: tc.listen})

			// More than one system call's worth, in order.
			const n = MaxBatch + 10
			var out []Message
			var want []string
			for i := range n {
				want = append(want, fmt.Sprintf("datagram %d", i))
				out = append(out, Message{Buf: []byte(want[i]),
					Addr: netip.AddrPortFrom(tc.to, localPort(b))})
			}
			sent, err := a.WriteBatch(out)
			require.NoError(t, err)
			assert.Equal(t, n, sent)
			got, from := readAll(t, b, n)
			assert.Equal(t, want, got)
			for _, f := range from {
				assert.Equal(t, netip.AddrPortFrom(tc.to.Unmap(), localPort(a)), f)
			}
		})
	}
}

func TestBatchSkipsWhatCannotBeSent(t *testing.T) {
	a := listenBatch(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	b := listenBatch(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), localPort(b))
	tooBig := make([]byte, 65535) // larger than an IPv4 packet
	sent, err := a.WriteBatch([]Message{
		{Buf: tooBig, Addr: to}, {Buf: []byte("1"), Addr: to}, {Buf: tooBig, Addr: to},
		{Buf: []byte("2"), Addr: to}, {Buf: tooBig, Addr: to},
	})
	assert.Error(t, err)
	assert.Equal(t, 2, sent)
	got, _ := readAll(t, b, 2)
	assert.Equal(t, []string{"1", "2"}, got)

	// An IPv6 address on an IPv4 socket.
	sent, err = a.WriteBatch([]Message{
		{Buf: []byte("3"), Addr: netip.MustParseAddrPort("[::1]:1")}, {Buf: []byte("4"), Addr: to},
	})
	assert.Error(t, err)
	assert.Equal(t, 1, sent)
}

func TestReadBatchTruncated(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("truncation is reported on Linux only")
	}
	a := listenBatch(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	_, err := a.WriteToUDP(make([]byte, 11), a.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	_, err = a.WriteToUDP(make([]byte, 10), a.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	require.NoError(t, a.SetReadDeadline(time.Now().Add(2*time.Second)))
	ms := messages(4, 10)
	n, err := a.ReadBatch(ms)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	assert.Equal(t, 0, ms[0].N)
	assert.Equal(t, 10, ms[1].N)
}

func TestReadBatchClosed(t *testing.T) {
	a := listenBatch(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	done := make(chan error, 1)
	go func() {
		_, err := a.ReadBatch(messages(4, 10))
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, a.Close())
	select {
	case err := <-done:
		assert.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(2 * time.Second):
		t.Fatal("ReadBatch did not return")
	}
	_, err := a.WriteBatch(make([]Message, 2))
	assert.Error(t, err)
}

func TestBatchDoesNotAllocate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("batches are used on Linux only")
	}
	a := listenBatch(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), localPort(a))
	out, in := messages(8, 100), messages(8, 100)
	for i := range out {
		out[i].Addr = to
	}
	assert.Less(t, testing.AllocsPerRun(200, func() {
		if _, err := a.WriteBatch(out); err != nil {
			t.Fatal(err)
		}
		for n := 0; n < len(out); {
			got, err := a.ReadBatch(in)
			if err != nil {
				t.Fatal(err)
			}
			n += got
		}
	}), 1.0)
}
