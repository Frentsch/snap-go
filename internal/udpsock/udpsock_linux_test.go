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
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var loopback = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}

func TestReadBufferSize(t *testing.T) {
	assert.Equal(t, 1000, ReadBufferSize(1000))
	assert.Equal(t, DefaultReadBuffer, ReadBufferSize(0))
	assert.Equal(t, 0, ReadBufferSize(-1))
}

func TestSetReadBuffer(t *testing.T) {
	conn, err := net.ListenUDP("udp4", loopback)
	require.NoError(t, err)
	defer conn.Close()

	// A small size is granted to anyone.
	granted, err := SetReadBuffer(conn, 64<<10)
	require.NoError(t, err)
	assert.Equal(t, 64<<10, granted)

	// A large size is granted up to net.core.rmem_max without
	// CAP_NET_ADMIN, in full with it.
	granted, err = SetReadBuffer(conn, 64<<20)
	require.NoError(t, err)
	if b, err := os.ReadFile("/proc/sys/net/core/rmem_max"); err == nil {
		rmemMax, err := strconv.Atoi(strings.TrimSpace(string(b)))
		require.NoError(t, err)
		assert.GreaterOrEqual(t, granted, min(rmemMax, 64<<20))
	}
	assert.LessOrEqual(t, granted, 64<<20)
}

func TestListenReusePort(t *testing.T) {
	const n = 4
	conns, err := ListenReusePort("udp4", loopback, n)
	require.NoError(t, err)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	require.Len(t, conns, n)
	addr := conns[0].LocalAddr().(*net.UDPAddr)
	require.NotZero(t, addr.Port)
	for _, c := range conns[1:] {
		assert.Equal(t, addr.String(), c.LocalAddr().String())
	}

	// Each sender lands on one socket, and the senders spread across them.
	const senders = 32
	type arrival struct {
		socket int
		from   string
	}
	arrivals := make(chan arrival, 4*senders)
	for i, c := range conns {
		go func() {
			buf := make([]byte, 16)
			for {
				_, from, err := c.ReadFromUDP(buf)
				if err != nil {
					return
				}
				arrivals <- arrival{socket: i, from: from.String()}
			}
		}()
	}
	for range senders {
		s, err := net.DialUDP("udp4", nil, addr)
		require.NoError(t, err)
		defer s.Close()
		for range 3 {
			_, err := s.Write([]byte("x"))
			require.NoError(t, err)
		}
	}
	socketOf := map[string]int{}
	used := map[int]bool{}
	for range 3 * senders {
		select {
		case a := <-arrivals:
			if prev, ok := socketOf[a.from]; ok {
				assert.Equal(t, prev, a.socket, "sender %s moved", a.from)
			}
			socketOf[a.from] = a.socket
			used[a.socket] = true
		case <-time.After(2 * time.Second):
			t.Fatal("datagrams missing")
		}
	}
	assert.Greater(t, len(used), 1, "senders spread across the sockets")
}

func TestListenReusePortSharesOnlyWithItself(t *testing.T) {
	conns, err := ListenReusePort("udp4", loopback, 2)
	require.NoError(t, err)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	// A socket without SO_REUSEPORT cannot take the address.
	_, err = net.ListenUDP("udp4", conns[0].LocalAddr().(*net.UDPAddr))
	assert.Error(t, err)
}
