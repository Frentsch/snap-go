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

// Package udpsock has the UDP sockets of the SNAP data path: datagrams in
// batches, receive buffers larger than the kernel's default, and several
// sockets on one address (SO_REUSEPORT), each read by a goroutine of its
// own.
package udpsock

import (
	"net"
)

// DefaultReadBuffer is the receive buffer that the SNAP sockets ask for
// unless configured otherwise: 4 MiB, about 3 ms at 10 Gbit/s. Linux grants
// at most net.core.rmem_max (often 208 KiB) to unprivileged processes; with
// CAP_NET_ADMIN, the size is granted in full.
const DefaultReadBuffer = 4 << 20

// ReadBufferSize returns the receive buffer to ask for: configured if it is
// positive, DefaultReadBuffer if it is zero, and zero (keep the kernel's
// default) if it is negative.
func ReadBufferSize(configured int) int {
	switch {
	case configured > 0:
		return configured
	case configured == 0:
		return DefaultReadBuffer
	default:
		return 0
	}
}

// SetReadBuffer asks for a receive buffer of size bytes on conn and returns
// the size that the kernel granted, which can be smaller. On Linux, it uses
// SO_RCVBUFFORCE if the process may, so that net.core.rmem_max does not
// apply. Where the granted size cannot be read, it returns size.
func SetReadBuffer(conn *net.UDPConn, size int) (int, error) {
	return setReadBuffer(conn, size)
}

// ListenReusePort opens n UDP sockets bound to addr. With n > 1, the sockets
// share the address with SO_REUSEPORT, and the kernel spreads the arriving
// datagrams across them by their source and destination address and port:
// the datagrams of one peer always arrive on the same socket. Only the
// sockets of the same user can share the address. If addr has port zero,
// all sockets get the port that the first one is given. n > 1 is supported
// on Linux only.
func ListenReusePort(network string, addr *net.UDPAddr, n int) ([]*net.UDPConn, error) {
	return listenReusePort(network, addr, max(n, 1))
}
