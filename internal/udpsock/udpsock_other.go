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

//go:build !linux

package udpsock

import (
	"errors"
	"net"
)

func setReadBuffer(conn *net.UDPConn, size int) (int, error) {
	if err := conn.SetReadBuffer(size); err != nil {
		return 0, err
	}
	return size, nil
}

func listenReusePort(network string, addr *net.UDPAddr, n int) ([]*net.UDPConn, error) {
	if n > 1 {
		// Other systems either do not spread datagrams across the sockets
		// (macOS) or need a different option (SO_REUSEPORT_LB on FreeBSD).
		return nil, errors.New("several sockets on one address are supported on Linux only")
	}
	conn, err := net.ListenUDP(network, addr)
	if err != nil {
		return nil, err
	}
	return []*net.UDPConn{conn}, nil
}
