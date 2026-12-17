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
	"context"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func setReadBuffer(conn *net.UDPConn, size int) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var granted int
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		// SO_RCVBUFFORCE needs CAP_NET_ADMIN; without it, SO_RCVBUF caps
		// the size at net.core.rmem_max.
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, size) != nil {
			if sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF,
				size); sockErr != nil {
				return
			}
		}
		var got int
		if got, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET,
			unix.SO_RCVBUF); sockErr != nil {
			return
		}
		// Linux doubles the requested size for its bookkeeping and reports
		// the doubled value.
		granted = got / 2
	})
	if err != nil {
		return 0, err
	}
	if sockErr != nil {
		return 0, fmt.Errorf("setting the receive buffer: %w", sockErr)
	}
	return granted, nil
}

func listenReusePort(network string, addr *net.UDPAddr, n int) ([]*net.UDPConn, error) {
	if n == 1 {
		conn, err := net.ListenUDP(network, addr)
		if err != nil {
			return nil, err
		}
		return []*net.UDPConn{conn}, nil
	}
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			})
			if err != nil {
				return err
			}
			if sockErr != nil {
				return fmt.Errorf("setting SO_REUSEPORT: %w", sockErr)
			}
			return nil
		},
	}
	var bind net.UDPAddr
	if addr != nil {
		bind = *addr
	}
	conns := make([]*net.UDPConn, 0, n)
	closeAll := func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}
	for range n {
		pc, err := lc.ListenPacket(context.Background(), network, bind.String())
		if err != nil {
			closeAll()
			return nil, err
		}
		conn := pc.(*net.UDPConn)
		conns = append(conns, conn)
		// The other sockets take the port that the first one got.
		bind.Port = conn.LocalAddr().(*net.UDPAddr).Port
	}
	return conns, nil
}
