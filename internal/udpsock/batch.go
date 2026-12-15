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
	"net/netip"
)

// MaxBatch is the largest number of datagrams that one call of ReadBatch or
// one system call of WriteBatch transfers.
const MaxBatch = 64

// Message is a datagram of a batch.
type Message struct {
	// Buf is the datagram to send, or the buffer to receive one.
	Buf []byte
	// N is the length of the received datagram. It is zero if the datagram
	// did not fit into Buf; what arrived of it is of no use.
	N int
	// Addr is the address that the datagram goes to or came from. An IPv4
	// address is in its 4-byte form.
	Addr netip.AddrPort
}

// Conn is a UDP socket that sends and receives datagrams in batches, on Linux
// with one system call per batch (recvmmsg, sendmmsg). Neither direction
// allocates memory. All methods of the net.UDPConn can be used as well.
type Conn struct {
	*net.UDPConn
	batchConn
}

// NewConn wraps conn.
func NewConn(conn *net.UDPConn) (*Conn, error) {
	c := &Conn{UDPConn: conn}
	if err := c.init(conn); err != nil {
		return nil, err
	}
	return c, nil
}

// ReadBatch waits until a datagram arrives and receives the datagrams that
// are there, at most len(ms) or MaxBatch. It returns their number. Only one
// goroutine at a time may call it.
func (c *Conn) ReadBatch(ms []Message) (int, error) {
	return c.readBatch(c.UDPConn, ms[:min(len(ms), MaxBatch)])
}

// WriteBatch sends the datagrams in order. A datagram that cannot be sent is
// skipped. WriteBatch returns the number of datagrams sent and the first
// error. It is safe for concurrent use.
func (c *Conn) WriteBatch(ms []Message) (int, error) {
	if len(ms) == 1 {
		if _, err := c.WriteToUDPAddrPort(ms[0].Buf, ms[0].Addr); err != nil {
			return 0, err
		}
		return 1, nil
	}
	return c.writeBatch(c.UDPConn, ms)
}

// writeEach sends the datagrams with a system call each.
func writeEach(conn *net.UDPConn, ms []Message) (sent int, firstErr error) {
	for i := range ms {
		if _, err := conn.WriteToUDPAddrPort(ms[i].Buf, ms[i].Addr); err == nil {
			sent++
		} else if firstErr == nil {
			firstErr = err
		}
	}
	return sent, firstErr
}
