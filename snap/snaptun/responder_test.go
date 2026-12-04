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
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// testResponder is a minimal SNAP data plane for tests: the WireGuard
// responder with the SNAP address payload. It is written from the protocol
// description; the interoperability tests against the Rust data plane check
// that both sides agree with the real implementation.
type testResponder struct {
	id   Identity
	conn *net.UDPConn

	mu sync.Mutex
	// assign returns the address to assign; nil assigns the observed one.
	assign func(n int, observed netip.AddrPort) netip.AddrPort
	// requireCookie makes the responder answer initiations without a valid
	// mac2 with a cookie reply.
	requireCookie bool
	// dropInits is the number of initiations to drop before answering.
	dropInits int
	// echo makes the responder send every non-empty data message back.
	echo bool

	cookieSecret [16]byte
	sessions     map[uint32]*session
	inits        int
	handshakes   int
	keepalives   int
	received     [][]byte
}

// newTestResponder starts a responder. The options configure it before it
// serves.
func newTestResponder(t *testing.T, opts ...func(*testResponder)) *testResponder {
	id, err := NewIdentity()
	require.NoError(t, err)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	r := &testResponder{id: id, conn: conn, sessions: map[uint32]*session{}, echo: true}
	_, err = rand.Read(r.cookieSecret[:])
	require.NoError(t, err)
	for _, opt := range opts {
		opt(r)
	}
	go r.serve()
	t.Cleanup(func() { _ = conn.Close() })
	return r
}

func (r *testResponder) addr() netip.AddrPort {
	return r.conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (r *testResponder) stats() (inits, handshakes, keepalives int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inits, r.handshakes, r.keepalives
}

func (r *testResponder) serve() {
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := r.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		switch messageType(pkt) {
		case typeHandshakeInit:
			r.handleInit(pkt, from)
		case typeData:
			r.handleData(pkt, from)
		}
	}
}

func (r *testResponder) cookieFor(from netip.AddrPort) []byte {
	b, _ := from.MarshalBinary()
	c := mac16(r.cookieSecret[:], b)
	return c[:]
}

func (r *testResponder) handleInit(pkt []byte, from netip.AddrPort) {
	mac1, ok := verifyInitMAC1(pkt, r.id.Public)
	if !ok {
		return
	}

	r.mu.Lock()
	r.inits++
	if r.dropInits > 0 {
		r.dropInits--
		r.mu.Unlock()
		return
	}
	requireCookie := r.requireCookie
	r.mu.Unlock()

	senderIndex := binary.LittleEndian.Uint32(pkt[4:])
	if requireCookie {
		cookie := r.cookieFor(from)
		if !verifyMAC2(pkt, cookie) {
			reply := cookieReplyPacket(senderIndex, cookie, mac1, r.id.Public)
			_, _ = r.conn.WriteToUDPAddrPort(reply, from)
			return
		}
	}

	init, err := consumeInitiation(r.id, pkt)
	if err != nil {
		return
	}
	r.mu.Lock()
	r.handshakes++
	assigned := from
	if r.assign != nil {
		assigned = r.assign(r.handshakes, from)
	}
	r.mu.Unlock()

	var idx [4]byte
	_, _ = rand.Read(idx[:])
	localIndex := binary.LittleEndian.Uint32(idx[:])
	resp, keys, err := init.respond(localIndex, Key{}, encodeAddrPort20(assigned))
	if err != nil {
		return
	}
	s := newSession(localIndex, init.senderIndex, keys, nowFunc())
	r.mu.Lock()
	r.sessions[localIndex] = s
	r.mu.Unlock()
	_, _ = r.conn.WriteToUDPAddrPort(resp, from)
}

func (r *testResponder) handleData(pkt []byte, from netip.AddrPort) {
	hdr, ok := parseDataHeader(pkt)
	if !ok {
		return
	}
	r.mu.Lock()
	s := r.sessions[hdr.receiverIndex]
	echo := r.echo
	r.mu.Unlock()
	if s == nil {
		return
	}
	plain, err := s.open(pkt, hdr)
	if err != nil {
		return
	}
	r.mu.Lock()
	if len(plain) == 0 {
		r.keepalives++
	} else {
		r.received = append(r.received, plain)
	}
	r.mu.Unlock()
	if len(plain) == 0 || !echo {
		return
	}
	if out, err := s.seal(plain); err == nil {
		_, _ = r.conn.WriteToUDPAddrPort(out, from)
	}
}
