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
	"crypto/subtle"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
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
	if len(pkt) != handshakeInitLen {
		return
	}
	mac1Key := hashOf(labelMAC1, r.id.Public[:])
	mac1 := mac16(mac1Key[:], pkt[:handshakeInitMAC1Off])
	if subtle.ConstantTimeCompare(mac1[:], pkt[handshakeInitMAC1Off:handshakeInitMAC2Off]) != 1 {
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
		mac2 := mac16(cookie, pkt[:handshakeInitMAC2Off])
		if subtle.ConstantTimeCompare(mac2[:], pkt[handshakeInitMAC2Off:]) != 1 {
			r.sendCookieReply(senderIndex, cookie, mac1, from)
			return
		}
	}

	var ei Key
	copy(ei[:], pkt[8:40])
	ck := initialChainKey
	h := mixHash(initialHash, r.id.Public[:])
	h = mixHash(h, ei[:])
	ck = kdf1(ck, ei[:])
	es, err := dh(r.id.Private, ei)
	if err != nil {
		return
	}
	ck, key := kdf2(ck, es[:])
	staticPlain, err := open(key, 0, nil, pkt[40:88], h[:])
	if err != nil {
		return
	}
	h = mixHash(h, pkt[40:88])
	var clientStatic Key
	copy(clientStatic[:], staticPlain)
	ss, err := dh(r.id.Private, clientStatic)
	if err != nil {
		return
	}
	ck, key = kdf2(ck, ss[:])
	if _, err := open(key, 0, nil, pkt[88:116], h[:]); err != nil {
		return
	}
	h = mixHash(h, pkt[88:116])

	var er Key
	if _, err := rand.Read(er[:]); err != nil {
		return
	}
	erPub, err := curve25519.X25519(er[:], curve25519.Basepoint)
	if err != nil {
		return
	}
	h = mixHash(h, erPub)
	ck = kdf1(ck, erPub)
	var eiKey Key
	copy(eiKey[:], ei[:])
	ee, err := dh(er, eiKey)
	if err != nil {
		return
	}
	ck = kdf1(ck, ee[:])
	se, err := dh(er, clientStatic)
	if err != nil {
		return
	}
	ck = kdf1(ck, se[:])
	ck, tau, key := kdf3(ck, make([]byte, KeySize))
	h = mixHash(h, tau[:])

	r.mu.Lock()
	r.handshakes++
	assigned := from
	if r.assign != nil {
		assigned = r.assign(r.handshakes, from)
	}
	r.mu.Unlock()
	addr := encodeAddrPort20(assigned)
	encAddr := seal(key, 0, nil, addr[:], h[:])

	var idx [4]byte
	_, _ = rand.Read(idx[:])
	localIndex := binary.LittleEndian.Uint32(idx[:])

	resp := make([]byte, handshakeResponseLen)
	binary.LittleEndian.PutUint32(resp[0:], typeHandshakeResponse)
	binary.LittleEndian.PutUint32(resp[4:], localIndex)
	binary.LittleEndian.PutUint32(resp[8:], senderIndex)
	copy(resp[12:], erPub)
	copy(resp[44:], encAddr)
	respMAC1Key := hashOf(labelMAC1, clientStatic[:])
	respMAC1 := mac16(respMAC1Key[:], resp[:handshakeResponseMAC1Off])
	copy(resp[handshakeResponseMAC1Off:], respMAC1[:])

	initSend, respSend := kdf2(ck, nil)
	s := newSession(localIndex, senderIndex, sessionKeys{send: respSend, recv: initSend}, nowFunc())
	r.mu.Lock()
	r.sessions[localIndex] = s
	r.mu.Unlock()
	_, _ = r.conn.WriteToUDPAddrPort(resp, from)
}

func (r *testResponder) sendCookieReply(
	receiverIndex uint32,
	cookie []byte,
	mac1 [16]byte,
	to netip.AddrPort,
) {
	key := hashOf(labelCookie, r.id.Public[:])
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return
	}
	pkt := make([]byte, 32, cookieReplyLen)
	binary.LittleEndian.PutUint32(pkt[0:], typeCookieReply)
	binary.LittleEndian.PutUint32(pkt[4:], receiverIndex)
	_, _ = rand.Read(pkt[8:32])
	pkt = aead.Seal(pkt, pkt[8:32], cookie, mac1[:])
	_, _ = r.conn.WriteToUDPAddrPort(pkt, to)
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
