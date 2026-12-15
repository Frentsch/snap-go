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
	"encoding/binary"
	"net/netip"

	"github.com/scionproto/scion/pkg/private/serrors"
)

// Message types. They are the WireGuard message types; the type is a
// little-endian uint32.
const (
	typeHandshakeInit     = 1
	typeHandshakeResponse = 2
	typeCookieReply       = 3
	typeData              = 4
)

// Message sizes and offsets.
const (
	handshakeInitLen     = 148
	handshakeInitMAC1Off = 116
	handshakeInitMAC2Off = 132

	// The SNAP handshake response is the WireGuard response with a 20-byte
	// encrypted socket address in place of the empty encrypted payload:
	// type(4) sender(4) receiver(4) ephemeral(32) address(20+16) mac1(16)
	// mac2(16).
	handshakeResponseLen     = 112
	handshakeResponseMAC1Off = 80

	cookieReplyLen = 64

	dataHeaderLen = 16
	// dataNonceOff is the offset of the receiver index and the counter, the
	// last 12 bytes of the data header.
	dataNonceOff = 4
	aeadTagLen   = 16
)

func messageType(pkt []byte) uint32 {
	if len(pkt) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(pkt)
}

type handshakeResponse struct {
	senderIndex   uint32
	receiverIndex uint32
	ephemeral     Key
	encryptedAddr [20 + aeadTagLen]byte
}

func parseHandshakeResponse(pkt []byte) (handshakeResponse, bool) {
	if len(pkt) != handshakeResponseLen || messageType(pkt) != typeHandshakeResponse {
		return handshakeResponse{}, false
	}
	var r handshakeResponse
	r.senderIndex = binary.LittleEndian.Uint32(pkt[4:])
	r.receiverIndex = binary.LittleEndian.Uint32(pkt[8:])
	copy(r.ephemeral[:], pkt[12:44])
	copy(r.encryptedAddr[:], pkt[44:80])
	return r, true
}

type cookieReply struct {
	receiverIndex   uint32
	nonce           [24]byte
	encryptedCookie [16 + aeadTagLen]byte
}

func parseCookieReply(pkt []byte) (cookieReply, bool) {
	if len(pkt) != cookieReplyLen || messageType(pkt) != typeCookieReply {
		return cookieReply{}, false
	}
	var r cookieReply
	r.receiverIndex = binary.LittleEndian.Uint32(pkt[4:])
	copy(r.nonce[:], pkt[8:32])
	copy(r.encryptedCookie[:], pkt[32:64])
	return r, true
}

type dataHeader struct {
	receiverIndex uint32
	counter       uint64
}

func parseDataHeader(pkt []byte) (dataHeader, bool) {
	if len(pkt) < dataHeaderLen+aeadTagLen || messageType(pkt) != typeData {
		return dataHeader{}, false
	}
	return dataHeader{
		receiverIndex: binary.LittleEndian.Uint32(pkt[4:]),
		counter:       binary.LittleEndian.Uint64(pkt[8:]),
	}, true
}

func putDataHeader(pkt []byte, receiverIndex uint32, counter uint64) {
	binary.LittleEndian.PutUint32(pkt[0:], typeData)
	binary.LittleEndian.PutUint32(pkt[4:], receiverIndex)
	binary.LittleEndian.PutUint64(pkt[8:], counter)
}

// addrPort20 is the encoding of the socket address that the SNAP data plane
// assigns to a client in the handshake response: IP version (1 byte, 4 or 6),
// reserved (1 byte, 0), port (2 bytes, big-endian), IP (16 bytes). An IPv4
// address occupies the last 4 bytes of the IP field.
type addrPort20 [20]byte

func (a addrPort20) AddrPort() (netip.AddrPort, error) {
	if a[1] != 0 {
		return netip.AddrPort{}, serrors.New("reserved byte of the assigned address is not zero")
	}
	port := binary.BigEndian.Uint16(a[2:4])
	var ip netip.Addr
	switch a[0] {
	case 4:
		ip = netip.AddrFrom4([4]byte(a[16:20]))
	case 6:
		ip = netip.AddrFrom16([16]byte(a[4:20]))
	default:
		return netip.AddrPort{}, serrors.New("unknown IP version of the assigned address",
			"version", a[0])
	}
	return netip.AddrPortFrom(ip, port), nil
}

func encodeAddrPort20(ap netip.AddrPort) addrPort20 {
	var a addrPort20
	ip := ap.Addr()
	if ip.Is4() || ip.Is4In6() {
		a[0] = 4
		v4 := ip.Unmap().As4()
		copy(a[16:], v4[:])
	} else {
		a[0] = 6
		v6 := ip.As16()
		copy(a[4:], v6[:])
	}
	binary.BigEndian.PutUint16(a[2:4], ap.Port())
	return a
}
