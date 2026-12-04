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

package gateway

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/scionproto/scion/pkg/addr"
)

// SCION header constants. The gateway parses headers itself, so that it
// handles the Hummingbird path type without depending on the Hummingbird
// fork of scionproto.
const (
	commonHdrLen = 12
	// Path types.
	PathTypeEmpty       = 0
	PathTypeSCION       = 1
	PathTypeHummingbird = 5
	// Next header values.
	protoUDP  = 17
	protoHBH  = 200
	protoE2E  = 201
	protoSCMP = 202
	// SCMP informational types.
	scmpEchoRequest       = 128
	scmpEchoReply         = 129
	scmpTracerouteRequest = 130
	scmpTracerouteReply   = 131
	// Path layouts.
	infoLen            = 8
	scionMetaLen       = 4
	scionHopLen        = 12
	hummingbirdMetaLen = 12
	hummingbirdLine    = 4
	hummingbirdHopMin  = 12 // a hop field without flyover
	// pathTypeOffset is the offset of the path type in the common header,
	// for SCMP parameter problems.
	pathTypeOffset = 8
)

// packet is the part of a SCION packet that the gateway looks at.
type packet struct {
	pathType uint8
	dstIA    addr.IA
	srcIA    addr.IA
	// dstHost and srcHost are invalid if the address is not an IP address.
	dstHost netip.Addr
	srcHost netip.Addr
	// srcHostOffset is the offset of the source host address.
	srcHostOffset int
	// egress is the egress interface of the current hop field, for a
	// standard or Hummingbird path.
	egress uint16
	// l4Proto is the protocol after the extension headers; l4 is the rest of
	// the packet from there, and l4Offset its offset.
	l4Proto  uint8
	l4       []byte
	l4Offset int
}

// errMalformed marks a packet that cannot be parsed.
var errMalformed = errors.New("malformed SCION packet")

func malformed(msg string, args ...any) error {
	return fmt.Errorf("%w: %s", errMalformed, fmt.Sprintf(msg, args...))
}

// parse parses the common and address headers, the location of the current
// hop field, and the extension headers of a SCION packet.
func parse(b []byte) (packet, error) {
	var p packet
	if len(b) < commonHdrLen {
		return p, malformed("%d bytes", len(b))
	}
	if v := b[0] >> 4; v != 0 {
		return p, malformed("version %d", v)
	}
	nextHdr := b[4]
	hdrLen := int(b[5]) * 4
	payloadLen := int(binary.BigEndian.Uint16(b[6:8]))
	p.pathType = b[8]
	dt, dl := (b[9]>>6)&0x3, (b[9]>>4)&0x3
	st, sl := (b[9]>>2)&0x3, b[9]&0x3
	if hdrLen < commonHdrLen || hdrLen > len(b) {
		return p, malformed("header length %d of %d bytes", hdrLen, len(b))
	}
	if hdrLen+payloadLen != len(b) {
		return p, malformed("length %d, header says %d", len(b), hdrLen+payloadLen)
	}
	dstLen, srcLen := 4*(int(dl)+1), 4*(int(sl)+1)
	addrEnd := commonHdrLen + 16 + dstLen + srcLen
	if addrEnd > hdrLen {
		return p, malformed("address header beyond the header length")
	}
	p.dstIA = addr.IA(binary.BigEndian.Uint64(b[12:20]))
	p.srcIA = addr.IA(binary.BigEndian.Uint64(b[20:28]))
	p.dstHost = hostIP(dt, b[28:28+dstLen])
	p.srcHostOffset = 28 + dstLen
	p.srcHost = hostIP(st, b[p.srcHostOffset:addrEnd])

	path := b[addrEnd:hdrLen]
	var err error
	switch p.pathType {
	case PathTypeEmpty:
		if len(path) != 0 {
			return p, malformed("empty path with %d bytes", len(path))
		}
	case PathTypeSCION:
		p.egress, err = scionEgress(path)
	case PathTypeHummingbird:
		p.egress, err = hummingbirdEgress(path)
	}
	if err != nil {
		return p, err
	}

	off := hdrLen
	for nextHdr == protoHBH || nextHdr == protoE2E {
		if off+2 > len(b) {
			return p, malformed("truncated extension header")
		}
		nextHdr, off = b[off], off+(int(b[off+1])+1)*4
		if off > len(b) {
			return p, malformed("truncated extension header")
		}
	}
	p.l4Proto, p.l4, p.l4Offset = nextHdr, b[off:], off
	return p, nil
}

// hostIP returns the IP address of a host address of type 0 (IP) and
// length 4 or 16, and the invalid address otherwise.
func hostIP(typ uint8, b []byte) netip.Addr {
	if typ != 0 {
		return netip.Addr{}
	}
	ip, _ := netip.AddrFromSlice(b)
	return ip
}

// segLens returns the number of info fields and the total of the segment
// lengths, and checks that no segment follows an empty one.
func segLens(lens [3]int) (numINF, total int, err error) {
	for i := 2; i >= 0; i-- {
		if lens[i] == 0 && numINF > 0 {
			return 0, 0, malformed("segment %d is empty but a later one is not", i)
		}
		if lens[i] > 0 && numINF == 0 {
			numINF = i + 1
		}
		total += lens[i]
	}
	if numINF == 0 {
		return 0, 0, malformed("path without segments")
	}
	return numINF, total, nil
}

// egressOf returns the egress interface of the hop field at hop, traversed in
// the direction given by the info field at inf.
func egressOf(path []byte, inf, hop int) (uint16, error) {
	if inf+infoLen > len(path) || hop+hummingbirdHopMin > len(path) {
		return 0, malformed("path too short")
	}
	consDir := path[inf]&0x1 == 1
	if consDir {
		return binary.BigEndian.Uint16(path[hop+4 : hop+6]), nil
	}
	return binary.BigEndian.Uint16(path[hop+2 : hop+4]), nil
}

// scionEgress returns the egress interface of the current hop of a standard
// SCION path.
func scionEgress(path []byte) (uint16, error) {
	if len(path) < scionMetaLen {
		return 0, malformed("path too short")
	}
	meta := binary.BigEndian.Uint32(path)
	currINF, currHF := int(meta>>30), int(meta>>24)&0x3F
	numINF, numHF, err := segLens([3]int{
		int(meta>>12) & 0x3F, int(meta>>6) & 0x3F, int(meta) & 0x3F,
	})
	if err != nil {
		return 0, err
	}
	if currINF >= numINF || currHF >= numHF {
		return 0, malformed("current hop beyond the path")
	}
	if len(path) != scionMetaLen+numINF*infoLen+numHF*scionHopLen {
		return 0, malformed("path length %d does not match its segments", len(path))
	}
	return egressOf(path, scionMetaLen+currINF*infoLen,
		scionMetaLen+numINF*infoLen+currHF*scionHopLen)
}

// hummingbirdEgress returns the egress interface of the current hop of a
// Hummingbird path. Its segment lengths and current hop count 4-byte lines,
// because a hop field with a flyover is longer.
func hummingbirdEgress(path []byte) (uint16, error) {
	if len(path) < hummingbirdMetaLen {
		return 0, malformed("path too short")
	}
	meta := binary.BigEndian.Uint32(path)
	currINF, currHF := int(meta>>30), int(meta>>22)&0xFF
	numINF, numLines, err := segLens([3]int{
		int(meta>>14) & 0x7F, int(meta>>7) & 0x7F, int(meta) & 0x7F,
	})
	if err != nil {
		return 0, err
	}
	if currINF >= numINF || currHF >= numLines {
		return 0, malformed("current hop beyond the path")
	}
	if len(path) != hummingbirdMetaLen+numINF*infoLen+numLines*hummingbirdLine {
		return 0, malformed("path length %d does not match its segments", len(path))
	}
	return egressOf(path, hummingbirdMetaLen+currINF*infoLen,
		hummingbirdMetaLen+numINF*infoLen+currHF*hummingbirdLine)
}
