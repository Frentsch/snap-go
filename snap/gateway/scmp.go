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
	"errors"
	"net/netip"

	"github.com/gopacket/gopacket"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/pkg/slayers/path/empty"
)

// reject answers a packet that the policy rejected with an SCMP parameter
// problem through the client's tunnel, as the Rust data plane does. A
// malformed packet is answered with code "invalid common header".
func (g *Gateway) reject(t *tunnel, pkt []byte, err error) {
	code, pointer := uint8(codeInvalidCommonHeader), 0
	var pe *policyError
	if errors.As(err, &pe) {
		code, pointer = pe.code, pe.pointer
	}
	reply, err := parameterProblem(g.cfg.IA, g.cfg.IP, t.peer.Assigned.Addr(), pkt,
		code, pointer)
	if err != nil {
		g.log.Debug("Creating SCMP parameter problem", "err", err)
		return
	}
	if w := g.writer.Load(); w != nil {
		_ = (*w).WritePacket(t.peer.Remote, reply)
	}
}

// parameterProblem returns an SCMP parameter problem from the SNAP at src to
// the client at dst, both in ia, quoting as much of the offending packet as
// fits into an SCMP error.
func parameterProblem(ia addr.IA, src, dst netip.Addr, pkt []byte, code uint8,
	pointer int) ([]byte, error) {

	scn := &slayers.SCION{
		Version:  0,
		NextHdr:  slayers.L4SCMP,
		PathType: empty.PathType,
		Path:     empty.Path{},
		DstIA:    ia,
		SrcIA:    ia,
		FlowID:   1,
	}
	if err := scn.SetDstAddr(addr.HostIP(dst.Unmap())); err != nil {
		return nil, err
	}
	if err := scn.SetSrcAddr(addr.HostIP(src.Unmap())); err != nil {
		return nil, err
	}
	scmp := &slayers.SCMP{
		TypeCode: slayers.CreateSCMPTypeCode(slayers.SCMPTypeParameterProblem,
			slayers.SCMPCode(code)),
	}
	scmp.SetNetworkLayerForChecksum(scn)
	msg := &slayers.SCMPParameterProblem{Pointer: uint16(pointer)}

	// The quote fills the rest of MaxSCMPPacketLen: SCION header, SCMP header
	// (4 bytes) and parameter problem header (4 bytes).
	quoteLen := slayers.MaxSCMPPacketLen - scn.AddrHdrLen() - 12 - 8
	quote := pkt[:min(len(pkt), max(quoteLen, 0))]

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	if err := gopacket.SerializeLayers(buf, opts, scn, scmp, msg,
		gopacket.Payload(quote)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
