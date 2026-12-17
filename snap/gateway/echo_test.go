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
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/pkg/slayers/path/empty"
	"github.com/scionproto/scion/pkg/slayers/path/scion"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// listenEndhost starts the endhost socket of a gateway on a free port and
// returns its address.
func listenEndhost(t *testing.T, gw *Gateway) netip.AddrPort {
	t.Helper()
	gw.endhostPort = 0
	require.NoError(t, gw.ListenEndhost())
	return gw.endhost.LocalAddr().(*net.UDPAddr).AddrPort()
}

// exchange sends pkt from conn to the endhost socket and returns the reply,
// or nil if none arrives within a short time.
func exchange(t *testing.T, conn *net.UDPConn, to netip.AddrPort, pkt []byte) []byte {
	t.Helper()
	_, err := conn.WriteToUDPAddrPort(pkt, to)
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
	buf := make([]byte, 2000)
	n, from, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil
	}
	assert.Equal(t, to, from, "the reply comes from the endhost socket")
	return buf[:n]
}

// decodeReply decodes a reply packet. The SCMP payload holds the echo or
// traceroute message.
func decodeReply(t *testing.T, pkt []byte) (*slayers.SCION, *slayers.SCMP) {
	t.Helper()
	p := gopacket.NewPacket(pkt, slayers.LayerTypeSCION, gopacket.Default)
	require.Nil(t, p.ErrorLayer(), "reply decodes")
	scn, ok := p.Layer(slayers.LayerTypeSCION).(*slayers.SCION)
	require.True(t, ok)
	scmp, ok := p.Layer(slayers.LayerTypeSCMP).(*slayers.SCMP)
	require.True(t, ok)
	return scn, scmp
}

func TestEndhostEchoReply(t *testing.T) {
	e := newEnv(t, testPorts)
	to := listenEndhost(t, e.gw)
	pinger := netip.MustParseAddrPort("10.0.0.7:50000")

	// A request from another AS, as the router delivers it: at its last hop.
	echo := slayers.CreateSCMPTypeCode(slayers.SCMPTypeEchoRequest, 0)
	req := buildPacket(t, pktOpts{srcIA: remoteIA, src: pinger, dstIA: localIA,
		dst: netip.AddrPortFrom(loopback, 0), path: scionPath(t, 3, true),
		scmp: &echo, scmpID: 50000, extraHBH: true})
	reply := exchange(t, e.router, to, req)
	require.NotNil(t, reply)

	scn, scmp := decodeReply(t, reply)
	assert.Equal(t, slayers.SCMPTypeEchoReply, scmp.TypeCode.Type())
	assert.Equal(t, slayers.L4SCMP, scn.NextHdr, "extensions are left out")
	assert.Equal(t, localIA, scn.SrcIA)
	assert.Equal(t, remoteIA, scn.DstIA)
	src, err := scn.SrcAddr()
	require.NoError(t, err)
	assert.Equal(t, addr.HostIP(loopback), src)
	dst, err := scn.DstAddr()
	require.NoError(t, err)
	assert.Equal(t, addr.HostIP(pinger.Addr()), dst)

	var msg slayers.SCMPEcho
	require.NoError(t, msg.DecodeFromBytes(scmp.Payload, gopacket.NilDecodeFeedback))
	assert.Equal(t, uint16(50000), msg.Identifier)
	assert.Equal(t, uint16(1), msg.SeqNumber)
	assert.Equal(t, []byte("hello"), msg.Payload)

	// The path is reversed: it starts at the hop where the request ended.
	raw, ok := scn.Path.(*scion.Raw)
	require.True(t, ok)
	p, err := raw.ToDecoded()
	require.NoError(t, err)
	assert.Equal(t, uint8(0), p.PathMeta.CurrHF)
	assert.False(t, p.InfoFields[0].ConsDir)
	assert.Equal(t, uint16(42), p.HopFields[0].ConsEgress)

	// The checksum is right: serializing the reply again gives the same bytes.
	scmp.SetNetworkLayerForChecksum(scn)
	again := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(again,
		gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true},
		scn, scmp, gopacket.Payload(scmp.Payload)))
	assert.Equal(t, reply, again.Bytes())

	assert.Equal(t, uint64(1), e.gw.Counters().SCMPReplies.Load())
}

func TestEndhostTracerouteReplyEmptyPath(t *testing.T) {
	e := newEnv(t, testPorts)
	to := listenEndhost(t, e.gw)

	// An AS-local request: empty path, from a host in the AS.
	scn := &slayers.SCION{PathType: empty.PathType, Path: empty.Path{}, SrcIA: localIA,
		DstIA: localIA, NextHdr: slayers.L4SCMP}
	require.NoError(t, scn.SetSrcAddr(addr.HostIP(netip.MustParseAddr("10.0.0.8"))))
	require.NoError(t, scn.SetDstAddr(addr.HostIP(loopback)))
	scmp := &slayers.SCMP{
		TypeCode: slayers.CreateSCMPTypeCode(slayers.SCMPTypeTracerouteRequest, 0),
	}
	scmp.SetNetworkLayerForChecksum(scn)
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf,
		gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true},
		scn, scmp, &slayers.SCMPTraceroute{Identifier: 7, Sequence: 3}))

	reply := exchange(t, e.router, to, buf.Bytes())
	require.NotNil(t, reply)
	rscn, rscmp := decodeReply(t, reply)
	assert.Equal(t, slayers.SCMPTypeTracerouteReply, rscmp.TypeCode.Type())
	assert.Equal(t, empty.PathType, rscn.PathType)
	var msg slayers.SCMPTraceroute
	require.NoError(t, msg.DecodeFromBytes(rscmp.Payload, gopacket.NilDecodeFeedback))
	assert.Equal(t, uint16(7), msg.Identifier)
	assert.Equal(t, uint16(3), msg.Sequence)
}

func TestEndhostDropsOtherPackets(t *testing.T) {
	e := newEnv(t, testPorts)
	to := listenEndhost(t, e.gw)
	pinger := netip.MustParseAddrPort("10.0.0.7:50000")
	echo := slayers.CreateSCMPTypeCode(slayers.SCMPTypeEchoRequest, 0)
	echoReply := slayers.CreateSCMPTypeCode(slayers.SCMPTypeEchoReply, 0)

	for name, o := range map[string]pktOpts{
		"to another host": {srcIA: remoteIA, src: pinger, dstIA: localIA,
			dst: netip.MustParseAddrPort("10.0.0.9:0"), scmp: &echo},
		"to another AS": {srcIA: remoteIA, src: pinger, dstIA: remoteIA,
			dst: netip.AddrPortFrom(loopback, 0), scmp: &echo},
		"echo reply": {srcIA: remoteIA, src: pinger, dstIA: localIA,
			dst: netip.AddrPortFrom(loopback, 0), scmp: &echoReply},
		"UDP": {srcIA: remoteIA, src: pinger, dstIA: localIA,
			dst: netip.AddrPortFrom(loopback, 9)},
	} {
		t.Run(name, func(t *testing.T) {
			var p path.Path = empty.Path{}
			if o.srcIA != localIA {
				p = scionPath(t, 3, true)
			}
			o.path = p
			assert.Nil(t, exchange(t, e.router, to, buildPacket(t, o)))
		})
	}
	assert.Nil(t, exchange(t, e.router, to, []byte("garbage")))
	assert.Equal(t, uint64(5), e.gw.Counters().DroppedEndhost.Load())
	assert.Zero(t, e.gw.Counters().SCMPReplies.Load())
}

func TestListenEndhostErrors(t *testing.T) {
	e := newEnv(t, testPorts)
	listenEndhost(t, e.gw)
	assert.Error(t, e.gw.ListenEndhost(), "twice")

	e = newEnv(t, testPorts)
	require.NoError(t, e.gw.Close())
	assert.Error(t, e.gw.ListenEndhost(), "after Close")
}
