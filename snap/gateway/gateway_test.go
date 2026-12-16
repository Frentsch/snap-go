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
	"net"
	"net/netip"
	"sync"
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

	"github.com/frentsch/snap-go/snap/snaptun"
)

var (
	localIA  = addr.MustParseIA("1-ff00:0:110")
	remoteIA = addr.MustParseIA("1-ff00:0:111")
	loopback = netip.MustParseAddr("127.0.0.1")
)

// rawPath is a path given as raw bytes, for path types slayers does not know.
type rawPath struct {
	typ path.Type
	b   []byte
}

func (r rawPath) SerializeTo(b []byte) error     { copy(b, r.b); return nil }
func (r rawPath) DecodeFromBytes(b []byte) error { r.b = b; return nil }
func (r rawPath) Reverse() (path.Path, error)    { return r, nil }
func (r rawPath) Len() int                       { return len(r.b) }
func (r rawPath) Type() path.Type                { return r.typ }

// scionPath returns a standard path with two segments of two hops; the
// current hop is currHF, in the first segment if currHF < 2.
func scionPath(t *testing.T, currHF uint8, consDir bool) path.Path {
	t.Helper()
	p := &scion.Decoded{
		Base: scion.Base{
			PathMeta: scion.MetaHdr{CurrHF: currHF, CurrINF: currHF / 2, SegLen: [3]uint8{2, 2}},
			NumINF:   2,
			NumHops:  4,
		},
		InfoFields: []path.InfoField{{ConsDir: consDir}, {ConsDir: consDir}},
		HopFields: []path.HopField{
			{ConsIngress: 11, ConsEgress: 12}, {ConsIngress: 21, ConsEgress: 22},
			{ConsIngress: 31, ConsEgress: 32}, {ConsIngress: 41, ConsEgress: 42},
		},
	}
	return p
}

// hummingbirdPath returns a Hummingbird path of one segment with a flyover
// hop (5 lines) followed by a plain hop (3 lines); the current hop is the
// one at line currHF.
func hummingbirdPath(currHF uint8, consDir bool) path.Path {
	b := make([]byte, hummingbirdMetaLen+infoLen+8*hummingbirdLine)
	binary.BigEndian.PutUint32(b, uint32(currHF)<<22|8<<14)
	if consDir {
		b[hummingbirdMetaLen] = 1
	}
	hop := b[hummingbirdMetaLen+infoLen:]
	hop[0] = 0x80 // flyover
	binary.BigEndian.PutUint16(hop[2:], 51)
	binary.BigEndian.PutUint16(hop[4:], 52)
	hop = hop[5*hummingbirdLine:]
	binary.BigEndian.PutUint16(hop[2:], 61)
	binary.BigEndian.PutUint16(hop[4:], 62)
	return rawPath{typ: PathTypeHummingbird, b: b}
}

type pktOpts struct {
	srcIA    addr.IA
	src      netip.AddrPort
	dstIA    addr.IA
	dst      netip.AddrPort
	path     path.Path
	scmp     *slayers.SCMPTypeCode
	scmpID   uint16
	extraHBH bool
}

// buildPacket returns a SCION/UDP packet, or an SCMP echo, with the options.
func buildPacket(t *testing.T, o pktOpts) []byte {
	t.Helper()
	if o.path == nil {
		o.path = empty.Path{}
	}
	scn := &slayers.SCION{
		Version: 0, PathType: o.path.Type(), Path: o.path,
		SrcIA: o.srcIA, DstIA: o.dstIA, NextHdr: slayers.L4UDP,
	}
	require.NoError(t, scn.SetSrcAddr(addr.HostIP(o.src.Addr())))
	require.NoError(t, scn.SetDstAddr(addr.HostIP(o.dst.Addr())))
	var ls []gopacket.SerializableLayer
	ls = append(ls, scn)
	if o.extraHBH {
		scn.NextHdr = slayers.HopByHopClass
		hbh := &slayers.HopByHopExtn{
			Options: []*slayers.HopByHopOption{{OptType: 0, OptData: []byte{}}},
		}
		hbh.NextHdr = slayers.L4UDP
		ls = append(ls, hbh)
	}
	if o.scmp != nil {
		if o.extraHBH {
			ls[1].(*slayers.HopByHopExtn).NextHdr = slayers.L4SCMP
		} else {
			scn.NextHdr = slayers.L4SCMP
		}
		s := &slayers.SCMP{TypeCode: *o.scmp}
		s.SetNetworkLayerForChecksum(scn)
		ls = append(ls, s, &slayers.SCMPEcho{Identifier: o.scmpID, SeqNumber: 1})
	} else {
		u := &slayers.UDP{SrcPort: o.src.Port(), DstPort: o.dst.Port()}
		u.SetNetworkLayerForChecksum(scn)
		ls = append(ls, u)
	}
	ls = append(ls, gopacket.Payload("hello"))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf,
		gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, ls...))
	return buf.Bytes()
}

func TestParseEgress(t *testing.T) {
	src := netip.AddrPortFrom(loopback, 40000)
	dst := netip.MustParseAddrPort("10.0.0.1:50000")
	for name, tc := range map[string]struct {
		path   path.Path
		egress uint16
	}{
		"up segment":           {scionPath(t, 0, false), 11},
		"down segment":         {scionPath(t, 0, true), 12},
		"second segment":       {scionPath(t, 2, true), 32},
		"hummingbird flyover":  {hummingbirdPath(0, true), 52},
		"hummingbird reversed": {hummingbirdPath(0, false), 51},
		"hummingbird 2nd hop":  {hummingbirdPath(5, true), 62},
	} {
		t.Run(name, func(t *testing.T) {
			b := buildPacket(t, pktOpts{srcIA: localIA, src: src, dstIA: remoteIA, dst: dst,
				path: tc.path})
			p, err := parse(b)
			require.NoError(t, err)
			assert.Equal(t, tc.egress, p.egress)
			assert.Equal(t, uint8(protoUDP), p.l4Proto)
			assert.Equal(t, loopback, p.srcHost)
			assert.Equal(t, localIA, p.srcIA)
			assert.Equal(t, remoteIA, p.dstIA)
		})
	}
}

func TestParseMalformed(t *testing.T) {
	b := buildPacket(t, pktOpts{srcIA: localIA, src: netip.AddrPortFrom(loopback, 1),
		dstIA: remoteIA, dst: netip.MustParseAddrPort("10.0.0.1:2"), path: scionPath(t, 0, true)})
	for name, mod := range map[string]func([]byte) []byte{
		"truncated":       func(b []byte) []byte { return b[:20] },
		"short payload":   func(b []byte) []byte { return b[:len(b)-1] },
		"version":         func(b []byte) []byte { b[0] = 0x10; return b },
		"header too long": func(b []byte) []byte { b[5] = 255; return b },
		"current hop beyond path": func(b []byte) []byte {
			off := commonHdrLen + 16 + 8
			b[off] = 0x3F // CurrINF 0, CurrHF 63
			return b
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(mod(append([]byte(nil), b...)))
			assert.ErrorIs(t, err, errMalformed)
		})
	}
}

// fakeWriter records the packets for clients.
type fakeWriter struct {
	mu   sync.Mutex
	pkts map[netip.AddrPort][][]byte
	ch   chan struct{}
}

func newFakeWriter() *fakeWriter {
	return &fakeWriter{pkts: map[netip.AddrPort][][]byte{}, ch: make(chan struct{}, 100)}
}

func (w *fakeWriter) WritePacket(remote netip.AddrPort, pkt []byte) error {
	w.mu.Lock()
	w.pkts[remote] = append(w.pkts[remote], append([]byte(nil), pkt...))
	w.mu.Unlock()
	w.ch <- struct{}{}
	return nil
}

func (w *fakeWriter) WritePackets(remote netip.AddrPort, pkts [][]byte) (int, error) {
	for _, pkt := range pkts {
		_ = w.WritePacket(remote, pkt)
	}
	return len(pkts), nil
}

func (w *fakeWriter) next(t *testing.T, remote netip.AddrPort) []byte {
	t.Helper()
	select {
	case <-w.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("no packet for the client")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	pkts := w.pkts[remote]
	require.NotEmpty(t, pkts)
	w.pkts[remote] = pkts[1:]
	return pkts[0]
}

func (w *fakeWriter) none(t *testing.T) {
	t.Helper()
	select {
	case <-w.ch:
		t.Fatal("unexpected packet for a client")
	case <-time.After(100 * time.Millisecond):
	}
}

type env struct {
	gw     *Gateway
	w      *fakeWriter
	router *net.UDPConn
	peer   snaptun.Peer
}

func newEnv(t *testing.T, ports PortRange) *env {
	t.Helper()
	router, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = router.Close() })
	gw, err := New(Config{
		IA:         localIA,
		IP:         loopback,
		Ports:      ports,
		Interfaces: map[uint16]netip.AddrPort{12: router.LocalAddr().(*net.UDPAddr).AddrPort()},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = gw.Close() })
	w := newFakeWriter()
	gw.SetWriter(w)
	e := &env{gw: gw, w: w, router: router}
	e.peer = e.assign(t, "192.0.2.1:1000")
	return e
}

func (e *env) assign(t *testing.T, remote string) snaptun.Peer {
	t.Helper()
	r := netip.MustParseAddrPort(remote)
	a, err := e.gw.Assign(r, snaptun.Key{1})
	require.NoError(t, err)
	return snaptun.Peer{Remote: r, Identity: snaptun.Key{1}, Assigned: a}
}

// testPorts is a range of ports that is probably free.
var testPorts = PortRange{First: 47000, Last: 47099}

func TestGatewayForwardsAndReturns(t *testing.T) {
	e := newEnv(t, testPorts)
	dst := netip.MustParseAddrPort("10.0.0.1:50000")
	for _, p := range []path.Path{scionPath(t, 0, true), hummingbirdPath(5, false)} {
		if p.Type() == PathTypeHummingbird {
			e.gw.cfg.Interfaces[61] = e.gw.cfg.Interfaces[12]
		}
		pkt := buildPacket(t, pktOpts{srcIA: localIA, src: e.peer.Assigned, dstIA: remoteIA,
			dst: dst, path: p, extraHBH: true})
		e.gw.HandlePacket(e.peer, pkt)

		buf := make([]byte, 2000)
		require.NoError(t, e.router.SetReadDeadline(time.Now().Add(2*time.Second)))
		n, from, err := e.router.ReadFromUDPAddrPort(buf)
		require.NoError(t, err)
		assert.Equal(t, pkt, buf[:n], "the gateway forwards packets unchanged")
		assert.Equal(t, e.peer.Assigned, from, "from the tunnel's socket")

		// The router delivers a reply to the client's address.
		_, err = e.router.WriteToUDPAddrPort([]byte("reply"), e.peer.Assigned)
		require.NoError(t, err)
		assert.Equal(t, []byte("reply"), e.w.next(t, e.peer.Remote))
	}
	assert.Equal(t, uint64(2), e.gw.Counters().FromClients.Load())
	assert.Equal(t, uint64(2), e.gw.Counters().ToClients.Load())
}

func TestGatewayPolicy(t *testing.T) {
	e := newEnv(t, testPorts)
	dst := netip.MustParseAddrPort("10.0.0.1:50000")
	echo := slayers.CreateSCMPTypeCode(slayers.SCMPTypeEchoRequest, 0)
	echoReply := slayers.CreateSCMPTypeCode(slayers.SCMPTypeEchoReply, 0)
	other := netip.AddrPortFrom(e.peer.Assigned.Addr(), e.peer.Assigned.Port()+1)
	own := e.peer.Assigned
	badPath := rawPath{typ: 2, b: make([]byte, 4)}

	for name, tc := range map[string]struct {
		opts pktOpts
		code slayers.SCMPCode // 0xFF: accepted
	}{
		"udp":               {pktOpts{src: e.peer.Assigned}, 0xFF},
		"echo request":      {pktOpts{src: own, scmp: &echo, scmpID: own.Port()}, 0xFF},
		"echo reply":        {pktOpts{src: e.peer.Assigned, scmp: &echoReply, scmpID: 7}, 0xFF},
		"other source host": {pktOpts{src: netip.MustParseAddrPort("127.0.0.2:47000")}, 33},
		"other source port": {pktOpts{src: other}, 33},
		"other echo id":     {pktOpts{src: e.peer.Assigned, scmp: &echo, scmpID: 1}, 33},
		"other source IA":   {pktOpts{srcIA: remoteIA, src: e.peer.Assigned}, 33},
		"unknown path type": {pktOpts{src: own, path: badPath}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			o := tc.opts
			if o.srcIA == 0 {
				o.srcIA = localIA
			}
			o.dstIA, o.dst = remoteIA, dst
			if o.path == nil {
				o.path = scionPath(t, 0, true)
			}
			pkt := buildPacket(t, o)
			before := e.gw.Counters().FromClients.Load()
			e.gw.HandlePacket(e.peer, pkt)
			if tc.code == 0xFF {
				assert.Equal(t, before+1, e.gw.Counters().FromClients.Load())
				buf := make([]byte, 2000)
				require.NoError(t, e.router.SetReadDeadline(time.Now().Add(2*time.Second)))
				_, _, err := e.router.ReadFromUDPAddrPort(buf)
				require.NoError(t, err)
				return
			}
			assert.Equal(t, before, e.gw.Counters().FromClients.Load())
			reply := e.w.next(t, e.peer.Remote)
			var scn slayers.SCION
			var scmp slayers.SCMP
			var pp slayers.SCMPParameterProblem
			parser := gopacket.NewDecodingLayerParser(slayers.LayerTypeSCION, &scn, &scmp)
			parser.IgnoreUnsupported = true
			var decoded []gopacket.LayerType
			require.NoError(t, parser.DecodeLayers(reply, &decoded))
			require.NoError(t, pp.DecodeFromBytes(scmp.Payload, gopacket.NilDecodeFeedback))
			assert.Equal(t, slayers.SCMPTypeParameterProblem, scmp.TypeCode.Type())
			assert.Equal(t, tc.code, scmp.TypeCode.Code())
			dstHost, err := scn.DstAddr()
			require.NoError(t, err)
			assert.Equal(t, e.peer.Assigned.Addr(), dstHost.IP())
			assert.Equal(t, pkt[:min(len(pkt), len(pp.Payload))], pp.Payload)
		})
	}
	assert.Equal(t, uint64(5), e.gw.Counters().DroppedPolicy.Load())
}

func TestGatewayNextHopEmptyPath(t *testing.T) {
	e := newEnv(t, testPorts)
	e.gw.cfg.DispatchedPorts = PortRange{First: 31000, Last: 47099}
	host := netip.MustParseAddr("10.0.0.9")
	echoReply := slayers.CreateSCMPTypeCode(slayers.SCMPTypeEchoReply, 0)
	echo := slayers.CreateSCMPTypeCode(slayers.SCMPTypeEchoRequest, 0)
	at := func(port uint16) netip.AddrPort { return netip.AddrPortFrom(host, port) }
	own := e.peer.Assigned.Port()
	for name, tc := range map[string]struct {
		opts pktOpts
		want netip.AddrPort
	}{
		"udp in range":     {pktOpts{dst: at(31001)}, at(31001)},
		"udp out of range": {pktOpts{dst: at(80)}, at(EndhostPort)},
		"echo reply":       {pktOpts{dst: at(0), scmp: &echoReply, scmpID: 32000}, at(32000)},
		"echo request":     {pktOpts{dst: at(0), scmp: &echo, scmpID: own}, at(EndhostPort)},
	} {
		t.Run(name, func(t *testing.T) {
			o := tc.opts
			o.srcIA, o.dstIA, o.src = localIA, localIA, e.peer.Assigned
			p, err := parse(buildPacket(t, o))
			require.NoError(t, err)
			next, err := e.gw.nextHop(p)
			require.NoError(t, err)
			assert.Equal(t, tc.want, next)
		})
	}
	// An empty path must stay in the AS.
	p, err := parse(buildPacket(t, pktOpts{srcIA: localIA, dstIA: remoteIA,
		src: e.peer.Assigned, dst: netip.AddrPortFrom(host, 31001)}))
	require.NoError(t, err)
	_, err = e.gw.nextHop(p)
	assert.Error(t, err)
	// An unknown interface has no next hop.
	p, err = parse(buildPacket(t, pktOpts{srcIA: localIA, dstIA: remoteIA,
		src: e.peer.Assigned, dst: netip.AddrPortFrom(host, 31001), path: scionPath(t, 0, false)}))
	require.NoError(t, err)
	_, err = e.gw.nextHop(p)
	assert.ErrorContains(t, err, "unknown egress interface 11")
}

func TestGatewayPorts(t *testing.T) {
	e := newEnv(t, PortRange{First: 47100, Last: 47101})
	second := e.assign(t, "192.0.2.2:1000")
	assert.NotEqual(t, e.peer.Assigned, second.Assigned)
	_, err := e.gw.Assign(netip.MustParseAddrPort("192.0.2.3:1000"), snaptun.Key{3})
	assert.ErrorContains(t, err, "no free tunnel port")

	// Removing a tunnel frees its port and closes its socket.
	e.gw.Remove(e.peer)
	third := e.assign(t, "192.0.2.3:1000")
	assert.Equal(t, e.peer.Assigned, third.Assigned)
	// The removed tunnel's packets are ignored.
	e.gw.HandlePacket(e.peer, buildPacket(t, pktOpts{srcIA: localIA, src: e.peer.Assigned,
		dstIA: remoteIA, dst: netip.MustParseAddrPort("10.0.0.1:1"), path: scionPath(t, 0, true)}))
	assert.Equal(t, uint64(0), e.gw.Counters().FromClients.Load())
	e.w.none(t)
}

func TestNewValidation(t *testing.T) {
	for _, cfg := range []Config{
		{Ports: testPorts},
		{IP: loopback},
		{IP: loopback, Ports: PortRange{First: 10, Last: 9}},
		{IP: loopback, Ports: testPorts, DispatchedPorts: PortRange{First: 31000, Last: 32767}},
	} {
		_, err := New(cfg)
		assert.Error(t, err)
	}
}

func TestReserve(t *testing.T) {
	const first = 42100
	gw, err := New(Config{
		IA: localIA, IP: loopback, Ports: PortRange{First: first, Last: first + 2},
	})
	require.NoError(t, err)
	defer gw.Close()
	client := func(i byte) (netip.AddrPort, snaptun.Key) {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, i}), 1000), snaptun.Key{i}
	}
	assign := func(i byte) uint16 {
		a, err := gw.Assign(client(i))
		require.NoError(t, err)
		return a.Port()
	}
	remote1, id1 := client(1)
	remote2, id2 := client(2)
	reserved := []Assignment{
		{Port: first, Remote: remote1, Identity: id1},
		{Port: first + 1, Remote: remote2, Identity: id2},
	}
	version := gw.Version()
	gw.Reserve(time.Now().Add(time.Hour), append(reserved,
		Assignment{Port: first + 3, Remote: remote1, Identity: id1})) // out of range
	assert.NotEqual(t, version, gw.Version())
	assert.ElementsMatch(t, reserved, gw.Assignments(time.Now()))
	assert.Empty(t, gw.Assignments(time.Now().Add(2*time.Hour)), "expired")

	// Another client gets a port that is not reserved, and the client its
	// own, unless the identity is another.
	assert.Equal(t, uint16(first+2), assign(3))
	assert.Equal(t, uint16(first+1), assign(2))
	assert.Len(t, gw.Assignments(time.Now()), 3)
	// Only the reserved port is left: it is better than none.
	other, err := gw.Assign(remote1, snaptun.Key{9})
	require.NoError(t, err)
	assert.Equal(t, uint16(first), other.Port())
	_, err = gw.Assign(remote1, id1)
	require.Error(t, err)

	// A released port is not reserved any more, nor is one after its time.
	gw.Remove(snaptun.Peer{Remote: remote2, Identity: id2,
		Assigned: netip.AddrPortFrom(loopback, first+1)})
	gw.Reserve(time.Now().Add(-time.Second), reserved[1:])
	assert.Equal(t, uint16(first+1), assign(4))
}
