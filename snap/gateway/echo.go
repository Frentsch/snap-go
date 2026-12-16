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
	"fmt"
	"net"
	"net/netip"

	"github.com/gopacket/gopacket"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/pkg/slayers/path/epic"
	"github.com/scionproto/scion/pkg/slayers/path/scion"
)

// ListenEndhost opens a socket at the gateway's IP and EndhostPort and
// answers the SCMP echo and traceroute requests to the gateway's address
// there, as the shim dispatcher does for an end host.
//
// Routers deliver these requests to port EndhostPort, because a request
// names no port of the destination. All clients share the gateway's
// address, so the gateway answers for it: a reply shows that the SNAP is
// reachable, not a particular client. Other packets that arrive at the
// socket are dropped.
//
// It fails if another program, such as a dispatcher listening on all
// addresses, holds the port.
func (g *Gateway) ListenEndhost() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.closed:
		return errors.New("gateway closed")
	case g.endhost != nil:
		return errors.New("already listening")
	}
	local := netip.AddrPortFrom(g.cfg.IP, g.endhostPort)
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(local))
	if err != nil {
		return err
	}
	g.endhost = conn
	go g.serveEndhost(conn)
	return nil
}

// serveEndhost answers the requests that arrive at the endhost socket. The
// reply goes back to the underlay address that the request came from: the
// border router that delivered it, or for an empty path the sending host.
func (g *Gateway) serveEndhost(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		reply, err := g.scmpReply(buf[:n])
		if err != nil {
			g.counters.DroppedEndhost.Add(1)
			g.log.Debug("Dropping packet at the endhost port", "from", from, "err", err)
			continue
		}
		if _, err := conn.WriteToUDPAddrPort(reply, from); err != nil {
			g.counters.DroppedEndhost.Add(1)
			g.log.Debug("Sending SCMP reply", "to", from, "err", err)
			continue
		}
		g.counters.SCMPReplies.Add(1)
	}
}

// scmpReply returns the reply to an SCMP echo or traceroute request to the
// gateway's address: the request with the reply type, swapped addresses and
// the reversed path. Extensions are left out.
func (g *Gateway) scmpReply(pkt []byte) ([]byte, error) {
	var (
		scn  slayers.SCION
		hbh  slayers.HopByHopExtnSkipper
		e2e  slayers.EndToEndExtnSkipper
		scmp slayers.SCMP
	)
	parser := gopacket.NewDecodingLayerParser(slayers.LayerTypeSCION, &scn, &hbh, &e2e, &scmp)
	// The parser stops at the layer after SCMP (echo or traceroute), which
	// stays in scmp.Payload.
	parser.IgnoreUnsupported = true
	var decoded []gopacket.LayerType
	if err := parser.DecodeLayers(pkt, &decoded); err != nil {
		return nil, err
	}
	if len(decoded) == 0 || decoded[len(decoded)-1] != slayers.LayerTypeSCMP {
		return nil, errors.New("not an SCMP packet")
	}
	switch t := scmp.TypeCode.Type(); t {
	case slayers.SCMPTypeEchoRequest:
		scmp.TypeCode = slayers.CreateSCMPTypeCode(slayers.SCMPTypeEchoReply, 0)
	case slayers.SCMPTypeTracerouteRequest:
		scmp.TypeCode = slayers.CreateSCMPTypeCode(slayers.SCMPTypeTracerouteReply, 0)
	default:
		return nil, fmt.Errorf("SCMP type %d", t)
	}
	dst, err := scn.DstAddr()
	if err != nil {
		return nil, err
	}
	if scn.DstIA != g.cfg.IA || dst.IP().Unmap() != g.cfg.IP.Unmap() {
		return nil, fmt.Errorf("request to %s,%s", scn.DstIA, dst)
	}
	if err := reverse(&scn); err != nil {
		return nil, err
	}
	scn.NextHdr = slayers.L4SCMP
	scmp.SetNetworkLayerForChecksum(&scn)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	if err := gopacket.SerializeLayers(buf, opts, &scn, &scmp,
		gopacket.Payload(scmp.Payload)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// reverse turns the SCION header of a request into that of its reply, as the
// shim dispatcher does: it swaps the addresses and reverses the path. An
// EPIC path becomes its SCION path; reversing a Hummingbird path removes its
// flyovers.
func reverse(scn *slayers.SCION) error {
	src, err := scn.SrcAddr()
	if err != nil {
		return err
	}
	dst, err := scn.DstAddr()
	if err != nil {
		return err
	}
	scn.SrcIA, scn.DstIA = scn.DstIA, scn.SrcIA
	if err := scn.SetSrcAddr(dst); err != nil {
		return err
	}
	if err := scn.SetDstAddr(src); err != nil {
		return err
	}
	if scn.PathType == epic.PathType {
		p, ok := scn.Path.(*epic.Path)
		if !ok {
			return errors.New("path type and path do not match")
		}
		scn.Path, scn.PathType = p.ScionPath, scion.PathType
	}
	if scn.Path, err = scn.Path.Reverse(); err != nil {
		return fmt.Errorf("reversing the path: %w", err)
	}
	return nil
}
