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

package underlay

import (
	"context"
	"net"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/daemon/types"
	"github.com/scionproto/scion/pkg/snet"
	snetpath "github.com/scionproto/scion/pkg/snet/path"
)

// snapConnector adjusts the paths of a connector for a host that sends all
// its packets through a SNAP tunnel: the next hop of every path is the SNAP
// data plane, and the MTU of every path and of the local AS is at most the
// tunnel's MTU, the largest SCION packet that the tunnel carries.
type snapConnector struct {
	daemon.Connector
	nextHop *net.UDPAddr
	mtu     uint16
}

// newSNAPConnector wraps conn for a host behind the SNAP data plane at
// nextHop, whose tunnels carry SCION packets of up to mtu bytes.
func newSNAPConnector(conn daemon.Connector, nextHop *net.UDPAddr, mtu uint16) daemon.Connector {
	return &snapConnector{Connector: conn, nextHop: nextHop, mtu: mtu}
}

// capMTU returns the smaller of a path's MTU and the tunnel's. An unknown
// path MTU (zero) becomes the tunnel's.
func (c *snapConnector) capMTU(mtu uint16) uint16 {
	if mtu == 0 {
		return c.mtu
	}
	return min(mtu, c.mtu)
}

func (c *snapConnector) Paths(
	ctx context.Context,
	dst, src addr.IA,
	f types.PathReqFlags,
) ([]snet.Path, error) {
	paths, err := c.Connector.Paths(ctx, dst, src, f)
	if err != nil {
		return nil, err
	}
	out := make([]snet.Path, 0, len(paths))
	for _, p := range paths {
		out = append(out, c.adjust(p))
	}
	return out, nil
}

// adjust returns the path with the data plane as the next hop and the MTU
// capped. A snetpath.Path, the type of the daemon's and the endhost
// connector's paths, keeps its type; it is a value, so the copy is changed,
// not the inner connector's path. Other paths are wrapped.
func (c *snapConnector) adjust(p snet.Path) snet.Path {
	if sp, ok := p.(snetpath.Path); ok {
		sp.NextHop = c.nextHop
		sp.Meta.MTU = c.capMTU(sp.Meta.MTU)
		return sp
	}
	return snapPath{Path: p, nextHop: c.nextHop, mtu: c.capMTU}
}

func (c *snapConnector) ASInfo(ctx context.Context, ia addr.IA) (types.ASInfo, error) {
	info, err := c.Connector.ASInfo(ctx, ia)
	if err != nil {
		return info, err
	}
	info.MTU = c.capMTU(info.MTU)
	return info, nil
}

// snapPath is a path of another type than snetpath.Path, with the data plane
// as the next hop and the MTU capped.
type snapPath struct {
	snet.Path
	nextHop *net.UDPAddr
	mtu     func(uint16) uint16
}

func (p snapPath) UnderlayNextHop() *net.UDPAddr {
	return &net.UDPAddr{IP: p.nextHop.IP, Port: p.nextHop.Port, Zone: p.nextHop.Zone}
}

func (p snapPath) Metadata() *snet.PathMetadata {
	m := p.Path.Metadata()
	if m == nil {
		return nil
	}
	m = m.Copy()
	m.MTU = p.mtu(m.MTU)
	return m
}
