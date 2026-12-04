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

package endhost

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/daemon/types"
	"github.com/scionproto/scion/pkg/drkey"
	"github.com/scionproto/scion/pkg/private/ctrl/path_mgmt"
	"github.com/scionproto/scion/pkg/private/serrors"
	rawpath "github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/pkg/snet/path"
	"github.com/scionproto/scion/private/path/combinator"
)

// DefaultMTU is the MTU that an endhost connector uses for the local
// AS if the endhost API does not report one. This is the case for an AS that
// only offers the SNAP underlay.
const DefaultMTU = 1280

// ConnectorOption is a functional option for NewConnector.
type ConnectorOption func(*connectorOptions)

type connectorOptions struct {
	localIA        addr.IA
	maxPages       int
	defaultNextHop *net.UDPAddr
}

// WithLocalIA selects the local AS. It is required if the endhost API
// serves more than one local AS.
func WithLocalIA(ia addr.IA) ConnectorOption {
	return func(o *connectorOptions) {
		o.localIA = ia
	}
}

// WithMaxPages sets how many pages of segments the connector fetches
// per path request. The default is 1, which is enough for the best paths.
// More pages give more path diversity.
func WithMaxPages(n int) ConnectorOption {
	return func(o *connectorOptions) {
		o.maxPages = n
	}
}

// WithDefaultNextHop sets the underlay next hop of paths whose first
// interface has no known router. A SNAP host uses the address of the SNAP
// data plane, because the tunnel carries all its packets.
func WithDefaultNextHop(nextHop *net.UDPAddr) ConnectorOption {
	return func(o *connectorOptions) {
		o.defaultNextHop = nextHop
	}
}

// connector is a daemon.Connector that gets its information from the SCION
// endhost API instead of a daemon.
type connector struct {
	client         *Client
	localIA        addr.IA
	mtu            uint16
	interfaces     map[uint16]netip.AddrPort
	portRange      PortRange
	underlays      Underlays
	maxPages       int
	defaultNextHop atomic.Pointer[net.UDPAddr]
}

// NewConnector creates a Connector that uses the SCION endhost API.
// It calls ListUnderlays once to learn the local AS, its routers and its
// SNAPs.
//
// The connector does not verify path segments against the CP-PKI yet; it
// trusts the endhost API. It offers no DRKey and no service discovery.
func NewConnector(
	ctx context.Context,
	client *Client,
	opts ...ConnectorOption,
) (Connector, error) {
	o := connectorOptions{maxPages: 1}
	for _, opt := range opts {
		opt(&o)
	}
	u, err := client.ListUnderlays(ctx, o.localIA)
	if err != nil {
		return nil, err
	}
	localIA := o.localIA
	if localIA.IsZero() {
		ias := u.LocalIAs()
		switch len(ias) {
		case 0:
			return nil, serrors.New("endhost API reports no local AS")
		case 1:
			localIA = ias[0]
		default:
			return nil, serrors.New("endhost API serves several local ASes; select one",
				"ases", ias)
		}
	}

	c := &connector{
		client:     client,
		localIA:    localIA,
		mtu:        DefaultMTU,
		interfaces: map[uint16]netip.AddrPort{},
		portRange:  AllPorts,
		underlays:  u,
		maxPages:   o.maxPages,
	}
	c.defaultNextHop.Store(o.defaultNextHop)
	for _, as := range u.LocalASes {
		if as.IA == localIA && as.MTU > 0 {
			c.mtu = as.MTU
		}
	}
	first := true
	for _, r := range u.Routers {
		if r.IA != localIA {
			continue
		}
		for _, ifID := range r.Interfaces {
			c.interfaces[ifID] = r.Address
		}
		// A port is direct only if it is direct on every router.
		if first {
			c.portRange = r.DirectPorts
			first = false
		} else {
			c.portRange = intersect(c.portRange, r.DirectPorts)
		}
	}
	return c, nil
}

func intersect(a, b PortRange) PortRange {
	return PortRange{Start: max(a.Start, b.Start), End: min(a.End, b.End)}
}

// Connector is a daemon.Connector that is backed by the endhost API. It
// replaces the daemon on hosts without a local SCION installation.
type Connector interface {
	daemon.Connector
	// Underlays returns the underlays that the endhost API reported when the
	// connector was created, for example to find the SNAPs of the local AS.
	Underlays() Underlays
	// SetDefaultNextHop sets the next hop of paths whose first interface has
	// no known router, as WithDefaultNextHop does. A host that
	// connects through a SNAP sets it to the SNAP data plane once it knows
	// the data plane.
	SetDefaultNextHop(nextHop *net.UDPAddr)
}

func (c *connector) SetDefaultNextHop(nextHop *net.UDPAddr) {
	c.defaultNextHop.Store(nextHop)
}

func (c *connector) Underlays() Underlays {
	return c.underlays
}

func (c *connector) LocalIA(context.Context) (addr.IA, error) {
	return c.localIA, nil
}

func (c *connector) PortRange(context.Context) (uint16, uint16, error) {
	if c.portRange.Empty() {
		return 0, 0, nil
	}
	return c.portRange.Start, c.portRange.End, nil
}

func (c *connector) Interfaces(context.Context) (map[uint16]netip.AddrPort, error) {
	result := make(map[uint16]netip.AddrPort, len(c.interfaces))
	for k, v := range c.interfaces {
		result[k] = v
	}
	return result, nil
}

func (c *connector) Paths(
	ctx context.Context,
	dst, src addr.IA,
	_ types.PathReqFlags,
) ([]snet.Path, error) {
	if !src.IsZero() && src != c.localIA {
		return nil, serrors.New("bad source AS", "src", src, "local", c.localIA)
	}
	if dst.ISD() == 0 || dst.IsWildcard() {
		return nil, serrors.New("bad destination AS", "dst", dst)
	}
	if dst == c.localIA {
		// AS-local communication uses an empty path.
		return []snet.Path{path.Path{
			Src: c.localIA,
			Dst: dst,
			Meta: snet.PathMetadata{
				MTU:    c.mtu,
				Expiry: time.Now().Add(rawpath.MaxTTL),
			},
			// As the daemon returns it (pkg/daemon convertPath).
			DataplanePath: path.Empty{},
		}}, nil
	}

	segs, err := c.client.ListSegments(ctx, c.localIA, dst, ListSegmentsOptions{
		MaxPages: c.maxPages,
	})
	if err != nil {
		return nil, err
	}
	combined := combinator.Combine(c.localIA, dst, segs.Up, segs.Core, segs.Down, false)

	now := time.Now()
	var paths []snet.Path
	var errs serrors.List
	for _, comb := range combined {
		if !comb.Metadata.Expiry.After(now) {
			continue
		}
		p, err := c.translatePath(comb)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		paths = append(paths, p)
	}
	if len(paths) == 0 && len(errs) > 0 {
		return nil, serrors.Wrap("no usable paths", errs.ToError())
	}
	return paths, nil
}

func (c *connector) translatePath(comb combinator.Path) (snet.Path, error) {
	ifaces := comb.Metadata.Interfaces
	if len(ifaces) == 0 {
		return nil, serrors.New("path without interfaces")
	}
	nextHop := c.defaultNextHop.Load()
	if a, ok := c.interfaces[uint16(ifaces[0].ID)]; ok {
		nextHop = net.UDPAddrFromAddrPort(a)
	}
	if nextHop == nil {
		return nil, serrors.New("no router for the first interface of the path",
			"interface", ifaces[0].ID)
	}
	return path.Path{
		Src:           ifaces[0].IA,
		Dst:           ifaces[len(ifaces)-1].IA,
		DataplanePath: comb.SCIONPath,
		NextHop:       nextHop,
		Meta:          comb.Metadata,
	}, nil
}

func (c *connector) ASInfo(_ context.Context, ia addr.IA) (types.ASInfo, error) {
	if !ia.IsZero() && ia != c.localIA {
		return types.ASInfo{}, serrors.New("endhost API has information about local AS only",
			"requested", ia, "local", c.localIA)
	}
	return types.ASInfo{IA: c.localIA, MTU: c.mtu}, nil
}

// SVCInfo returns no services. The endhost API does not expose the
// infrastructure services of the AS.
func (c *connector) SVCInfo(context.Context, []addr.SVC) (map[addr.SVC][]string, error) {
	return map[addr.SVC][]string{}, nil
}

// RevNotification is ignored. The endhost API has no revocation RPC.
func (c *connector) RevNotification(context.Context, *path_mgmt.RevInfo) error {
	return nil
}

func (c *connector) DRKeyGetASHostKey(
	context.Context, drkey.ASHostMeta,
) (drkey.ASHostKey, error) {
	return drkey.ASHostKey{}, serrors.New("DRKey is not supported by the endhost connector")
}

func (c *connector) DRKeyGetHostASKey(
	context.Context, drkey.HostASMeta,
) (drkey.HostASKey, error) {
	return drkey.HostASKey{}, serrors.New("DRKey is not supported by the endhost connector")
}

func (c *connector) DRKeyGetHostHostKey(
	context.Context, drkey.HostHostMeta,
) (drkey.HostHostKey, error) {
	return drkey.HostHostKey{}, serrors.New("DRKey is not supported by the endhost connector")
}

func (c *connector) Close() error {
	return nil
}
