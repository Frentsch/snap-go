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

package endhost_test

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon/types"
	"github.com/scionproto/scion/pkg/private/xtest/graph"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	seg "github.com/scionproto/scion/pkg/segment"
	snetpath "github.com/scionproto/scion/pkg/snet/path"

	"github.com/frentsch/snap-go/endhost"
	"github.com/frentsch/snap-go/endhost/endhosttest"
	pb "github.com/frentsch/snap-go/gen/scion/endhost/v1"
)

var (
	ia112 = addr.MustParseIA("1-ff00:0:112")
)

// upPages returns one page with the up segment from core AS 120 to 111.
func upPages(t *testing.T) []endhosttest.Page {
	g := graph.NewDefaultGraph(gomock.NewController(t))
	up := seg.PathSegmentToPB(g.Beacon([]uint16{graph.If_120_X_111_B}))
	return []endhosttest.Page{{Up: []*cppb.PathSegment{up}}}
}

func newConnector(
	t *testing.T,
	fake *endhosttest.Server,
	opts ...endhost.ConnectorOption,
) (endhost.Connector, error) {
	srv := fake.Start()
	t.Cleanup(srv.Close)
	client, err := endhost.NewClient(srv.URL)
	require.NoError(t, err)
	return endhost.NewConnector(context.Background(), client, opts...)
}

func TestConnectorUDP(t *testing.T) {
	routerAddr := netip.MustParseAddrPort("10.0.0.1:30042")
	fake := &endhosttest.Server{
		Underlays: &pb.ListUnderlaysResponse{
			Udp: &pb.UdpUnderlay{
				Routers: []*pb.Router{
					{
						IsdAs:       uint64(ia111),
						Address:     routerAddr.String(),
						Interfaces:  []uint32{uint32(graph.If_111_B_120_X)},
						DirectPorts: &pb.Router_PortRange{Start: 31000, End: 32767},
					},
					{
						IsdAs:       uint64(ia111),
						Address:     "10.0.0.2:30042",
						Interfaces:  []uint32{uint32(graph.If_111_A_112_X)},
						DirectPorts: &pb.Router_PortRange{Start: 30000, End: 32000},
					},
				},
				LocalAses: []*pb.LocalAs{{IsdAs: uint64(ia111), Mtu: 1472}},
			},
		},
		Pages: upPages(t),
	}
	conn, err := newConnector(t, fake)
	require.NoError(t, err)
	ctx := context.Background()

	ia, err := conn.LocalIA(ctx)
	require.NoError(t, err)
	assert.Equal(t, ia111, ia)

	// The direct ports are the ports that both routers send directly.
	start, end, err := conn.PortRange(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint16(31000), start)
	assert.Equal(t, uint16(32000), end)

	ifs, err := conn.Interfaces(ctx)
	require.NoError(t, err)
	assert.Equal(t, routerAddr, ifs[graph.If_111_B_120_X])

	info, err := conn.ASInfo(ctx, 0)
	require.NoError(t, err)
	assert.Equal(t, types.ASInfo{IA: ia111, MTU: 1472}, info)

	paths, err := conn.Paths(ctx, ia120, 0, types.PathReqFlags{})
	require.NoError(t, err)
	require.Len(t, paths, 1)
	p := paths[0]
	assert.Equal(t, ia111, p.Source())
	assert.Equal(t, ia120, p.Destination())
	assert.Equal(t, net.UDPAddrFromAddrPort(routerAddr).String(), p.UnderlayNextHop().String())
	require.Len(t, p.Metadata().Interfaces, 2)
	assert.Equal(t, uint64(graph.If_111_B_120_X), uint64(p.Metadata().Interfaces[0].ID))

	// AS-local communication uses an empty path with the MTU of the AS.
	paths, err = conn.Paths(ctx, ia111, 0, types.PathReqFlags{})
	require.NoError(t, err)
	require.Len(t, paths, 1)
	assert.Equal(t, uint16(1472), paths[0].Metadata().MTU)
	assert.IsType(t, snetpath.Empty{}, paths[0].Dataplane())

	_, err = conn.Paths(ctx, ia120, ia112, types.PathReqFlags{})
	assert.Error(t, err, "foreign source AS")
}

func TestConnectorSnapOnly(t *testing.T) {
	underlays := &pb.ListUnderlaysResponse{
		Snap: &pb.SnapUnderlay{
			Snaps: []*pb.Snap{{Address: "snap.example.org:443", IsdAses: []uint64{uint64(ia111)}}},
		},
	}

	// Without routers, the paths have no next hop; the SNAP underlay sets
	// the data plane (package underlay).
	fake := &endhosttest.Server{Underlays: underlays, Pages: upPages(t)}
	conn, err := newConnector(t, fake)
	require.NoError(t, err)
	ctx := context.Background()

	ia, err := conn.LocalIA(ctx)
	require.NoError(t, err)
	assert.Equal(t, ia111, ia)

	info, err := conn.ASInfo(ctx, 0)
	require.NoError(t, err)
	assert.Equal(t, uint16(endhost.DefaultMTU), info.MTU)

	start, end, err := conn.PortRange(ctx)
	require.NoError(t, err)
	assert.Equal(t, endhost.AllPorts, endhost.PortRange{Start: start, End: end})

	paths, err := conn.Paths(ctx, ia120, 0, types.PathReqFlags{})
	require.NoError(t, err)
	require.Len(t, paths, 1)
	assert.Nil(t, paths[0].UnderlayNextHop())

	assert.Equal(t, []endhost.Snap{
		{Address: "snap.example.org:443", IAs: []addr.IA{ia111}},
	}, conn.Underlays().Snaps)
}

func TestConnectorLocalIA(t *testing.T) {
	underlays := &pb.ListUnderlaysResponse{
		Udp: &pb.UdpUnderlay{
			LocalAses: []*pb.LocalAs{
				{IsdAs: uint64(ia111), Mtu: 1472},
				{IsdAs: uint64(ia112), Mtu: 1400},
			},
		},
	}

	t.Run("ambiguous", func(t *testing.T) {
		_, err := newConnector(t, &endhosttest.Server{Underlays: underlays})
		assert.Error(t, err)
	})

	t.Run("selected", func(t *testing.T) {
		conn, err := newConnector(t, &endhosttest.Server{Underlays: underlays},
			endhost.WithLocalIA(ia112))
		require.NoError(t, err)
		info, err := conn.ASInfo(context.Background(), 0)
		require.NoError(t, err)
		assert.Equal(t, types.ASInfo{IA: ia112, MTU: 1400}, info)
	})

	t.Run("none", func(t *testing.T) {
		_, err := newConnector(t, &endhosttest.Server{})
		assert.Error(t, err)
	})
}

func TestConnectorEmptyPortRange(t *testing.T) {
	fake := &endhosttest.Server{
		Underlays: &pb.ListUnderlaysResponse{
			Udp: &pb.UdpUnderlay{
				Routers: []*pb.Router{{
					IsdAs:       uint64(ia111),
					Address:     "10.0.0.1:30042",
					DirectPorts: &pb.Router_PortRange{Start: 1, End: 0},
				}},
			},
		},
	}
	conn, err := newConnector(t, fake)
	require.NoError(t, err)
	start, end, err := conn.PortRange(context.Background())
	require.NoError(t, err)
	assert.Zero(t, start)
	assert.Zero(t, end)
}

func TestConnectorNoRouterForInterface(t *testing.T) {
	// The endhost API lists routers, but none for the path's first interface
	// (111#B to 120): that stays an error, unlike in a SNAP-only AS.
	fake := &endhosttest.Server{
		Underlays: &pb.ListUnderlaysResponse{
			Udp: &pb.UdpUnderlay{
				Routers: []*pb.Router{{
					IsdAs:      uint64(ia111),
					Address:    "10.0.0.2:30042",
					Interfaces: []uint32{uint32(graph.If_111_A_112_X)},
				}},
			},
		},
		Pages: upPages(t),
	}
	conn, err := newConnector(t, fake)
	require.NoError(t, err)
	_, err = conn.Paths(context.Background(), ia120, 0, types.PathReqFlags{})
	assert.ErrorContains(t, err, "no router for the first interface")
}
