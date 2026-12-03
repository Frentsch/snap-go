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
	"net/netip"
	"testing"

	"connectrpc.com/connect"
	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/xtest/graph"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	seg "github.com/scionproto/scion/pkg/segment"

	"github.com/frentsch/snap-go/endhost"
	"github.com/frentsch/snap-go/endhost/endhosttest"
	pb "github.com/frentsch/snap-go/gen/scion/endhost/v1"
)

var (
	ia110 = addr.MustParseIA("1-ff00:0:110")
	ia111 = addr.MustParseIA("1-ff00:0:111")
	ia120 = addr.MustParseIA("1-ff00:0:120")
)

func TestListUnderlays(t *testing.T) {
	fake := &endhosttest.Server{
		Token:      "secret",
		APIVersion: "1.2",
		Underlays: &pb.ListUnderlaysResponse{
			Udp: &pb.UdpUnderlay{
				Routers: []*pb.Router{
					{
						IsdAs:      uint64(ia111),
						Address:    "10.0.0.1:30042",
						Interfaces: []uint32{1, 2},
						DirectPorts: &pb.Router_PortRange{
							Start: 31000,
							End:   32767,
						},
					},
					{
						IsdAs:      uint64(ia111),
						Address:    "[fd00::2]:30042",
						Interfaces: []uint32{3},
					},
				},
				LocalAses: []*pb.LocalAs{{IsdAs: uint64(ia111), Mtu: 1472}},
			},
			Snap: &pb.SnapUnderlay{
				Snaps: []*pb.Snap{
					{Address: "snap.example.org:443", IsdAses: []uint64{uint64(ia111)}},
				},
			},
		},
	}
	srv := fake.Start()
	defer srv.Close()

	t.Run("without token", func(t *testing.T) {
		c, err := endhost.NewClient(srv.URL)
		require.NoError(t, err)
		_, err = c.ListUnderlays(context.Background(), 0)
		assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	})

	t.Run("with token", func(t *testing.T) {
		c, err := endhost.NewClient(srv.URL,
			endhost.WithTokenSource(endhost.StaticToken("secret")))
		require.NoError(t, err)
		u, err := c.ListUnderlays(context.Background(), 0)
		require.NoError(t, err)

		assert.Equal(t, []endhost.Router{
			{
				IA:          ia111,
				Address:     netip.MustParseAddrPort("10.0.0.1:30042"),
				Interfaces:  []uint16{1, 2},
				DirectPorts: endhost.PortRange{Start: 31000, End: 32767},
			},
			{
				IA:          ia111,
				Address:     netip.MustParseAddrPort("[fd00::2]:30042"),
				Interfaces:  []uint16{3},
				DirectPorts: endhost.AllPorts,
			},
		}, u.Routers)
		assert.Equal(t, []endhost.LocalAS{{IA: ia111, MTU: 1472}}, u.LocalASes)
		assert.Equal(t, []endhost.Snap{
			{Address: "snap.example.org:443", IAs: []addr.IA{ia111}},
		}, u.Snaps)
		assert.Equal(t, []addr.IA{ia111}, u.LocalIAs())
		assert.Equal(t, "1.2", c.APIVersion())
	})
}

func TestListUnderlaysInvalidRouter(t *testing.T) {
	fake := &endhosttest.Server{
		Underlays: &pb.ListUnderlaysResponse{
			Udp: &pb.UdpUnderlay{
				Routers: []*pb.Router{{IsdAs: uint64(ia111), Address: "router:30042"}},
			},
		},
	}
	srv := fake.Start()
	defer srv.Close()
	c, err := endhost.NewClient(srv.URL)
	require.NoError(t, err)
	_, err = c.ListUnderlays(context.Background(), 0)
	assert.Error(t, err)
}

func TestListSegments(t *testing.T) {
	ctrl := gomock.NewController(t)
	g := graph.NewDefaultGraph(ctrl)
	up1 := seg.PathSegmentToPB(g.Beacon([]uint16{graph.If_120_X_111_B}))
	up2 := seg.PathSegmentToPB(g.Beacon([]uint16{graph.If_130_B_111_A}))
	core := seg.PathSegmentToPB(g.Beacon([]uint16{graph.If_110_X_120_A}))

	fake := &endhosttest.Server{
		Pages: []endhosttest.Page{
			{Up: []*cppb.PathSegment{up1}, Core: []*cppb.PathSegment{core}},
			// The second page repeats segments, as self-sufficient pages may.
			{Up: []*cppb.PathSegment{up1, up2}, Core: []*cppb.PathSegment{core}},
		},
	}
	srv := fake.Start()
	defer srv.Close()
	c, err := endhost.NewClient(srv.URL)
	require.NoError(t, err)

	t.Run("first page only", func(t *testing.T) {
		segs, err := c.ListSegments(context.Background(), ia111, ia110,
			endhost.ListSegmentsOptions{})
		require.NoError(t, err)
		assert.Len(t, segs.Up, 1)
		assert.Len(t, segs.Core, 1)
		assert.Empty(t, segs.Down)
	})

	t.Run("all pages without duplicates", func(t *testing.T) {
		segs, err := c.ListSegments(context.Background(), ia111, ia110,
			endhost.ListSegmentsOptions{MaxPages: 5, PageSize: 2})
		require.NoError(t, err)
		assert.Len(t, segs.Up, 2)
		assert.Len(t, segs.Core, 1)
		assert.Equal(t, 3, segs.Len())
	})

	reqs := fake.SegmentRequests()
	require.Len(t, reqs, 3)
	last := reqs[2]
	assert.Equal(t, uint64(ia111), last.GetSrcIsdAs())
	assert.Equal(t, uint64(ia110), last.GetDstIsdAs())
	assert.Equal(t, int32(2), last.GetPageSize())
	assert.Equal(t, "1", last.GetPageToken())
}

func TestListSegmentsEmpty(t *testing.T) {
	fake := &endhosttest.Server{}
	srv := fake.Start()
	defer srv.Close()
	c, err := endhost.NewClient(srv.URL)
	require.NoError(t, err)
	segs, err := c.ListSegments(context.Background(), ia111, ia120, endhost.ListSegmentsOptions{})
	require.NoError(t, err)
	assert.Zero(t, segs.Len())
}

func TestNewClientURL(t *testing.T) {
	_, err := endhost.NewClient("")
	assert.Error(t, err)
	_, err = endhost.NewClient("endhost.example.org:443")
	assert.NoError(t, err)
}
