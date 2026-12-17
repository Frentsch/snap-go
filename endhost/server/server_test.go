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

package server_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/golang/mock/gomock"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/xtest/graph"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	seg "github.com/scionproto/scion/pkg/segment"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frentsch/snap-go/endhost/server"
	pb "github.com/frentsch/snap-go/gen/scion/endhost/v1"
	"github.com/frentsch/snap-go/gen/scion/endhost/v1/endhostv1connect"
)

var (
	ia111 = addr.MustParseIA("1-ff00:0:111")
	ia120 = addr.MustParseIA("1-ff00:0:120")
	ia130 = addr.MustParseIA("1-ff00:0:130")
	ia210 = addr.MustParseIA("2-ff00:0:210")
	ia211 = addr.MustParseIA("2-ff00:0:211")
)

type request struct{ src, dst addr.IA }

// fakeLookup answers segment requests from a table and records them.
type fakeLookup struct {
	mu       sync.Mutex
	answers  map[request]map[cppb.SegmentType][]*cppb.PathSegment
	requests []request
}

func (f *fakeLookup) Segments(_ context.Context, src, dst addr.IA,
) (map[cppb.SegmentType][]*cppb.PathSegment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, request{src, dst})
	a, ok := f.answers[request{src, dst}]
	if !ok {
		return nil, errors.New("no segments")
	}
	return a, nil
}

func (f *fakeLookup) sortedRequests() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]request(nil), f.requests...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].src != out[j].src {
			return out[i].src < out[j].src
		}
		return out[i].dst < out[j].dst
	})
	return out
}

func start(t *testing.T, cfg server.Config) (endhostv1connect.UnderlayServiceClient,
	endhostv1connect.SegmentsServiceClient) {

	t.Helper()
	hs, err := server.Handlers(cfg)
	require.NoError(t, err)
	mux := http.NewServeMux()
	for p, h := range hs {
		mux.Handle(p, h)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return endhostv1connect.NewUnderlayServiceClient(http.DefaultClient, srv.URL),
		endhostv1connect.NewSegmentsServiceClient(http.DefaultClient, srv.URL)
}

func TestListSegmentsNonCore(t *testing.T) {
	g := graph.NewDefaultGraph(gomock.NewController(t))
	pbSeg := func(ifs ...uint16) *cppb.PathSegment { return seg.PathSegmentToPB(g.Beacon(ifs)) }
	up120, up130 := pbSeg(graph.If_120_X_111_B), pbSeg(graph.If_130_B_111_A)
	down210 := pbSeg(graph.If_210_X_211_A)
	core := pbSeg(graph.If_210_X_110_X)
	const (
		up   = cppb.SegmentType_SEGMENT_TYPE_UP
		down = cppb.SegmentType_SEGMENT_TYPE_DOWN
		cor  = cppb.SegmentType_SEGMENT_TYPE_CORE
	)
	lookup := &fakeLookup{answers: map[request]map[cppb.SegmentType][]*cppb.PathSegment{
		{ia111, addr.MustIAFrom(1, 0)}: {up: {up120, up130}},
		{addr.MustIAFrom(2, 0), ia211}: {down: {down210}},
		{ia120, ia210}:                 {cor: {core}},
	}}
	_, segs := start(t, server.Config{IA: ia111, SnapControlURL: "http://snap", Lookup: lookup})

	rep, err := segs.ListSegments(context.Background(), connect.NewRequest(
		&pb.ListSegmentsRequest{SrcIsdAs: uint64(ia111), DstIsdAs: uint64(ia211)}))
	require.NoError(t, err)
	assert.Len(t, rep.Msg.UpSegments, 2)
	assert.Len(t, rep.Msg.DownSegments, 1)
	assert.Len(t, rep.Msg.CoreSegments, 1)
	assert.Empty(t, rep.Msg.NextPageToken)

	// Core segments from every local core to every destination core, and to
	// the destination itself in case it is a core AS.
	assert.Equal(t, []request{
		{ia111, addr.MustIAFrom(1, 0)},
		{ia120, ia210}, {ia120, ia211},
		{ia130, ia210}, {ia130, ia211},
		{addr.MustIAFrom(2, 0), ia211},
	}, lookup.sortedRequests())
}

func TestListSegmentsCoreAndLocal(t *testing.T) {
	lookup := &fakeLookup{}
	_, segs := start(t, server.Config{IA: ia120, Core: true, SnapControlURL: "http://snap",
		Lookup: lookup})

	// From a core AS: no up segments; failed requests leave segments out.
	rep, err := segs.ListSegments(context.Background(), connect.NewRequest(
		&pb.ListSegmentsRequest{SrcIsdAs: uint64(ia120), DstIsdAs: uint64(ia211)}))
	require.NoError(t, err)
	assert.Empty(t, rep.Msg.UpSegments)
	assert.Equal(t, []request{{ia120, ia211}, {addr.MustIAFrom(2, 0), ia211}},
		lookup.sortedRequests())

	// To the local AS: nothing to request.
	lookup.requests = nil
	_, err = segs.ListSegments(context.Background(), connect.NewRequest(
		&pb.ListSegmentsRequest{SrcIsdAs: uint64(ia120), DstIsdAs: uint64(ia120)}))
	require.NoError(t, err)
	assert.Empty(t, lookup.requests)

	for name, msg := range map[string]*pb.ListSegmentsRequest{
		"other source": {SrcIsdAs: uint64(ia111), DstIsdAs: uint64(ia211)},
		"wildcard dst": {SrcIsdAs: uint64(ia120), DstIsdAs: uint64(addr.MustIAFrom(2, 0))},
		"page token":   {SrcIsdAs: uint64(ia120), DstIsdAs: uint64(ia211), PageToken: "x"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := segs.ListSegments(context.Background(), connect.NewRequest(msg))
			assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
		})
	}
}

func TestListUnderlays(t *testing.T) {
	underlays, _ := start(t, server.Config{IA: ia111, SnapControlURL: "http://snap:1",
		Lookup: &fakeLookup{}})
	// Anapaya's client sends zero for all local ASes, and ours leaves the field
	// out.
	zero, isd, own := uint64(0), uint64(addr.MustIAFrom(ia111.ISD(), 0)), uint64(ia111)
	for _, isdAs := range []*uint64{nil, &zero, &isd, &own} {
		rep, err := underlays.ListUnderlays(context.Background(),
			connect.NewRequest(&pb.ListUnderlaysRequest{IsdAs: isdAs}))
		require.NoError(t, err)
		assert.Nil(t, rep.Msg.Udp)
		require.Len(t, rep.Msg.GetSnap().GetSnaps(), 1)
		snap := rep.Msg.GetSnap().GetSnaps()[0]
		assert.Equal(t, "http://snap:1", snap.Address)
		assert.Equal(t, []uint64{uint64(ia111)}, snap.IsdAses)
	}

	other := uint64(ia120)
	rep, err := underlays.ListUnderlays(context.Background(),
		connect.NewRequest(&pb.ListUnderlaysRequest{IsdAs: &other}))
	require.NoError(t, err)
	assert.Nil(t, rep.Msg.Snap)
}

func TestHandlersValidation(t *testing.T) {
	_, err := server.Handlers(server.Config{IA: ia111, SnapControlURL: "http://snap"})
	assert.Error(t, err)
}
