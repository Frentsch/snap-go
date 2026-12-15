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

package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/frentsch/snap-go/endhost"
	"github.com/frentsch/snap-go/endhost/endhosttest"
	snapv1 "github.com/frentsch/snap-go/gen/anapaya/snap/v1"
	"github.com/frentsch/snap-go/gen/anapaya/snap/v1/snapv1connect"
	pb "github.com/frentsch/snap-go/gen/scion/endhost/v1"
)

type fakeSnapControl struct {
	snapv1connect.UnimplementedSnapControlHandler
	dataPlane string
}

func (f *fakeSnapControl) GetSnapDataPlaneAddress(
	_ context.Context,
	req *connect.Request[snapv1.GetSnapDataPlaneAddressRequest],
) (*connect.Response[snapv1.GetSnapDataPlaneAddressResponse], error) {
	if req.Header().Get("Authorization") != "Bearer "+testJWT {
		return nil, connect.NewError(connect.CodeUnauthenticated, nil)
	}
	return connect.NewResponse(&snapv1.GetSnapDataPlaneAddressResponse{
		Address:          f.dataPlane,
		SnapStaticX25519: make([]byte, 32),
	}), nil
}

func TestListSnaps(t *testing.T) {
	ia1 := addr.MustParseIA("1-ff00:0:1")
	ia2 := addr.MustParseIA("1-ff00:0:2")
	ia3 := addr.MustParseIA("2-ff00:0:3")

	control := serve(t)(snapv1connect.NewSnapControlHandler(
		&fakeSnapControl{dataPlane: "127.0.0.1:5000"}))
	const unreachable = "snap.invalid:443"

	snapsPB := func(entries ...*pb.Snap) *pb.ListUnderlaysResponse {
		return &pb.ListUnderlaysResponse{Snap: &pb.SnapUnderlay{Snaps: entries}}
	}
	apiA := (&endhosttest.Server{Token: testJWT, Underlays: snapsPB(
		&pb.Snap{Address: control, IsdAses: []uint64{uint64(ia1)}},
		&pb.Snap{Address: unreachable, IsdAses: []uint64{uint64(ia3)}},
	)}).Start()
	t.Cleanup(apiA.Close)
	apiB := (&endhosttest.Server{Token: testJWT, Underlays: snapsPB(
		&pb.Snap{Address: control, IsdAses: []uint64{uint64(ia1), uint64(ia2)}},
	)}).Start()
	t.Cleanup(apiB.Close)
	down := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(down.Close)

	discoveryURL := serveDiscovery(t, &fakeDiscovery{
		groups: [][]string{{apiA.URL}, {down.URL, apiB.URL}},
	})

	report, err := listSnaps(context.Background(), snapsConfig{
		discoveryURL: discoveryURL,
		tokenSource:  endhost.StaticToken(testJWT),
		dataPlane:    true,
	})
	require.NoError(t, err)

	assert.Equal(t, discoveryURL, report.Discovery)
	require.Len(t, report.APIs, 3)
	assert.Equal(t, apiReport{URL: apiA.URL, Group: 1, Snaps: 2}, report.APIs[0])
	assert.Equal(t, 2, report.APIs[1].Group)
	assert.NotEmpty(t, report.APIs[1].Error)
	assert.Equal(t, apiReport{URL: apiB.URL, Group: 2, Snaps: 1}, report.APIs[2])

	require.Len(t, report.Snaps, 2)
	s := report.Snaps[0]
	assert.Equal(t, control, s.Address)
	assert.Equal(t, []addr.IA{ia1, ia2}, s.IAs)
	assert.Equal(t, []string{"127.0.0.1"}, s.ControlIPs)
	assert.Equal(t, "127.0.0.1:5000", s.DataPlane)
	assert.Empty(t, s.DataPlaneError)
	assert.Equal(t, []string{apiA.URL, apiB.URL}, s.ListedBy)

	s = report.Snaps[1]
	assert.Equal(t, unreachable, s.Address)
	assert.Equal(t, []addr.IA{ia3}, s.IAs)
	assert.NotEmpty(t, s.ResolveError)
	assert.NotEmpty(t, s.DataPlaneError)
	assert.Equal(t, []string{apiA.URL}, s.ListedBy)

	var out bytes.Buffer
	printSnaps(&out, report, true)
	assert.Contains(t, out.String(), "Data plane:  127.0.0.1:5000")
	assert.Contains(t, out.String(), "ISD-AS:      1-ff00:0:1, 1-ff00:0:2")
}

func TestListSnapsWithoutToken(t *testing.T) {
	api := (&endhosttest.Server{Underlays: &pb.ListUnderlaysResponse{
		Snap: &pb.SnapUnderlay{Snaps: []*pb.Snap{{Address: "192.0.2.1:443"}}},
	}}).Start()
	t.Cleanup(api.Close)

	report, err := listSnaps(context.Background(), snapsConfig{
		endhostAPI: api.URL,
		dataPlane:  true,
	})
	require.NoError(t, err)
	assert.Empty(t, report.Discovery)
	require.Len(t, report.Snaps, 1)
	assert.Equal(t, []string{"192.0.2.1"}, report.Snaps[0].ControlIPs)
	assert.Empty(t, report.Snaps[0].DataPlane)
	assert.Empty(t, report.Snaps[0].DataPlaneError)

	var out bytes.Buffer
	printSnaps(&out, report, false)
	assert.Contains(t, out.String(), "(needs a token)")
}

func TestControlHost(t *testing.T) {
	for in, want := range map[string]string{
		"snap.example.org:443":         "snap.example.org",
		"https://snap.example.org:443": "snap.example.org",
		"http://127.0.0.1:8080/":       "127.0.0.1",
		"[2001:db8::1]:443":            "2001:db8::1",
		"snap.example.org":             "snap.example.org",
	} {
		assert.Equal(t, want, controlHost(in), in)
	}
}
