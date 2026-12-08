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
	"testing"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/daemon/types"
	"github.com/scionproto/scion/pkg/snet"
	snetpath "github.com/scionproto/scion/pkg/snet/path"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	ia111 = addr.MustParseIA("1-ff00:0:111")
	ia112 = addr.MustParseIA("1-ff00:0:112")
)

// fakeConnector returns fixed paths and AS information. Other methods are
// not implemented.
type fakeConnector struct {
	daemon.Connector
	paths []snet.Path
	mtu   uint16
}

func (f *fakeConnector) Paths(context.Context, addr.IA, addr.IA,
	types.PathReqFlags) ([]snet.Path, error) {
	return f.paths, nil
}

func (f *fakeConnector) ASInfo(_ context.Context, ia addr.IA) (types.ASInfo, error) {
	return types.ASInfo{IA: ia111, MTU: f.mtu}, nil
}

// otherPath is a path of another type than snetpath.Path.
type otherPath struct {
	snet.Path
	meta snet.PathMetadata
}

func (p otherPath) Metadata() *snet.PathMetadata { m := p.meta; return &m }

func TestSNAPConnectorPaths(t *testing.T) {
	router := &net.UDPAddr{IP: net.ParseIP("10.0.0.1"), Port: 30042}
	dataPlane := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 4433}
	path := func(mtu uint16) snetpath.Path {
		return snetpath.Path{Src: ia111, Dst: ia112, NextHop: router,
			Meta: snet.PathMetadata{MTU: mtu}}
	}
	inner := &fakeConnector{paths: []snet.Path{
		path(1472), path(1440), path(1280), path(0), snetpath.Path{Src: ia111, Dst: ia112},
		otherPath{meta: snet.PathMetadata{MTU: 9000}},
	}}
	c := newSNAPConnector(inner, dataPlane, 1440)

	paths, err := c.Paths(context.Background(), ia112, ia111, types.PathReqFlags{})
	require.NoError(t, err)
	require.Len(t, paths, 6)
	for i, want := range []uint16{1440, 1440, 1280, 1440, 1440, 1440} {
		assert.Equal(t, want, paths[i].Metadata().MTU, "path %d", i)
		assert.Equal(t, dataPlane.String(), paths[i].UnderlayNextHop().String(), "path %d", i)
	}
	// Paths of the connectors keep their type; others are wrapped.
	assert.IsType(t, snetpath.Path{}, paths[0])
	assert.IsType(t, snapPath{}, paths[5])

	// The inner connector's paths are not changed.
	assert.Equal(t, uint16(1472), inner.paths[0].Metadata().MTU)
	assert.Equal(t, router.String(), inner.paths[0].UnderlayNextHop().String())
	assert.Equal(t, uint16(9000), inner.paths[5].Metadata().MTU)
}

func TestSNAPConnectorASInfo(t *testing.T) {
	dataPlane := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 4433}
	for inner, want := range map[uint16]uint16{1472: 1440, 1280: 1280, 0: 1440} {
		c := newSNAPConnector(&fakeConnector{mtu: inner}, dataPlane, 1440)
		info, err := c.ASInfo(context.Background(), 0)
		require.NoError(t, err)
		assert.Equal(t, want, info.MTU, "AS MTU %d", inner)
	}
}
