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

package snap_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon/types"
	"github.com/scionproto/scion/pkg/snet"

	"github.com/frentsch/snap-go/endhost"
	"github.com/frentsch/snap-go/snap"
	"github.com/frentsch/snap-go/underlay"
)

// The interoperability test runs against a PocketSCION network with SNAPs,
// for example the one of snap-interop/run-pocketscion.sh in the project
// repository. It is skipped unless these variables are set:
//
//	SNAP_INTEROP_ENDHOST_API  endhost API of the local AS, e.g. http://127.0.0.1:44377
//	SNAP_INTEROP_AA           PocketSCION AA, e.g. http://127.0.0.1:38475
//	SNAP_INTEROP_DST          destination AS with an echo responder (default 2-ff00:0:212)
//	SNAP_INTEROP_ECHO         IP of the echo responder (default 10.0.0.1)
//

func interopEnv(t *testing.T, key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// pocketSCIONToken gets a SNAP token from the PocketSCION AA.
func pocketSCIONToken(ctx context.Context, t *testing.T, aa string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(aa, "/")+"/api/v1/snap-token", nil)
	require.NoError(t, err)
	rep, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer rep.Body.Close()
	require.Equal(t, http.StatusOK, rep.StatusCode)
	var body struct {
		SnapToken string `json:"snap_token"`
	}
	require.NoError(t, json.NewDecoder(rep.Body).Decode(&body))
	require.NotEmpty(t, body.SnapToken)
	return body.SnapToken
}

type echoHandler struct {
	replies chan snet.SCMPEchoReply
}

var errGotReply = errors.New("got echo reply")

func (h echoHandler) Handle(pkt *snet.Packet) error {
	if r, ok := pkt.Payload.(snet.SCMPEchoReply); ok {
		h.replies <- r
		return errGotReply
	}
	return nil
}

func TestPocketSCIONInterop(t *testing.T) {
	endhostURL := os.Getenv("SNAP_INTEROP_ENDHOST_API")
	aaURL := os.Getenv("SNAP_INTEROP_AA")
	if endhostURL == "" || aaURL == "" {
		t.Skip("SNAP_INTEROP_ENDHOST_API and SNAP_INTEROP_AA are not set")
	}
	dst := addr.MustParseIA(interopEnv(t, "SNAP_INTEROP_DST", "2-ff00:0:212"))
	echoHost := netip.MustParseAddr(interopEnv(t, "SNAP_INTEROP_ECHO", "10.0.0.1"))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	token := endhost.StaticToken(pocketSCIONToken(ctx, t, aaURL))

	// Discover the SNAP of the local AS through the endhost API.
	client, err := endhost.NewClient(endhostURL, endhost.WithTokenSource(token))
	require.NoError(t, err)
	underlays, err := client.ListUnderlays(ctx, 0)
	require.NoError(t, err)
	require.NotEmpty(t, underlays.Snaps, "the endhost API reports no SNAP")
	t.Logf("SNAP control plane: %s", underlays.Snaps[0].Address)

	// Get the data plane and register the identity.
	dialer, err := snap.NewDialer(ctx, snap.Config{
		ControlURL:  underlays.Snaps[0].Address,
		TokenSource: token,
	})
	require.NoError(t, err)
	dp := dialer.DataPlane()
	t.Logf("SNAP data plane: %s", dp.Address)

	t.Run("tunnel", func(t *testing.T) {
		tun, err := dialer.DialTunnel(ctx, nil)
		require.NoError(t, err)
		defer tun.Close()
		t.Logf("assigned address: %s", tun.LocalAddr())
		// The data plane assigns the address it observes. On this host,
		// there is no NAT between the client and the data plane.
		assert.Equal(t, tun.Conn().LocalAddr().(*net.UDPAddr).Port, int(tun.LocalAddr().Port()))
	})

	t.Run("SCMP echo through snet", func(t *testing.T) {
		inner, err := endhost.NewConnector(ctx, client)
		require.NoError(t, err)
		// The SNAP underlay's connector sets the data plane as the next hop
		// and caps the path MTU at the tunnel's.
		snapDialer, conn, err := underlay.Select(ctx, inner, underlay.SNAP, token, 0)
		require.NoError(t, err)
		defer snapDialer.(*snap.Dialer).Close()
		localIA, err := conn.LocalIA(ctx)
		require.NoError(t, err)
		paths, err := conn.Paths(ctx, dst, 0, types.PathReqFlags{})
		require.NoError(t, err)
		require.NotEmpty(t, paths)
		t.Logf("path: %s", paths[0])
		assert.LessOrEqual(t, paths[0].Metadata().MTU, uint16(1440))

		replies := make(chan snet.SCMPEchoReply, 1)
		network := &snet.SCIONNetwork{
			Topology: snet.Topology{
				LocalIA:   localIA,
				PortRange: snet.TopologyPortRange{Start: 1, End: 65535},
				Interface: func(uint16) (netip.AddrPort, bool) { return netip.AddrPort{}, false },
			},
			SCMPHandler: echoHandler{replies: replies},
			Underlay:    snapDialer.(*snap.Dialer),
		}
		pconn, err := network.OpenRaw(ctx, nil)
		require.NoError(t, err)
		defer pconn.Close()
		local := pconn.LocalAddr().(*net.UDPAddr)
		t.Logf("local SCION address: %s,%s", localIA, local)

		// The data plane routes replies by destination IP and port; for an
		// echo reply, the identifier is the port.
		pkt := &snet.Packet{PacketInfo: snet.PacketInfo{
			Destination: snet.SCIONAddress{IA: dst, Host: addr.HostIP(echoHost)},
			Source: snet.SCIONAddress{
				IA:   localIA,
				Host: addr.HostIP(local.AddrPort().Addr().Unmap()),
			},
			Path: paths[0].Dataplane(),
			Payload: snet.SCMPEchoRequest{
				Identifier: uint16(local.Port),
				SeqNumber:  7,
				Payload:    []byte("hello over SNAP"),
			},
		}}
		require.NoError(t, pconn.WriteTo(pkt, paths[0].UnderlayNextHop()))

		require.NoError(t, pconn.SetReadDeadline(time.Now().Add(5*time.Second)))
		var reply snet.Packet
		var lastHop net.UDPAddr
		err = pconn.ReadFrom(&reply, &lastHop)
		require.ErrorIs(t, err, errGotReply)
		r := <-replies
		assert.Equal(t, uint16(local.Port), r.Identifier)
		assert.Equal(t, uint16(7), r.SeqNumber)
		assert.Equal(t, "hello over SNAP", string(r.Payload))
		assert.Equal(t, dst, reply.Source.IA)
	})
}
