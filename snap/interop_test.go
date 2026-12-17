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
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon/types"
	"github.com/scionproto/scion/pkg/snet"

	"github.com/frentsch/snap-go/discovery"
	"github.com/frentsch/snap-go/endhost"
	"github.com/frentsch/snap-go/snap"
	"github.com/frentsch/snap-go/underlay"
)

// The interoperability tests run against a PocketSCION network with SNAPs;
// interop/go-client.sh starts one and sets the variables. They are skipped
// unless the first two are set, and parts of them without the others:
//
//	SNAP_INTEROP_ENDHOST_API  endhost API of the local AS, e.g. http://127.0.0.1:44377
//	SNAP_INTEROP_AA           PocketSCION AA, e.g. http://127.0.0.1:38475
//	SNAP_INTEROP_DISCOVERY    endhost API discovery service that lists the endhost API
//	SNAP_INTEROP_TOKEN_SHORT  a token that the SNAP accepts and that expires soon
//	SNAP_INTEROP_TOKEN_NEXT   a later token of the same subscription
//	SNAP_INTEROP_DST          destination AS with an echo responder (default 2-ff00:0:212)
//	SNAP_INTEROP_ECHO         IP of the echo responder (default 10.0.0.1)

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
		newPinger(ctx, t, client, token).ping(t, 7)
	})

	t.Run("invalid token", func(t *testing.T) {
		bad, err := snap.NewControlClient(underlays.Snaps[0].Address,
			snap.WithTokenSource(endhost.StaticToken("invalid")))
		require.NoError(t, err)
		_, err = bad.DataPlane(ctx)
		assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "%v", err)
	})

	t.Run("discovery", func(t *testing.T) {
		url := os.Getenv("SNAP_INTEROP_DISCOVERY")
		if url == "" {
			t.Skip("SNAP_INTEROP_DISCOVERY is not set")
		}
		dc, err := discovery.NewClient(url)
		require.NoError(t, err)
		groups, err := dc.EndhostAPIs(ctx)
		require.NoError(t, err)
		var urls []string
		for _, g := range groups {
			for _, u := range g {
				urls = append(urls, strings.TrimSuffix(u, "/"))
			}
		}
		assert.Contains(t, urls, strings.TrimSuffix(endhostURL, "/"))
	})
}

// TestPocketSCIONTokenRenewal checks that a tunnel outlives the token that its
// identity was first registered with.
func TestPocketSCIONTokenRenewal(t *testing.T) {
	endhostURL := os.Getenv("SNAP_INTEROP_ENDHOST_API")
	short, next := os.Getenv("SNAP_INTEROP_TOKEN_SHORT"), os.Getenv("SNAP_INTEROP_TOKEN_NEXT")
	if endhostURL == "" || short == "" || next == "" {
		t.Skip("SNAP_INTEROP_ENDHOST_API, SNAP_INTEROP_TOKEN_SHORT and " +
			"SNAP_INTEROP_TOKEN_NEXT are not set")
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	parts := strings.Split(short, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(payload, &claims))
	expiry := time.Unix(claims.Exp, 0)
	require.Positive(t, time.Until(expiry), "the short token has expired already")

	ctx, cancel := context.WithDeadline(context.Background(), expiry.Add(30*time.Second))
	defer cancel()
	token := newRenewingToken(short)
	client, err := endhost.NewClient(endhostURL, endhost.WithTokenSource(token))
	require.NoError(t, err)
	p := newPinger(ctx, t, client, token)
	p.ping(t, 1)
	token.renew(next)
	time.Sleep(time.Until(expiry.Add(2 * time.Second)))
	p.ping(t, 2)
}

// pinger sends SCMP echo requests through a SNAP tunnel.
type pinger struct {
	conn    snet.PacketConn
	replies chan snet.SCMPEchoReply
	path    snet.Path
	src     snet.SCIONAddress
	dst     snet.SCIONAddress
}

// newPinger opens a tunnel through the SNAP that the endhost API reports. It
// is closed at the end of the test.
func newPinger(ctx context.Context, t *testing.T, client *endhost.Client,
	token endhost.TokenSource) *pinger {

	dst := addr.MustParseIA(interopEnv(t, "SNAP_INTEROP_DST", "2-ff00:0:212"))
	echoHost := netip.MustParseAddr(interopEnv(t, "SNAP_INTEROP_ECHO", "10.0.0.1"))
	inner, err := endhost.NewConnector(ctx, client)
	require.NoError(t, err)
	// The SNAP underlay's connector sets the data plane as the next hop
	// and caps the path MTU at the tunnel's.
	snapDialer, conn, err := underlay.Select(ctx, inner, underlay.SNAP, token, 0)
	require.NoError(t, err)
	t.Cleanup(func() { snapDialer.(*snap.Dialer).Close() })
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
	t.Cleanup(func() { pconn.Close() })
	local := pconn.LocalAddr().(*net.UDPAddr)
	t.Logf("local SCION address: %s,%s", localIA, local)
	return &pinger{
		conn:    pconn,
		replies: replies,
		path:    paths[0],
		src:     snet.SCIONAddress{IA: localIA, Host: addr.HostIP(local.AddrPort().Addr().Unmap())},
		dst:     snet.SCIONAddress{IA: dst, Host: addr.HostIP(echoHost)},
	}
}

// ping sends an echo request and checks the reply.
func (p *pinger) ping(t *testing.T, seq uint16) {
	// The data plane routes replies by destination IP and port; for an
	// echo reply, the identifier is the port.
	id := uint16(p.conn.LocalAddr().(*net.UDPAddr).Port)
	pkt := &snet.Packet{PacketInfo: snet.PacketInfo{
		Destination: p.dst,
		Source:      p.src,
		Path:        p.path.Dataplane(),
		Payload: snet.SCMPEchoRequest{
			Identifier: id,
			SeqNumber:  seq,
			Payload:    []byte("hello over SNAP"),
		},
	}}
	require.NoError(t, p.conn.WriteTo(pkt, p.path.UnderlayNextHop()))

	require.NoError(t, p.conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	var reply snet.Packet
	var lastHop net.UDPAddr
	err := p.conn.ReadFrom(&reply, &lastHop)
	require.ErrorIs(t, err, errGotReply)
	r := <-p.replies
	assert.Equal(t, id, r.Identifier)
	assert.Equal(t, seq, r.SeqNumber)
	assert.Equal(t, "hello over SNAP", string(r.Payload))
	assert.Equal(t, p.dst.IA, reply.Source.IA)
}
