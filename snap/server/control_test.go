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
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frentsch/snap-go/endhost"
	pb "github.com/frentsch/snap-go/gen/anapaya/snap/v1"
	"github.com/frentsch/snap-go/gen/anapaya/snap/v1/snapv1connect"
	"github.com/frentsch/snap-go/snap"
	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

type controlEnv struct {
	signer   signer
	registry *server.Registry
	url      string
}

func startControl(t *testing.T, dp server.DataPlaneResolver) *controlEnv {
	t.Helper()
	s := newSigner(t)
	reg := server.NewRegistry()
	path, h, err := server.NewControlHandler(server.ControlConfig{
		Verifier:  staticVerifier(t, s),
		Registry:  reg,
		DataPlane: dp,
	})
	require.NoError(t, err)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &controlEnv{signer: s, registry: reg, url: srv.URL}
}

func (e *controlEnv) token(t *testing.T, jti string, exp time.Time) string {
	c := v0Claims(exp)
	c["jti"] = jti
	return e.signer.sign(t, nil, c)
}

func (e *controlEnv) client(token string) snapv1connect.SnapControlClient {
	var opts []connect.ClientOption
	if token != "" {
		opts = append(opts, connect.WithInterceptors(connect.UnaryInterceptorFunc(
			func(next connect.UnaryFunc) connect.UnaryFunc {
				return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
					req.Header().Set("Authorization", "Bearer "+token)
					return next(ctx, req)
				}
			})))
	}
	return snapv1connect.NewSnapControlClient(http.DefaultClient, e.url, opts...)
}

var testDataPlane = server.StaticDataPlane{
	Address:   netip.MustParseAddrPort("192.0.2.1:4433"),
	StaticKey: ident(7),
}

func TestControlDataPlane(t *testing.T) {
	env := startControl(t, testDataPlane)
	c, err := snap.NewControlClient(env.url,
		snap.WithTokenSource(endhost.StaticToken(env.token(t, "jti", time.Now().Add(time.Hour)))))
	require.NoError(t, err)
	dp, err := c.DataPlane(context.Background())
	require.NoError(t, err)
	assert.Equal(t, testDataPlane.Address, dp.Address)
	assert.Equal(t, testDataPlane.StaticKey, dp.ServerKey)
	assert.Equal(t, env.url, dp.TunControlURL)
}

type resolverFunc func(netip.Addr) (server.DataPlane, error)

func (f resolverFunc) DataPlane(a netip.Addr) (server.DataPlane, error) { return f(a) }

func TestControlDataPlaneResolver(t *testing.T) {
	var client netip.Addr
	env := startControl(t, resolverFunc(func(a netip.Addr) (server.DataPlane, error) {
		client = a
		dp := server.DataPlane(testDataPlane)
		dp.TunControlAddress = "10.0.0.1:8080"
		return dp, nil
	}))
	tok := env.token(t, "jti", time.Now().Add(time.Hour))
	c, err := snap.NewControlClient(env.url, snap.WithTokenSource(endhost.StaticToken(tok)))
	require.NoError(t, err)
	dp, err := c.DataPlane(context.Background())
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("127.0.0.1"), client)
	assert.Equal(t, "https://10.0.0.1:8080", dp.TunControlURL)

	env2 := startControl(t, resolverFunc(func(netip.Addr) (server.DataPlane, error) {
		return server.DataPlane{}, errors.New("no data plane")
	}))
	_, err = env2.client(env2.token(t, "jti", time.Now().Add(time.Hour))).GetSnapDataPlaneAddress(
		context.Background(), connect.NewRequest(&pb.GetSnapDataPlaneAddressRequest{}))
	assert.Equal(t, connect.CodeUnavailable, connect.CodeOf(err))
}

func TestControlRegister(t *testing.T) {
	env := startControl(t, testDataPlane)
	exp := time.Now().Add(time.Hour)
	c, err := snap.NewControlClient(env.url,
		snap.WithTokenSource(endhost.StaticToken(env.token(t, "jti", exp))))
	require.NoError(t, err)
	psk, err := c.RegisterIdentity(context.Background(), ident(1))
	require.NoError(t, err)
	assert.Equal(t, make([]byte, 32), psk)
	assert.True(t, env.registry.Authorized(time.Now(), ident(1)))
	assert.True(t, env.registry.Authorized(exp.Add(-2*time.Second), ident(1)))
	assert.False(t, env.registry.Authorized(exp.Add(time.Second), ident(1)))
}

// TestControlRegisterSubscription checks that the subscription and limits of
// the token reach the registry, and that another subscription cannot take the
// identity.
func TestControlRegisterSubscription(t *testing.T) {
	env := startControl(t, testDataPlane)
	register := func(pssid string, limits any) error {
		c := v0Claims(time.Now().Add(time.Hour))
		c["jti"], c["pssid"], c[server.LimitsClaim] = "jti-"+pssid, pssid, limits
		client, err := snap.NewControlClient(env.url,
			snap.WithTokenSource(endhost.StaticToken(env.signer.sign(t, nil, c))))
		require.NoError(t, err)
		_, err = client.RegisterIdentity(context.Background(), ident(1))
		return err
	}
	require.NoError(t, register(testPSSID, map[string]any{"up_bps": 5000000, "tunnels": 2}))
	auth, ok := env.registry.Authorization(time.Now(), ident(1))
	require.True(t, ok)
	assert.Equal(t, testPSSID, auth.Account.ID())
	assert.Equal(t, snaptun.Limits{UpBPS: 5e6, DownBPS: 5e6, Tunnels: 2}, auth.Account.Limits())

	err := register("11111111-0fa9-4360-be74-dbeec7ab4f9a", map[string]any{"up_bps": 1})
	assert.Equal(t, connect.CodeAlreadyExists, connect.CodeOf(err))
	assert.Equal(t, uint64(5e6), auth.Account.Limits().UpBPS)
}

func TestControlUnauthenticated(t *testing.T) {
	env := startControl(t, testDataPlane)
	other := newSigner(t)
	for name, token := range map[string]string{
		"no token":  "",
		"wrong key": other.sign(t, nil, v0Claims(time.Now().Add(time.Hour))),
		"expired":   env.token(t, "jti", time.Now().Add(-time.Hour)),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := env.client(token).RegisterSnapTunIdentity(context.Background(),
				connect.NewRequest(&pb.RegisterSnapTunIdentityRequest{
					InitiatorStaticX25519: make([]byte, 32), PskShare: make([]byte, 32),
				}))
			assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
			_, err = env.client(token).GetSnapDataPlaneAddress(context.Background(),
				connect.NewRequest(&pb.GetSnapDataPlaneAddressRequest{}))
			assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
		})
	}

	// Not a bearer token.
	req, err := http.NewRequest(http.MethodPost,
		env.url+snapv1connect.SnapControlGetSnapDataPlaneAddressProcedure, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Basic abc")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Equal(t, 0, env.registry.Len())
}

func TestControlRegisterInvalid(t *testing.T) {
	env := startControl(t, testDataPlane)
	good := env.token(t, "jti", time.Now().Add(time.Hour))
	// Expired, but within the leeway: the token is accepted, but the
	// registration would have no lifetime.
	expired := env.token(t, "jti", time.Now().Add(-30*time.Second))
	for name, tc := range map[string]struct {
		token    string
		identity []byte
		psk      []byte
	}{
		"expired":         {expired, make([]byte, 32), make([]byte, 32)},
		"short identity":  {good, make([]byte, 31), make([]byte, 32)},
		"no psk share":    {good, make([]byte, 32), nil},
		"short psk share": {good, make([]byte, 32), make([]byte, 16)},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := env.client(tc.token).RegisterSnapTunIdentity(context.Background(),
				connect.NewRequest(&pb.RegisterSnapTunIdentityRequest{
					InitiatorStaticX25519: tc.identity, PskShare: tc.psk,
				}))
			assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
		})
	}
	assert.Equal(t, 0, env.registry.Len())
}

func TestNewControlHandlerValidation(t *testing.T) {
	v := staticVerifier(t, newSigner(t))
	for _, cfg := range []server.ControlConfig{
		{Registry: server.NewRegistry(), DataPlane: testDataPlane},
		{Verifier: v, DataPlane: testDataPlane},
		{Verifier: v, Registry: server.NewRegistry()},
	} {
		_, _, err := server.NewControlHandler(cfg)
		assert.Error(t, err)
	}
}

// TestSNAPServer runs the Go SNAP client against a control plane and a tunnel
// server that share the registry: the tunnel carries packets only while the
// client's identity is registered.
func TestSNAPServer(t *testing.T) {
	id, err := snaptun.NewIdentity()
	require.NoError(t, err)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	reg := server.NewRegistry()
	var tun *snaptun.Server
	ready := make(chan struct{})
	tun, err = snaptun.NewServer(conn, snaptun.ServerConfig{
		Identity:   id,
		Authorizer: reg,
		OnPacket: func(p snaptun.Peer, pkt []byte) {
			<-ready
			_ = tun.WritePacket(p.Remote, pkt)
		},
	})
	require.NoError(t, err)
	close(ready)
	t.Cleanup(func() { _ = tun.Close() })

	s := newSigner(t)
	path, h, err := server.NewControlHandler(server.ControlConfig{
		Verifier:  staticVerifier(t, s),
		Registry:  reg,
		DataPlane: server.StaticDataPlane{Address: tun.LocalAddr(), StaticKey: tun.PublicKey()},
	})
	require.NoError(t, err)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// The token expires in 2 to 3 seconds, and with it the registration.
	exp := time.Now().Add(3 * time.Second).Truncate(time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, err := snap.NewDialer(ctx, snap.Config{
		ControlURL:  srv.URL,
		TokenSource: endhost.StaticToken(s.sign(t, nil, v0Claims(exp))),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.Close() })
	tunnel, err := d.DialTunnel(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tunnel.Close() })

	echo := func() error {
		if err := tunnel.WritePacket([]byte("ping")); err != nil {
			return err
		}
		tunnel.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		buf := make([]byte, 100)
		n, err := tunnel.ReadPacket(buf)
		if err == nil && string(buf[:n]) != "ping" {
			err = errors.New("wrong echo")
		}
		return err
	}
	require.NoError(t, echo())
	require.Equal(t, 1, reg.Len())

	time.Sleep(time.Until(exp))
	require.Error(t, echo(), "the tunnel must not carry packets after the registration expired")
}
