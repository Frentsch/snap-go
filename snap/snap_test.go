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
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frentsch/snap-go/endhost"
	pb "github.com/frentsch/snap-go/gen/anapaya/snap/v1"
	"github.com/frentsch/snap-go/gen/anapaya/snap/v1/snapv1connect"
	"github.com/frentsch/snap-go/snap"
)

// fakeControl is a fake SNAP control plane.
type fakeControl struct {
	token   string
	address string
	key     []byte
	tunURL  string

	mu         sync.Mutex
	registered [][]byte
	// tokens are the bearer tokens of the successful registrations.
	tokens []string
	// attempts counts the registration requests.
	attempts int
	// failRegister is the number of registration requests that fail with
	// CodeUnavailable before requests succeed again.
	failRegister int
}

func (f *fakeControl) start(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.Handle(snapv1connect.NewSnapControlHandler(f))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func (f *fakeControl) auth(h http.Header) error {
	if f.token != "" && h.Get("Authorization") != "Bearer "+f.token {
		return connect.NewError(connect.CodeUnauthenticated, nil)
	}
	return nil
}

func (f *fakeControl) GetSnapDataPlaneAddress(
	_ context.Context,
	req *connect.Request[pb.GetSnapDataPlaneAddressRequest],
) (*connect.Response[pb.GetSnapDataPlaneAddressResponse], error) {
	if err := f.auth(req.Header()); err != nil {
		return nil, err
	}
	rep := &pb.GetSnapDataPlaneAddressResponse{Address: f.address, SnapStaticX25519: f.key}
	if f.tunURL != "" {
		rep.SnapTunControlAddress = &f.tunURL
	}
	return connect.NewResponse(rep), nil
}

func (f *fakeControl) RegisterSnapTunIdentity(
	_ context.Context,
	req *connect.Request[pb.RegisterSnapTunIdentityRequest],
) (*connect.Response[pb.RegisterSnapTunIdentityResponse], error) {
	if err := f.auth(req.Header()); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attempts++
	if f.failRegister > 0 {
		f.failRegister--
		return nil, connect.NewError(connect.CodeUnavailable, nil)
	}
	f.registered = append(f.registered, req.Msg.GetInitiatorStaticX25519())
	f.tokens = append(f.tokens, strings.TrimPrefix(req.Header().Get("Authorization"), "Bearer "))
	return connect.NewResponse(&pb.RegisterSnapTunIdentityResponse{
		PskShare: make([]byte, 32),
	}), nil
}

func key(b byte) []byte {
	k := make([]byte, 32)
	k[0] = b
	return k
}

func TestControlClientDataPlane(t *testing.T) {
	f := &fakeControl{token: "tok", address: "192.0.2.1:4433", key: key(7)}
	srv := f.start(t)
	ctx := context.Background()

	c, err := snap.NewControlClient(srv.URL, snap.WithTokenSource(endhost.StaticToken("tok")))
	require.NoError(t, err)
	dp, err := c.DataPlane(ctx)
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddrPort("192.0.2.1:4433"), dp.Address)
	assert.Equal(t, byte(7), dp.ServerKey[0])
	assert.Equal(t, srv.URL, dp.TunControlURL, "the control plane registers identities")

	bad, err := snap.NewControlClient(srv.URL, snap.WithTokenSource(endhost.StaticToken("x")))
	require.NoError(t, err)
	_, err = bad.DataPlane(ctx)
	assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
}

func TestControlClientDataPlaneValidation(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		f    *fakeControl
		want string
	}{
		"short key": {
			f:    &fakeControl{address: "192.0.2.1:4433", key: make([]byte, 31)},
			want: "wrong size",
		},
		"IPv6 address": {
			f:    &fakeControl{address: "[2001:db8::1]:4433", key: key(1)},
			want: "not IPv4",
		},
		"no port": {
			f:    &fakeControl{address: "192.0.2.1", key: key(1)},
			want: "parsing SNAP data plane address",
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := tc.f.start(t)
			c, err := snap.NewControlClient(srv.URL)
			require.NoError(t, err)
			_, err = c.DataPlane(ctx)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("host name", func(t *testing.T) {
		f := &fakeControl{address: "localhost:4433", key: key(1), tunURL: "tun.example.org"}
		srv := f.start(t)
		c, err := snap.NewControlClient(srv.URL)
		require.NoError(t, err)
		dp, err := c.DataPlane(ctx)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddrPort("127.0.0.1:4433"), dp.Address)
		assert.Equal(t, "https://tun.example.org", dp.TunControlURL)
	})
}

func TestNewDialerRegistersIdentity(t *testing.T) {
	f := &fakeControl{token: "tok", address: "192.0.2.1:4433", key: key(1)}
	srv := f.start(t)
	d, err := snap.NewDialer(context.Background(), snap.Config{
		ControlURL:  srv.URL,
		TokenSource: endhost.StaticToken("tok"),
	})
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddrPort("192.0.2.1:4433"), d.DataPlane().Address)
	f.mu.Lock()
	defer f.mu.Unlock()
	require.Len(t, f.registered, 1)
	assert.Len(t, f.registered[0], 32)
}

func TestNewDialerRetriesRegistration(t *testing.T) {
	f := &fakeControl{address: "192.0.2.1:4433", key: key(1), failRegister: 2}
	srv := f.start(t)
	d, err := snap.NewDialer(context.Background(), snap.Config{ControlURL: srv.URL})
	require.NoError(t, err)
	defer d.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	assert.Equal(t, 3, f.attempts)
	assert.Len(t, f.registered, 1)
}

func TestNewDialerRegistrationFailure(t *testing.T) {
	f := &fakeControl{address: "192.0.2.1:4433", key: key(1), failRegister: 1000}
	srv := f.start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	_, err := snap.NewDialer(ctx, snap.Config{ControlURL: srv.URL})
	require.Error(t, err)
	assert.Equal(t, connect.CodeUnavailable, connect.CodeOf(err))
	f.mu.Lock()
	defer f.mu.Unlock()
	assert.Equal(t, 2, f.attempts, "one retry after 1.2 s, then the context ends")
}

// renewingToken is a token source whose token the test replaces.
type renewingToken struct {
	mu      sync.Mutex
	token   string
	renewed chan struct{}
}

func newRenewingToken(token string) *renewingToken {
	return &renewingToken{token: token, renewed: make(chan struct{})}
}

func (r *renewingToken) Token(context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.token, nil
}

func (r *renewingToken) Renewed() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.renewed
}

func (r *renewingToken) renew(token string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.token = token
	close(r.renewed)
	r.renewed = make(chan struct{})
}

func TestDialerRegistersAgainAfterRenewal(t *testing.T) {
	f := &fakeControl{address: "192.0.2.1:4433", key: key(1)}
	srv := f.start(t)
	ts := newRenewingToken("t1")
	d, err := snap.NewDialer(context.Background(), snap.Config{
		ControlURL:  srv.URL,
		TokenSource: ts,
	})
	require.NoError(t, err)

	registrations := func() []string {
		f.mu.Lock()
		defer f.mu.Unlock()
		return append([]string(nil), f.tokens...)
	}
	assert.Equal(t, []string{"t1"}, registrations())

	ts.renew("t2")
	require.Eventually(t, func() bool { return len(registrations()) == 2 },
		2*time.Second, 10*time.Millisecond)
	ts.renew("t3")
	require.Eventually(t, func() bool { return len(registrations()) == 3 },
		2*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{"t1", "t2", "t3"}, registrations())
	f.mu.Lock()
	assert.Equal(t, f.registered[0], f.registered[2], "the identity stays the same")
	f.mu.Unlock()

	require.NoError(t, d.Close())
	ts.renew("t4")
	time.Sleep(100 * time.Millisecond)
	assert.Len(t, registrations(), 3, "no registration after Close")
}

func TestDialerRetriesRegistrationAfterRenewal(t *testing.T) {
	f := &fakeControl{address: "192.0.2.1:4433", key: key(1)}
	srv := f.start(t)
	ts := newRenewingToken("t1")
	d, err := snap.NewDialer(context.Background(), snap.Config{
		ControlURL:  srv.URL,
		TokenSource: ts,
	})
	require.NoError(t, err)
	defer d.Close()

	f.mu.Lock()
	f.failRegister = 1
	f.mu.Unlock()
	ts.renew("t2")
	require.Eventually(t, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.tokens) == 2
	}, 3*time.Second, 10*time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	assert.Equal(t, 3, f.attempts)
	assert.Equal(t, "t2", f.tokens[1])
}

func TestDialerCloseWithStaticToken(t *testing.T) {
	f := &fakeControl{address: "192.0.2.1:4433", key: key(1)}
	srv := f.start(t)
	d, err := snap.NewDialer(context.Background(), snap.Config{
		ControlURL:  srv.URL,
		TokenSource: endhost.StaticToken("tok"),
	})
	require.NoError(t, err)
	require.NoError(t, d.Close())
	require.NoError(t, d.Close(), "Close is idempotent")
}

func TestDialerMTU(t *testing.T) {
	f := &fakeControl{address: "192.0.2.1:4433", key: key(1)}
	srv := f.start(t)
	d, err := snap.NewDialer(context.Background(), snap.Config{ControlURL: srv.URL})
	require.NoError(t, err)
	defer d.Close()
	assert.Equal(t, uint16(1440), d.MTU(), "a 1500-byte link by default")

	d, err = snap.NewDialer(context.Background(), snap.Config{ControlURL: srv.URL, LinkMTU: 1280})
	require.NoError(t, err)
	defer d.Close()
	assert.Equal(t, uint16(1220), d.MTU())
}
