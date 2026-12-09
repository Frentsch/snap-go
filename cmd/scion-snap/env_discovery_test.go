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
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/frentsch/snap-go/endhost/endhosttest"
	aav1 "github.com/frentsch/snap-go/gen/anapaya/aa/v1"
	"github.com/frentsch/snap-go/gen/anapaya/aa/v1/aav1connect"
	discoveryv1 "github.com/frentsch/snap-go/gen/endhost/discovery/v1"
	"github.com/frentsch/snap-go/gen/endhost/discovery/v1/discoveryv1connect"
	pb "github.com/frentsch/snap-go/gen/scion/endhost/v1"
)

const testAPIKey = "aakey_test"

// testJWT is an unsigned JWT that expires in an hour.
var testJWT = func() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
		enc([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(time.Hour).Unix()))) + ".sig"
}()

type fakeAA struct {
	aav1connect.UnimplementedAuthServiceHandler
	discovery string
}

func (f *fakeAA) AuthenticateByKey(
	_ context.Context,
	req *connect.Request[aav1.AuthenticateByKeyRequest],
) (*connect.Response[aav1.AuthenticateByKeyResponse], error) {
	if req.Msg.ApiKey != testAPIKey {
		return nil, connect.NewError(connect.CodeUnauthenticated, nil)
	}
	rep := &aav1.AuthenticateByKeyResponse{SnapToken: testJWT}
	if f.discovery != "" {
		rep.Metadata = &aav1.Metadata{EndhostApiDiscoveryUrl: &f.discovery}
	}
	return connect.NewResponse(rep), nil
}

type fakeDiscovery struct {
	discoveryv1connect.UnimplementedEndhostApiDiscoveryServiceHandler
	groups [][]string
	calls  int
}

func (f *fakeDiscovery) GetEndhostApis(
	context.Context,
	*connect.Request[discoveryv1.RpcGetEndhostApisRequest],
) (*connect.Response[discoveryv1.RpcGetEndhostApisResponse], error) {
	f.calls++
	rep := &discoveryv1.RpcGetEndhostApisResponse{}
	for _, g := range f.groups {
		group := &discoveryv1.RpcEndhostApiGroup{}
		for _, a := range g {
			group.Apis = append(group.Apis, &discoveryv1.RpcEndhostApiInfo{Address: a})
		}
		rep.Groups = append(rep.Groups, group)
	}
	return connect.NewResponse(rep), nil
}

func serveDiscovery(t *testing.T, f *fakeDiscovery) string {
	t.Helper()
	return serve(t)(discoveryv1connect.NewEndhostApiDiscoveryServiceHandler(f))
}

func serveAA(t *testing.T, f *fakeAA) string {
	t.Helper()
	return serve(t)(aav1connect.NewAuthServiceHandler(f))
}

// serve returns a function that serves a connect handler and returns its URL.
func serve(t *testing.T) func(pattern string, h http.Handler) string {
	return func(pattern string, h http.Handler) string {
		mux := http.NewServeMux()
		mux.Handle(pattern, h)
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		return srv.URL
	}
}

func TestEnvironmentConnectDiscovery(t *testing.T) {
	ia111 := addr.MustParseIA("1-ff00:0:111")
	api := (&endhosttest.Server{
		Token: testJWT,
		Underlays: &pb.ListUnderlaysResponse{
			Udp: &pb.UdpUnderlay{LocalAses: []*pb.LocalAs{{IsdAs: uint64(ia111), Mtu: 1472}}},
		},
	}).Start()
	t.Cleanup(api.Close)
	// The first group has an endhost API that does not answer, so that the
	// second group is selected.
	down := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(down.Close)

	newDiscovery := func() (*fakeDiscovery, string) {
		f := &fakeDiscovery{groups: [][]string{{down.URL}, {api.URL + "/"}}}
		return f, serveDiscovery(t, f)
	}
	aaDiscovery, aaDiscoveryURL := newDiscovery()
	flagDiscovery, flagDiscoveryURL := newDiscovery()
	aaURL := serveAA(t, &fakeAA{discovery: aaDiscoveryURL})

	testCases := map[string]struct {
		flags []string
		env   map[string]string
		used  *fakeDiscovery
	}{
		"discovery URL from the AA": {
			flags: []string{"--aa", aaURL},
			env:   map[string]string{apiKeyEnv: testAPIKey},
			used:  aaDiscovery,
		},
		"flag overrides the AA": {
			flags: []string{"--aa", aaURL, "--endhost-discovery", flagDiscoveryURL},
			env:   map[string]string{apiKeyEnv: testAPIKey},
			used:  flagDiscovery,
		},
		"environment with a static token": {
			env: map[string]string{
				endhostDiscoveryEnv: flagDiscoveryURL,
				endhostTokenEnv:     testJWT,
			},
			used: flagDiscovery,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			aaDiscovery.calls, flagDiscovery.calls = 0, 0
			e := newEnv(t, tc.flags, tc.env)
			require.NoError(t, e.Validate())
			conn, err := e.Connect(context.Background())
			require.NoError(t, err)
			t.Cleanup(func() { conn.Close() })
			ia, err := conn.LocalIA(context.Background())
			require.NoError(t, err)
			assert.Equal(t, ia111, ia)
			assert.Equal(t, api.URL+"/", e.SelectedEndhostAPI())
			assert.Equal(t, 1, tc.used.calls)
			assert.Equal(t, 1, aaDiscovery.calls+flagDiscovery.calls)
		})
	}

	t.Run("configured endhost API needs no discovery", func(t *testing.T) {
		aaDiscovery.calls = 0
		e := newEnv(t, []string{"--aa", aaURL, "--endhost-api", api.URL},
			map[string]string{apiKeyEnv: testAPIKey})
		conn, err := e.Connect(context.Background())
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })
		assert.Equal(t, api.URL, e.SelectedEndhostAPI())
		assert.Zero(t, aaDiscovery.calls)
	})

	t.Run("no endhost API answers", func(t *testing.T) {
		f := &fakeDiscovery{groups: [][]string{{down.URL}}}
		url := serveDiscovery(t, f)
		e := newEnv(t, []string{"--endhost-discovery", url},
			map[string]string{endhostTokenEnv: testJWT})
		_, err := e.Connect(context.Background())
		assert.ErrorContains(t, err, down.URL)
	})
}

func TestEnvironmentValidateDiscovery(t *testing.T) {
	testCases := map[string]struct {
		flags []string
		env   map[string]string
		ok    bool
	}{
		"AA without endhost API": {
			flags: []string{"--aa", "https://aa.example.org"},
			env:   map[string]string{apiKeyEnv: testAPIKey},
			ok:    true,
		},
		"discovery flag": {
			flags: []string{"--endhost-discovery", "https://discovery.example.org"},
			ok:    true,
		},
		"discovery environment": {
			env: map[string]string{endhostDiscoveryEnv: "https://discovery.example.org"},
			ok:  true,
		},
		// Without an endhost API, the scion tool's checks apply. A static
		// token alone does not start discovery.
		"token only": {
			flags: []string{"--config-dir", t.TempDir()},
			env:   map[string]string{endhostTokenEnv: "tok"},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, tc.flags, tc.env)
			assert.Equal(t, tc.ok, e.useEndhostAPI())
			if tc.ok {
				assert.NoError(t, e.Validate())
			}
		})
	}
}
