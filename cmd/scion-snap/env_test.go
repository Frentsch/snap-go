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
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/frentsch/snap-go/endhost"
	"github.com/frentsch/snap-go/endhost/endhosttest"
	pb "github.com/frentsch/snap-go/gen/scion/endhost/v1"
)

func newEnv(t *testing.T, flags []string, env map[string]string) *environment {
	t.Helper()
	// Keep the host's SCION configuration out of the tests.
	t.Setenv("SCION_DAEMON", "")
	for k, v := range env {
		t.Setenv(k, v)
	}
	var e environment
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	e.Register(fs)
	require.NoError(t, fs.Parse(flags))
	require.NoError(t, e.LoadExternalVars())
	return &e
}

func TestEnvironmentEndhostAPI(t *testing.T) {
	testCases := map[string]struct {
		flags []string
		env   map[string]string
		api   string
		token string
	}{
		"nothing set": {},
		"flag": {
			flags: []string{"--endhost-api", "https://flag.example.org"},
			api:   "https://flag.example.org",
		},
		"environment": {
			env: map[string]string{
				endhostAPIEnv:   "https://env.example.org",
				endhostTokenEnv: "secret",
			},
			api:   "https://env.example.org",
			token: "secret",
		},
		"flag overrides environment": {
			flags: []string{"--endhost-api", "https://flag.example.org"},
			env:   map[string]string{endhostAPIEnv: "https://env.example.org"},
			api:   "https://flag.example.org",
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, tc.flags, tc.env)
			assert.Equal(t, tc.api, e.EndhostAPI())
			ts, err := e.newTokenSource(context.Background())
			require.NoError(t, err)
			if tc.token == "" {
				assert.Nil(t, ts)
			} else {
				token, err := ts.Token(context.Background())
				require.NoError(t, err)
				assert.Equal(t, tc.token, token)
			}
			if tc.api != "" {
				assert.NoError(t, e.Validate())
			}
		})
	}
}

func TestEnvironmentUnderlayMode(t *testing.T) {
	testCases := map[string]struct {
		flags   []string
		env     map[string]string
		wantErr bool
	}{
		"default":     {},
		"flag":        {flags: []string{"--underlay", "snap"}},
		"environment": {env: map[string]string{underlayEnv: "udp"}},
		"flag overrides environment": {
			flags: []string{"--underlay", "auto"},
			env:   map[string]string{underlayEnv: "tcp"},
		},
		"invalid": {flags: []string{"--underlay", "tcp"}, wantErr: true},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, tc.flags, tc.env)
			// Without the endhost API, every valid mode except "snap" falls
			// back to the UDP underlay; "snap" is an error.
			_, _, err := e.Underlay(context.Background(), nil)
			if tc.wantErr {
				assert.ErrorContains(t, err, "invalid underlay")
			} else if e.underlay != "snap" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, "requires the endhost API")
			}
		})
	}
}

func TestEnvironmentConnectEndhostAPI(t *testing.T) {
	ia111 := addr.MustParseIA("1-ff00:0:111")
	fake := &endhosttest.Server{
		Token: "secret",
		Underlays: &pb.ListUnderlaysResponse{
			Udp: &pb.UdpUnderlay{LocalAses: []*pb.LocalAs{{IsdAs: uint64(ia111), Mtu: 1472}}},
		},
	}
	srv := fake.Start()
	defer srv.Close()

	t.Run("with token", func(t *testing.T) {
		e := newEnv(t, []string{"--endhost-api", srv.URL},
			map[string]string{endhostTokenEnv: "secret"})
		conn, err := e.Connect(context.Background())
		require.NoError(t, err)
		_, ok := conn.(endhost.Connector)
		assert.True(t, ok, "expected an endhost connector")
		ia, err := conn.LocalIA(context.Background())
		require.NoError(t, err)
		assert.Equal(t, ia111, ia)
	})
	t.Run("missing token", func(t *testing.T) {
		e := newEnv(t, []string{"--endhost-api", srv.URL}, nil)
		_, err := e.Connect(context.Background())
		assert.Error(t, err)
	})
}

func TestEnvironmentAAValidation(t *testing.T) {
	api := []string{"--endhost-api", "https://api.example.org"}
	testCases := map[string]struct {
		flags []string
		env   map[string]string
		want  string
	}{
		"API key and AA flag": {
			flags: append([]string{"--aa", "https://aa.example.org"}, api...),
			env:   map[string]string{apiKeyEnv: "aakey_x"},
		},
		"API key and AA environment": {
			flags: api,
			env:   map[string]string{apiKeyEnv: "aakey_x", aaURLEnv: "https://aa.example.org"},
		},
		"token and API key": {
			flags: append([]string{"--aa", "https://aa.example.org"}, api...),
			env:   map[string]string{apiKeyEnv: "aakey_x", endhostTokenEnv: "tok"},
			want:  "not both",
		},
		"API key without AA": {
			flags: api,
			env:   map[string]string{apiKeyEnv: "aakey_x"},
			want:  "requires --aa",
		},
		"token validity": {
			flags: append([]string{"--aa", "https://aa.example.org",
				"--aa-token-validity", "15m"}, api...),
			env: map[string]string{apiKeyEnv: "aakey_x"},
		},
		"token validity too short": {
			flags: append([]string{"--aa", "https://aa.example.org",
				"--aa-token-validity", "3m"}, api...),
			env:  map[string]string{apiKeyEnv: "aakey_x"},
			want: "between 15m0s and 24h0m0s",
		},
		"token validity too long": {
			flags: append([]string{"--aa", "https://aa.example.org",
				"--aa-token-validity", "48h"}, api...),
			env:  map[string]string{apiKeyEnv: "aakey_x"},
			want: "between 15m0s and 24h0m0s",
		},
		"token validity without AA": {
			flags: append([]string{"--aa-token-validity", "15m"}, api...),
			want:  "requires --aa",
		},
		"AA without API key": {
			flags: append([]string{"--aa", "https://aa.example.org"}, api...),
			want:  "requires the API key",
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, tc.flags, tc.env)
			err := e.Validate()
			if tc.want == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.want)
			}
		})
	}
}
