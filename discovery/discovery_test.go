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

package discovery_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frentsch/snap-go/discovery"
	discoveryv1 "github.com/frentsch/snap-go/gen/endhost/discovery/v1"
	"github.com/frentsch/snap-go/gen/endhost/discovery/v1/discoveryv1connect"
)

type fakeDiscovery struct {
	discoveryv1connect.UnimplementedEndhostApiDiscoveryServiceHandler
	groups [][]string
	err    error
	auth   atomic.Value
}

func (f *fakeDiscovery) GetEndhostApis(
	_ context.Context,
	req *connect.Request[discoveryv1.RpcGetEndhostApisRequest],
) (*connect.Response[discoveryv1.RpcGetEndhostApisResponse], error) {
	f.auth.Store(req.Header().Get("Authorization"))
	if f.err != nil {
		return nil, f.err
	}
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

func startDiscovery(t *testing.T, f *fakeDiscovery) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(discoveryv1connect.NewEndhostApiDiscoveryServiceHandler(f))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestEndhostAPIs(t *testing.T) {
	f := &fakeDiscovery{groups: [][]string{
		{"https://a1.example.org:5001/", "https://a2.example.org:5001/"},
		{},
		{"http://b.example.org/", "http://127.0.0.1:5001/", "http://[::1]:5001"},
		{"ftp://c.example.org"},
	}}
	c, err := discovery.NewClient(startDiscovery(t, f) + "/")
	require.NoError(t, err)
	groups, err := c.EndhostAPIs(context.Background())
	require.NoError(t, err)
	assert.Equal(t, [][]string{
		{"https://a1.example.org:5001/", "https://a2.example.org:5001/"},
		{"http://127.0.0.1:5001/", "http://[::1]:5001"},
	}, groups)
	assert.Empty(t, f.auth.Load(), "the discovery request is not authenticated")
}

func TestEndhostAPIsNone(t *testing.T) {
	f := &fakeDiscovery{groups: [][]string{{}, {"http://b.example.org/"}}}
	c, err := discovery.NewClient(startDiscovery(t, f))
	require.NoError(t, err)
	_, err = c.EndhostAPIs(context.Background())
	assert.ErrorContains(t, err, "no usable endhost API")
}

func TestEndhostAPIsError(t *testing.T) {
	f := &fakeDiscovery{err: connect.NewError(connect.CodeUnavailable, errors.New("down"))}
	c, err := discovery.NewClient(startDiscovery(t, f))
	require.NoError(t, err)
	_, err = c.EndhostAPIs(context.Background())
	assert.Equal(t, connect.CodeUnavailable, connect.CodeOf(err))
}

func TestNewClient(t *testing.T) {
	_, err := discovery.NewClient("")
	assert.Error(t, err)
	_, err = discovery.NewClient("discovery.example.org")
	assert.NoError(t, err)
}

type closer struct{ closed atomic.Bool }

func (c *closer) Close() error {
	c.closed.Store(true)
	return nil
}

// outcome is the behavior of a fake API in the Select tests.
type outcome struct {
	delay time.Duration
	fail  bool
}

func trier(
	outcomes map[string]outcome,
	tried *sync.Map,
	vals map[string]*closer,
) func(context.Context, string) (*closer, error) {
	return func(ctx context.Context, u string) (*closer, error) {
		tried.Store(u, true)
		o := outcomes[u]
		select {
		case <-time.After(o.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if o.fail {
			return nil, errors.New("failed")
		}
		return vals[u], nil
	}
}

func TestSelect(t *testing.T) {
	ms := time.Millisecond
	testCases := map[string]struct {
		groups   [][]string
		outcomes map[string]outcome
		cfg      discovery.SelectConfig
		want     string
		notTried []string
		closed   []string
	}{
		"first group": {
			groups:   [][]string{{"a"}, {"b"}},
			outcomes: map[string]outcome{"a": {}, "b": {}},
			want:     "a",
			notTried: []string{"b"},
		},
		"fallback after failure without waiting": {
			groups:   [][]string{{"a"}, {"b"}},
			outcomes: map[string]outcome{"a": {fail: true}, "b": {}},
			cfg:      discovery.SelectConfig{GroupDelay: time.Hour},
			want:     "b",
		},
		"slow group is overtaken after the delay": {
			groups: [][]string{{"a"}, {"b"}},
			outcomes: map[string]outcome{
				"a": {delay: time.Hour},
				"b": {},
			},
			cfg:  discovery.SelectConfig{GroupDelay: 10 * ms},
			want: "b",
		},
		"earlier group wins if it answers first": {
			groups: [][]string{{"a"}, {"b"}},
			outcomes: map[string]outcome{
				"a": {delay: 100 * ms},
				"b": {delay: 300 * ms},
			},
			cfg:  discovery.SelectConfig{GroupDelay: 10 * ms},
			want: "a",
		},
		"max groups": {
			groups:   [][]string{{"a"}, {}, {"b"}, {"c"}},
			outcomes: map[string]outcome{"a": {fail: true}, "b": {fail: true}, "c": {}},
			cfg:      discovery.SelectConfig{MaxGroups: 2},
			notTried: []string{"c"},
		},
		"apis per group": {
			groups: [][]string{{"a", "b", "c"}},
			outcomes: map[string]outcome{
				"a": {fail: true}, "b": {fail: true}, "c": {fail: true},
			},
			cfg: discovery.SelectConfig{APIsPerGroup: 2},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			var tried sync.Map
			vals := map[string]*closer{}
			for u := range tc.outcomes {
				vals[u] = &closer{}
			}
			u, val, err := discovery.Select(context.Background(), tc.groups, tc.cfg,
				trier(tc.outcomes, &tried, vals))
			if tc.want == "" {
				require.Error(t, err)
				var apiErr discovery.APIError
				assert.ErrorAs(t, err, &apiErr)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.want, u)
				assert.Same(t, vals[tc.want], val)
				assert.False(t, val.closed.Load(), "the selected result is not closed")
			}
			for _, nt := range tc.notTried {
				_, ok := tried.Load(nt)
				assert.False(t, ok, "%s was tried", nt)
			}
			n := 0
			tried.Range(func(any, any) bool { n++; return true })
			if name == "apis per group" {
				assert.Equal(t, 2, n)
			}
		})
	}
}

func TestSelectClosesLateSuccess(t *testing.T) {
	a, b := &closer{}, &closer{}
	u, val, err := discovery.Select(context.Background(), [][]string{{"a"}, {"b"}},
		discovery.SelectConfig{GroupDelay: time.Millisecond},
		func(ctx context.Context, u string) (*closer, error) {
			if u == "a" {
				time.Sleep(20 * time.Millisecond)
				return a, nil
			}
			// b succeeds only after a has won and Select has canceled it.
			<-ctx.Done()
			return b, nil
		})
	require.NoError(t, err)
	assert.Equal(t, "a", u)
	assert.Same(t, a, val)
	assert.False(t, a.closed.Load())
	assert.True(t, b.closed.Load())
}

func TestSelectNoAPIs(t *testing.T) {
	_, _, err := discovery.Select(context.Background(), [][]string{{}}, discovery.SelectConfig{},
		func(context.Context, string) (int, error) { return 0, nil })
	assert.ErrorContains(t, err, "no endhost API")
}

func TestSelectCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := discovery.Select(ctx, [][]string{{"a"}, {"b"}}, discovery.SelectConfig{},
		func(ctx context.Context, _ string) (int, error) { return 0, ctx.Err() })
	assert.ErrorIs(t, err, context.Canceled)
}
