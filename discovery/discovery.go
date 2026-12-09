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

// Package discovery finds the endhost APIs that a host can use, through
// Anapaya's endhost API discovery service.
//
// The discovery service lists the endhost APIs in groups, ordered by
// priority. The APIs of a group offer the same data, so that a client can fail
// over between them. A client has to reconnect to the SNAPs to fail over to
// another group.
//
// A host with an API key gets the URL of its discovery service from the AA
// (aa.TokenSource.DiscoveryURL). Without one, it uses the global discovery
// service at GlobalURL. The discovery service needs no authentication.
//
// The behavior and the timing follow scion-stack of Anapaya's scion-sdk
// (ea_source.rs and stack/builder/priority_connect.rs).
package discovery

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	"github.com/scionproto/scion/pkg/private/serrors"

	discoveryv1 "github.com/frentsch/snap-go/gen/endhost/discovery/v1"
	"github.com/frentsch/snap-go/gen/endhost/discovery/v1/discoveryv1connect"
)

const (
	// GlobalURL is the global endhost API discovery service of Anapaya.
	GlobalURL = "https://discovery.scion.anapaya.net"

	// DefaultMaxGroups is the number of groups that Select tries.
	DefaultMaxGroups = 5
	// DefaultAPIsPerGroup is the number of APIs per group that Select tries
	// in parallel.
	DefaultAPIsPerGroup = 2
	// DefaultGroupDelay is the delay after which Select starts on the next
	// group, if the earlier group has neither failed completely nor succeeded.
	DefaultGroupDelay = 500 * time.Millisecond

	requestTimeout = 30 * time.Second
)

// Client is a client of the endhost API discovery service. It is safe for
// concurrent use.
type Client struct {
	client discoveryv1connect.EndhostApiDiscoveryServiceClient
}

// ClientOption configures a Client.
type ClientOption func(*clientOptions)

type clientOptions struct {
	httpClient connect.HTTPClient
}

// WithHTTPClient sets the HTTP client. The default is an HTTP client with a
// 30-second timeout.
func WithHTTPClient(c connect.HTTPClient) ClientOption {
	return func(o *clientOptions) {
		o.httpClient = c
	}
}

// NewClient creates a client for the discovery service at baseURL. A URL
// without a scheme uses "https".
func NewClient(baseURL string, opts ...ClientOption) (*Client, error) {
	o := clientOptions{httpClient: &http.Client{Timeout: requestTimeout}}
	for _, opt := range opts {
		opt(&o)
	}
	if baseURL == "" {
		return nil, serrors.New("empty endhost API discovery URL")
	}
	if !strings.Contains(baseURL, "://") {
		baseURL = "https://" + baseURL
	}
	baseURL = strings.TrimSuffix(baseURL, "/")
	if _, err := url.Parse(baseURL); err != nil {
		return nil, serrors.Wrap("parsing endhost API discovery URL", err)
	}
	return &Client{
		client: discoveryv1connect.NewEndhostApiDiscoveryServiceClient(o.httpClient, baseURL),
	}, nil
}

// EndhostAPIs returns the URLs of the endhost APIs in groups, ordered by
// priority. It leaves out empty groups and the URLs that are not https, or
// http to a loopback host, because the client sends its token to them.
func (c *Client) EndhostAPIs(ctx context.Context) ([][]string, error) {
	rep, err := c.client.GetEndhostApis(ctx,
		connect.NewRequest(&discoveryv1.RpcGetEndhostApisRequest{}))
	if err != nil {
		return nil, serrors.Wrap("endhost API discovery", err)
	}
	var groups [][]string
	var invalid []string
	for _, g := range rep.Msg.GetGroups() {
		var group []string
		for _, api := range g.GetApis() {
			if err := checkAPIURL(api.GetAddress()); err != nil {
				invalid = append(invalid, api.GetAddress())
				continue
			}
			group = append(group, api.GetAddress())
		}
		if len(group) > 0 {
			groups = append(groups, group)
		}
	}
	if len(groups) == 0 {
		return nil, serrors.New("endhost API discovery returned no usable endhost API",
			"invalid", invalid)
	}
	return groups, nil
}

// checkAPIURL checks that an endhost API URL is https, or http to a loopback
// host.
func checkAPIURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	host := u.Hostname()
	loopback := strings.EqualFold(host, "localhost")
	if ip := net.ParseIP(host); ip != nil {
		loopback = ip.IsLoopback()
	}
	switch {
	case u.Scheme == "https" && host != "":
		return nil
	case u.Scheme == "http" && loopback:
		return nil
	default:
		return errors.New("not https, or http to a loopback host")
	}
}

// SelectConfig configures Select. Zero values use the defaults.
type SelectConfig struct {
	// MaxGroups is the number of groups to try, the first ones.
	MaxGroups int
	// APIsPerGroup is the number of APIs per group, chosen at random, that
	// are tried in parallel.
	APIsPerGroup int
	// GroupDelay is the delay per group: the APIs of group k are tried after
	// k*GroupDelay, or as soon as all tried APIs of group k-1 have failed.
	// They are not tried once an API has succeeded.
	GroupDelay time.Duration
}

// APIError is the failure of one endhost API in Select.
type APIError struct {
	URL string
	Err error
}

func (e APIError) Error() string {
	return e.URL + ": " + e.Err.Error()
}

func (e APIError) Unwrap() error {
	return e.Err
}

// Select tries the endhost APIs of groups with try and returns the URL and
// the result of the first API that succeeds. It starts on the groups in their
// order, but does not wait more than GroupDelay per group for an earlier group.
// Once an API succeeds, Select cancels the context of the other tries; try
// must not use its context after it returns. The results of other tries that
// succeed anyway are closed if they implement io.Closer.
//
// If every try fails, Select returns all the errors joined, each as an
// APIError.
func Select[T any](
	ctx context.Context,
	groups [][]string,
	cfg SelectConfig,
	try func(ctx context.Context, url string) (T, error),
) (string, T, error) {
	var zero T
	if cfg.MaxGroups <= 0 {
		cfg.MaxGroups = DefaultMaxGroups
	}
	if cfg.APIsPerGroup <= 0 {
		cfg.APIsPerGroup = DefaultAPIsPerGroup
	}
	if cfg.GroupDelay <= 0 {
		cfg.GroupDelay = DefaultGroupDelay
	}
	var sample [][]string
	for _, g := range groups {
		if len(sample) == cfg.MaxGroups {
			break
		}
		if len(g) == 0 {
			continue
		}
		g = append([]string(nil), g...)
		rand.Shuffle(len(g), func(i, j int) { g[i], g[j] = g[j], g[i] })
		sample = append(sample, g[:min(len(g), cfg.APIsPerGroup)])
	}
	if len(sample) == 0 {
		return "", zero, serrors.New("no endhost API to try")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		url string
		val T
		err error
	}
	results := make(chan result)
	// failed[k] is closed when all tries of group k have failed.
	failed := make([]chan struct{}, len(sample))
	for k := range failed {
		failed[k] = make(chan struct{})
	}
	var wg sync.WaitGroup
	for k, group := range sample {
		var remaining atomic.Int32
		remaining.Store(int32(len(group)))
		for _, u := range group {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := result{url: u}
				defer func() {
					if r.err != nil && remaining.Add(-1) == 0 {
						close(failed[k])
					}
					results <- r
				}()
				if k > 0 {
					timer := time.NewTimer(time.Duration(k) * cfg.GroupDelay)
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-failed[k-1]:
					case <-ctx.Done():
						r.err = ctx.Err()
						return
					}
				}
				r.val, r.err = try(ctx, u)
			}()
		}
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	var errs []error
	var winner *result
	for r := range results {
		switch {
		case r.err != nil:
			if winner == nil {
				errs = append(errs, APIError{URL: r.url, Err: r.err})
			}
		case winner == nil:
			winner = &r
			cancel()
		default:
			if c, ok := any(r.val).(io.Closer); ok {
				_ = c.Close()
			}
		}
	}
	if winner == nil {
		return "", zero, serrors.Wrap("no endhost API answered", errors.Join(errs...))
	}
	return winner.url, winner.val, nil
}
