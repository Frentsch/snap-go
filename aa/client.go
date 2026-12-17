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

// Package aa gets SNAP tokens from the Anapaya AA (authentication and
// authorization service) in exchange for an API key.
//
// The API key is the long-lived credential of a host. The SNAP tokens that
// the AA issues for it are short-lived JWTs. A host authenticates with a SNAP
// token at the endhost API and at the SNAP control plane. The registration of
// the host's tunnel identity at the SNAP expires with the token that was used
// for it, so the host has to renew the token and register its identity again
// before the token expires. TokenSource renews the token; snap.Dialer
// registers the identity again after each renewal.
//
// The behavior and the timing follow the Rust client of Anapaya's scion-sdk
// (crates anapaya-aa-client and reqwest-connect-rpc).
package aa

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/scionproto/scion/pkg/private/serrors"

	aav1 "github.com/frentsch/snap-go/gen/anapaya/aa/v1"
	"github.com/frentsch/snap-go/gen/anapaya/aa/v1/aav1connect"
)

// requestTimeout bounds each request to the AA, as in the Rust client.
const requestTimeout = 30 * time.Second

// Result is the answer of the AA to an authentication.
type Result struct {
	// SnapToken is the signed SNAP token, a JWT.
	SnapToken string
	// DiscoveryURL is the URL of the endhost API discovery service for the
	// authenticated user. It is empty if the AA sent none.
	DiscoveryURL string
}

// Client is a client of the AA's AuthService. It is safe for concurrent use.
type Client struct {
	client aav1connect.AuthServiceClient
}

// ClientOption configures a Client.
type ClientOption func(*clientOptions)

type clientOptions struct {
	httpClient *http.Client
}

// WithHTTPClient sets the HTTP client. The client uses a copy of it that
// follows no redirect, because the requests carry the API key. The default
// is an HTTP client with a 30-second timeout.
func WithHTTPClient(c *http.Client) ClientOption {
	return func(o *clientOptions) {
		o.httpClient = c
	}
}

// NewClient creates a client for the AA at baseURL. A URL without a scheme
// uses "https". The URL has to be https, or http to a loopback host, because
// the requests carry the API key.
func NewClient(baseURL string, opts ...ClientOption) (*Client, error) {
	o := clientOptions{httpClient: &http.Client{Timeout: requestTimeout}}
	for _, opt := range opts {
		opt(&o)
	}
	if baseURL == "" {
		return nil, serrors.New("empty AA URL")
	}
	if !strings.Contains(baseURL, "://") {
		baseURL = "https://" + baseURL
	}
	baseURL = strings.TrimSuffix(baseURL, "/")
	if err := CheckURL(baseURL); err != nil {
		return nil, err
	}
	hc := *o.httpClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &Client{client: aav1connect.NewAuthServiceClient(&hc, baseURL)}, nil
}

// CheckURL checks that the AA URL is https, or http to a loopback host.
func CheckURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return serrors.Wrap("parsing AA URL", err)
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
		return serrors.New("the AA URL has to be https, or http to a loopback host",
			"url", rawURL)
	}
}

// AuthenticateByKey exchanges the API key for a SNAP token. deviceID
// identifies the device. validity is the requested lifetime of the token in
// seconds; 0 requests the default of the AA, and the AA clamps other values to
// its range. For Anapaya's AA these are 3600 and [900, 86400].
func (c *Client) AuthenticateByKey(
	ctx context.Context,
	apiKey string,
	deviceID string,
	validity int32,
) (Result, error) {
	rep, err := c.client.AuthenticateByKey(ctx, connect.NewRequest(&aav1.AuthenticateByKeyRequest{
		ApiKey:            apiKey,
		DeviceId:          deviceID,
		RequestedValidity: validity,
	}))
	if err != nil {
		return Result{}, serrors.Wrap("AA authenticate-by-key", err)
	}
	return Result{
		SnapToken:    rep.Msg.GetSnapToken(),
		DiscoveryURL: rep.Msg.GetMetadata().GetEndhostApiDiscoveryUrl(),
	}, nil
}

// IsTransient returns whether a failure to get a token is transient, so that
// asking again later may help. A rejected API key or an answer that is not a
// usable token is permanent.
func IsTransient(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errExpInThePast) {
		// The expiry is compared with the local clock. A clock that is
		// behind makes a valid token look expired, which resolves itself once
		// the clock is corrected.
		return true
	}
	var ce *connect.Error
	if errors.As(err, &ce) {
		switch ce.Code() {
		case connect.CodeUnavailable, connect.CodeDeadlineExceeded,
			connect.CodeResourceExhausted, connect.CodeAborted:
			return true
		}
		return false
	}
	return false
}
