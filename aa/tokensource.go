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

package aa

import (
	"context"
	"sync"
	"time"

	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
)

// The timing of the renewal. The values are the defaults of the Rust
// RefreshTokenSource.
const (
	// RefreshThreshold is how long before the token expires it is renewed.
	RefreshThreshold = 60 * time.Second
	// RefreshRetryDelay is the delay after a failed renewal.
	RefreshRetryDelay = 5 * time.Second
	// MinTokenLifetime is the remaining lifetime below which a token is not
	// used. A renewal that yields such a token counts as failed; a token
	// that gets this close to expiry while renewals fail is withdrawn.
	MinTokenLifetime = 10 * time.Second
)

// The range of token lifetimes that are useful to request. An AA clamps requests
// to its own range, which can be narrower: the minimum of Anapaya's AA is 15m.
// Tokens much shorter than MinValidity would be renewed without a pause, since
// they are renewed RefreshThreshold before they expire.
const (
	MinValidity = 2 * time.Minute
	MaxValidity = 24 * time.Hour
)

// DefaultDeviceID is the device ID that the Rust client bindings send if the
// application sets none.
const DefaultDeviceID = "no-device-id"

// TokenSource provides SNAP tokens that it gets from the AA with an API key.
// It renews the token in the background shortly before it expires. It
// implements endhost.TokenSource and snap.RenewingTokenSource. It is safe for
// concurrent use.
type TokenSource struct {
	client   *Client
	apiKey   string
	deviceID string
	validity int32

	refreshThreshold time.Duration
	retryDelay       time.Duration
	minLifetime      time.Duration

	cancel context.CancelFunc
	done   chan struct{}

	mu           sync.Mutex
	token        string
	expiresAt    time.Time
	err          error
	discoveryURL string
	renewed      chan struct{}
	closed       bool
}

// TokenSourceOption configures a TokenSource.
type TokenSourceOption func(*TokenSource)

// WithDeviceID sets the device ID that is sent to the AA. The default is
// DefaultDeviceID.
func WithDeviceID(id string) TokenSourceOption {
	return func(t *TokenSource) {
		t.deviceID = id
	}
}

// WithValidity sets the lifetime of the tokens that the source requests from
// the AA. The default, 0, requests the AA's default lifetime; the AA clamps
// other values to its range, see MinValidity. The shortest lifetime is useful to
// test the renewal, which happens RefreshThreshold before a token expires.
func WithValidity(validity time.Duration) TokenSourceOption {
	return func(t *TokenSource) {
		t.validity = int32(validity / time.Second)
	}
}

// NewTokenSource gets the first token from the AA and returns the source,
// which renews the token until it is closed. Use IsTransient to tell whether
// a failure may go away.
func NewTokenSource(
	ctx context.Context,
	client *Client,
	apiKey string,
	opts ...TokenSourceOption,
) (*TokenSource, error) {
	t := newTokenSource(client, apiKey, opts...)
	if err := t.start(ctx); err != nil {
		return nil, err
	}
	return t, nil
}

func newTokenSource(client *Client, apiKey string, opts ...TokenSourceOption) *TokenSource {
	t := &TokenSource{
		client:           client,
		apiKey:           apiKey,
		deviceID:         DefaultDeviceID,
		refreshThreshold: RefreshThreshold,
		retryDelay:       RefreshRetryDelay,
		minLifetime:      MinTokenLifetime,
		done:             make(chan struct{}),
		renewed:          make(chan struct{}),
	}
	for _, opt := range opts {
		opt(t)
	}
	return t
}

func (t *TokenSource) start(ctx context.Context) error {
	if t.apiKey == "" {
		return serrors.New("empty API key")
	}
	token, exp, url, err := t.exchange(ctx)
	if err != nil {
		return err
	}
	t.token, t.expiresAt, t.discoveryURL = token, exp, url
	log.Debug("Got SNAP token from AA", "ttl", time.Until(exp).Round(time.Second))

	loopCtx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel
	go func() {
		defer log.HandlePanic()
		defer close(t.done)
		t.run(loopCtx)
	}()
	return nil
}

// Token returns the current SNAP token. If renewals have failed until the
// token was about to expire, it returns the last renewal error instead.
func (t *TokenSource) Token(context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.closed:
		return "", serrors.New("AA token source closed")
	case t.err != nil:
		return "", t.err
	default:
		return t.token, nil
	}
}

// Renewed returns a channel that is closed when the token is next replaced
// by a renewed one.
func (t *TokenSource) Renewed() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.renewed
}

// DiscoveryURL returns the endhost API discovery URL that the AA sent for the
// user, or the empty string if it sent none.
func (t *TokenSource) DiscoveryURL() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.discoveryURL
}

// Close stops the renewal.
func (t *TokenSource) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.mu.Unlock()
	if t.cancel != nil {
		t.cancel()
		<-t.done
	}
	return nil
}

// String does not show the API key.
func (t *TokenSource) String() string {
	return "aa.TokenSource"
}

// GoString does not show the API key.
func (t *TokenSource) GoString() string {
	return "aa.TokenSource{...}"
}

// exchange gets a token from the AA and returns it with its expiry and the
// discovery URL.
func (t *TokenSource) exchange(ctx context.Context) (string, time.Time, string, error) {
	res, err := t.client.AuthenticateByKey(ctx, t.apiKey, t.deviceID, t.validity)
	if err != nil {
		return "", time.Time{}, "", err
	}
	exp, err := expiresAt(res.SnapToken, time.Now())
	if err != nil {
		return "", time.Time{}, "", err
	}
	return res.SnapToken, exp, res.DiscoveryURL, nil
}

// run renews the token RefreshThreshold before it expires. It follows the
// loop of the Rust RefreshTokenSource.
func (t *TokenSource) run(ctx context.Context) {
	failures := 0
	for {
		t.mu.Lock()
		expiry := t.expiresAt
		t.mu.Unlock()

		// Without a token, renew at once.
		deadline := time.Now()
		if !expiry.IsZero() {
			deadline = expiry.Add(-t.refreshThreshold)
		}
		if !sleep(ctx, time.Until(deadline)) {
			return
		}

		token, exp, url, err := t.exchange(ctx)
		if ctx.Err() != nil {
			return
		}
		now := time.Now()
		if err == nil && !exp.After(now.Add(t.minLifetime)) {
			log.Error("Renewed SNAP token is already expired or too close to expiry, ignoring",
				"ttl", exp.Sub(now).Round(time.Second))
			if !sleep(ctx, t.retryDelay) {
				return
			}
			continue
		}
		if err != nil {
			failures++
			log.Error("Failed to renew SNAP token", "err", err, "fail_count", failures,
				"retry", t.retryDelay)
			// Keep a token that is still valid; otherwise withdraw it.
			if expiry.IsZero() || !expiry.After(now.Add(t.minLifetime)) {
				t.mu.Lock()
				t.token, t.expiresAt, t.err = "", time.Time{}, err
				t.mu.Unlock()
			}
			if !sleep(ctx, t.retryDelay) {
				return
			}
			continue
		}

		failures = 0
		log.Info("Renewed SNAP token", "ttl", exp.Sub(now).Round(time.Second))
		t.mu.Lock()
		t.token, t.expiresAt, t.err = token, exp, nil
		if url != "" {
			t.discoveryURL = url
		}
		close(t.renewed)
		t.renewed = make(chan struct{})
		t.mu.Unlock()
	}
}

// sleep waits for d and returns false if ctx is done first.
func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
