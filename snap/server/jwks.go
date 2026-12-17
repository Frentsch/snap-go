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

package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"
)

const (
	// jwksFetchTimeout bounds one JWKS fetch.
	jwksFetchTimeout = 30 * time.Second
	// jwksMaxSize bounds the size of a JWKS document.
	jwksMaxSize = 1 << 20
)

// JWKSOption configures a JWKSStore.
type JWKSOption func(*JWKSStore)

// WithJWKSHTTPClient sets the HTTP client for fetching the JWKS. The default
// is a client with a timeout of 30 s.
func WithJWKSHTTPClient(c *http.Client) JWKSOption {
	return func(s *JWKSStore) { s.client = c }
}

// WithJWKSLogger sets the logger for fetch errors. The default discards them.
func WithJWKSLogger(l *slog.Logger) JWKSOption {
	return func(s *JWKSStore) { s.log = l }
}

// WithJWKSOnUpdate sets a function that is called after every successful
// fetch, also if the keys are the same, before Key returns the new keys. It
// must not call the store. With Registry.RemoveRevoked, it ends the
// registrations whose key is no longer in the set.
func WithJWKSOnUpdate(f func(keys []ed25519.PublicKey)) JWKSOption {
	return func(s *JWKSStore) { s.onUpdate = f }
}

// JWKSStore holds the Ed25519 keys of a JWK set fetched from a URL. As in
// the Rust SNAP (snap-control JwksKeyStore), it fetches the set periodically
// and whenever a key ID is asked for that it does not have. Keys without a
// key ID, and keys that are not Ed25519 (kty "OKP", crv "Ed25519"), are
// skipped.
//
// Unlike there, a key that is no longer in the set is removed, so that its
// tokens are not valid any more. If a fetch fails, the store keeps the keys
// that it has. A set without any usable key counts as a failure, because it
// is more likely a mistake than meant to lock out everybody.
type JWKSStore struct {
	url      string
	client   *http.Client
	log      *slog.Logger
	onUpdate func(keys []ed25519.PublicKey)

	mu    sync.Mutex
	keys  map[string]ed25519.PublicKey
	fetch chan struct{} // a pending fetch request, buffered 1
	// fetched is closed after the next fetch completes, and then replaced.
	fetched chan struct{}

	cancel context.CancelFunc
	done   chan struct{}
}

// NewJWKSStore creates a store for the JWK set at rawURL and starts fetching
// it in the background: once right away, then every refresh interval. Close
// the store to stop.
func NewJWKSStore(rawURL string, refresh time.Duration, opts ...JWKSOption) (*JWKSStore, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parsing JWKS URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("JWKS URL %q is not http or https", rawURL)
	}
	if refresh <= 0 {
		return nil, errors.New("JWKS refresh interval must be positive")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &JWKSStore{
		url:     rawURL,
		client:  &http.Client{Timeout: jwksFetchTimeout},
		log:     slog.New(slog.DiscardHandler),
		keys:    map[string]ed25519.PublicKey{},
		fetch:   make(chan struct{}, 1),
		fetched: make(chan struct{}),
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	for _, opt := range opts {
		opt(s)
	}
	s.fetch <- struct{}{}
	go s.run(ctx, refresh)
	return s, nil
}

// Close stops the background fetches.
func (s *JWKSStore) Close() error {
	s.cancel()
	<-s.done
	return nil
}

// Key returns the key with the given ID. If the store does not have it, Key
// requests a fetch and waits for the next fetch to complete, or for ctx.
func (s *JWKSStore) Key(ctx context.Context, kid string) (ed25519.PublicKey, bool) {
	s.mu.Lock()
	key, ok := s.keys[kid]
	fetched := s.fetched
	s.mu.Unlock()
	if ok {
		return key, true
	}
	select {
	case s.fetch <- struct{}{}:
	default: // A fetch is already requested.
	}
	select {
	case <-fetched:
	case <-ctx.Done():
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok = s.keys[kid]
	return key, ok
}

func (s *JWKSStore) run(ctx context.Context, refresh time.Duration) {
	defer close(s.done)
	timer := time.NewTimer(refresh)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-s.fetch:
		}
		keys, err := s.get(ctx)
		if err != nil && ctx.Err() == nil {
			s.log.Warn("Fetching JWKS failed", "url", s.url, "err", err)
		}
		s.mu.Lock()
		if err == nil {
			if s.onUpdate != nil {
				s.onUpdate(slices.Collect(maps.Values(keys)))
			}
			for kid := range s.keys {
				if _, ok := keys[kid]; !ok {
					s.log.Info("Key removed from the JWKS", "kid", kid)
				}
			}
			s.keys = keys
		}
		close(s.fetched)
		s.fetched = make(chan struct{})
		s.mu.Unlock()
		timer.Reset(refresh)
	}
}

type jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

func (s *JWKSStore) get(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("HTTP status %s", resp.Status)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, jwksMaxSize)).Decode(&set); err != nil {
		return nil, fmt.Errorf("decoding JWKS: %w", err)
	}
	keys := map[string]ed25519.PublicKey{}
	for _, raw := range set.Keys {
		var k jwk
		if json.Unmarshal(raw, &k) != nil || k.Kid == "" {
			continue
		}
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			s.log.Debug("Skipping JWKS key that is not Ed25519", "kid", k.Kid)
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			s.log.Warn("Skipping invalid JWKS key", "kid", k.Kid)
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(x)
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable key in the JWKS")
	}
	return keys, nil
}
