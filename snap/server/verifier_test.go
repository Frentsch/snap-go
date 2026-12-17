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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

const testPSSID = "ef16640f-0fa9-4360-be74-dbeec7ab4f9a"

// v1PSSID is base64url(0x00 ‖ UUID).
var v1PSSID = base64.RawURLEncoding.EncodeToString(append([]byte{0}, make([]byte, 16)...))

type signer struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return signer{pub: pub, priv: priv}
}

// sign returns a JWT with the given header fields (alg defaults to EdDSA)
// and claims.
func (s signer) sign(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	h := map[string]any{"alg": "EdDSA", "typ": "JWT"}
	for k, v := range header {
		h[k] = v
	}
	hb, err := json.Marshal(h)
	require.NoError(t, err)
	cb, err := json.Marshal(claims)
	require.NoError(t, err)
	msg := base64.RawURLEncoding.EncodeToString(hb) + "." +
		base64.RawURLEncoding.EncodeToString(cb)
	return msg + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.priv, []byte(msg)))
}

func v0Claims(exp time.Time) map[string]any {
	return map[string]any{"jti": "jti-v0", "exp": exp.Unix(), "pssid": testPSSID}
}

func v1Claims(exp time.Time) map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"ver": 1, "iss": "ssr", "aud": "snap", "exp": exp.Unix(), "nbf": now, "iat": now,
		"jti": "jti-v1", "pssid": v1PSSID, "aa_acc_subject_id": "subject",
	}
}

func staticVerifier(t *testing.T, s signer) *server.Verifier {
	t.Helper()
	v, err := server.NewVerifier(server.VerifierConfig{StaticKey: s.pub})
	require.NoError(t, err)
	return v
}

func TestVerifyClaims(t *testing.T) {
	s := newSigner(t)
	v := staticVerifier(t, s)
	exp := time.Now().Add(time.Hour).Truncate(time.Second)

	c, err := v.Verify(context.Background(), s.sign(t, nil, v0Claims(exp)))
	require.NoError(t, err)
	assert.Equal(t, server.Claims{
		ID: "jti-v0", PSSID: testPSSID, Subscription: uuid.MustParse(testPSSID), Expiry: exp,
		Key: s.pub,
	}, c)

	c, err = v.Verify(context.Background(), s.sign(t, nil, v1Claims(exp)))
	require.NoError(t, err)
	assert.Equal(t, 1, c.Version)
	assert.Equal(t, "jti-v1", c.ID)
	assert.Equal(t, v1PSSID, c.PSSID)
	assert.Equal(t, "ssr", c.Issuer)
	assert.Equal(t, []string{"snap"}, c.Audience)
	assert.Equal(t, exp, c.Expiry)
	assert.Equal(t, v1PSSID, base64.RawURLEncoding.EncodeToString(
		append([]byte{0}, c.Subscription[:]...)))
	assert.Zero(t, c.Limits)
}

func TestVerifyLimits(t *testing.T) {
	s := newSigner(t)
	v := staticVerifier(t, s)
	for name, tc := range map[string]struct {
		claim any
		want  snaptun.Limits
		err   bool
	}{
		"all": {map[string]any{"up_bps": 5000000, "down_bps": 20000000, "tunnels": 4},
			snaptun.Limits{UpBPS: 5e6, DownBPS: 20e6, Tunnels: 4}, false},
		"one rate":      {map[string]any{"up_bps": 7}, snaptun.Limits{UpBPS: 7, DownBPS: 7}, false},
		"other rate":    {map[string]any{"down_bps": 7}, snaptun.Limits{UpBPS: 7, DownBPS: 7}, false},
		"tunnels only":  {map[string]any{"tunnels": 2}, snaptun.Limits{Tunnels: 2}, false},
		"empty":         {map[string]any{}, snaptun.Limits{}, false},
		"not an object": {claim: "20M", err: true},
		"null":          {claim: json.RawMessage("null"), err: true},
		"zero":          {claim: map[string]any{"up_bps": 0}, err: true},
		"negative":      {claim: map[string]any{"up_bps": -1}, err: true},
		"string":        {claim: map[string]any{"up_bps": "7"}, err: true},
		"fraction":      {claim: map[string]any{"tunnels": 1.5}, err: true},
	} {
		t.Run(name, func(t *testing.T) {
			for _, claims := range []map[string]any{
				v0Claims(time.Now().Add(time.Hour)), v1Claims(time.Now().Add(time.Hour)),
			} {
				claims[server.LimitsClaim] = tc.claim
				c, err := v.Verify(context.Background(), s.sign(t, nil, claims))
				if tc.err {
					require.ErrorContains(t, err, server.LimitsClaim)
					continue
				}
				require.NoError(t, err)
				assert.Equal(t, tc.want, c.Limits)
			}
		})
	}
}

func TestVerifyRejects(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	v := staticVerifier(t, s)
	exp := time.Now().Add(time.Hour)
	with := func(base map[string]any, k string, val any) map[string]any {
		out := map[string]any{}
		for kk, vv := range base {
			out[kk] = vv
		}
		if val == nil {
			delete(out, k)
		} else {
			out[k] = val
		}
		return out
	}
	v0 := func(k string, val any) string { return s.sign(t, nil, with(v0Claims(exp), k, val)) }
	v1 := func(k string, val any) string { return s.sign(t, nil, with(v1Claims(exp), k, val)) }

	// The signature of one token with the payload of another.
	signed := strings.Split(s.sign(t, nil, v0Claims(exp)), ".")
	other0 := strings.Split(v0("jti", "other"), ".")
	tampered := signed[0] + "." + other0[1] + "." + signed[2]

	tests := map[string]struct {
		token string
		err   string
	}{
		"wrong key":        {other.sign(t, nil, v0Claims(exp)), "invalid signature"},
		"tampered":         {tampered, "invalid signature"},
		"not a JWT":        {"abc.def", "three parts"},
		"HS256":            {s.sign(t, map[string]any{"alg": "HS256"}, v0Claims(exp)), "algorithm"},
		"none":             {s.sign(t, map[string]any{"alg": "none"}, v0Claims(exp)), "algorithm"},
		"expired":          {s.sign(t, nil, v0Claims(time.Now().Add(-2*time.Minute))), "expired"},
		"no exp":           {v0("exp", nil), "missing required claim exp"},
		"float exp":        {v0("exp", 1.5e9+0.5), "exp"},
		"no pssid":         {v0("pssid", nil), "pssid"},
		"bad v0 pssid":     {v0("pssid", "x"), "pssid"},
		"no jti":           {v0("jti", nil), "jti"},
		"wrong audience":   {v1("aud", "other"), "audience"},
		"version 2":        {v0("ver", 2), "unsupported SNAP token version: 2"},
		"version string":   {v0("ver", "1"), "must be a number"},
		"v1 without iss":   {v1("iss", nil), "iss"},
		"v1 with v0 pssid": {v1("pssid", testPSSID), "PSSID length"},
		"v1 pssid version": {v1("pssid", "AQ"+v1PSSID[2:]), "PSSID version"},
		"v1 not valid yet": {v1("nbf", time.Now().Add(2*time.Minute).Unix()), "not valid yet"},
		"v0 not valid yet": {v0("nbf", time.Now().Add(2*time.Minute).Unix()), "not valid yet"},
		"bad nbf":          {v0("nbf", "soon"), "nbf"},
		"v1 without aud":   {v1("aud", nil), "aud"},
		"v1 other array":   {v1("aud", []string{"other"}), "audience"},
		"null audience":    {v1("aud", json.RawMessage("null")), "aud"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), tc.token)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
		})
	}
}

// TestVerifyConfiguredChecks tests the checks that only apply if configured.
func TestVerifyConfiguredChecks(t *testing.T) {
	s := newSigner(t)
	rate := map[string]any{"up_bps": 1000}
	for name, tc := range map[string]struct {
		cfg    server.VerifierConfig
		v0     bool
		claims map[string]any // nil removes the claim
		err    string
	}{
		"own audience": {
			server.VerifierConfig{Audience: "snap-1"}, false, map[string]any{"aud": "snap-1"}, ""},
		"own audience of several": {
			server.VerifierConfig{Audience: "snap-1"}, false,
			map[string]any{"aud": []string{"snap-2", "snap-1"}}, ""},
		"other SNAP": {
			server.VerifierConfig{Audience: "snap-1"}, false,
			map[string]any{"aud": []string{"snap-2"}}, "invalid audience"},
		"any SNAP": {
			server.VerifierConfig{Audience: "snap-1"}, false, nil, "invalid audience"},
		"v0 without audience": {
			server.VerifierConfig{Audience: "snap-1"}, true, nil, "missing required claim aud"},
		"issuer": {
			server.VerifierConfig{Issuers: []string{"aa", "ssr"}}, false, nil, ""},
		"other issuer": {
			server.VerifierConfig{Issuers: []string{"aa"}}, false, nil, "invalid issuer"},
		"issuer array": {
			server.VerifierConfig{Issuers: []string{"aa"}}, true,
			map[string]any{"iss": []string{"aa"}}, "invalid issuer"},
		"v0 without issuer": {
			server.VerifierConfig{Issuers: []string{"aa"}}, true, nil, "missing required claim iss"},
		"rate": {
			server.VerifierConfig{RequireRate: true}, false,
			map[string]any{server.LimitsClaim: rate}, ""},
		"no limits": {
			server.VerifierConfig{RequireRate: true}, false, nil, server.LimitsClaim},
		"limits without rate": {
			server.VerifierConfig{RequireRate: true}, false,
			map[string]any{server.LimitsClaim: map[string]any{"tunnels": 3}}, server.LimitsClaim},
	} {
		t.Run(name, func(t *testing.T) {
			tc.cfg.StaticKey = s.pub
			v, err := server.NewVerifier(tc.cfg)
			require.NoError(t, err)
			claims := v1Claims(time.Now().Add(time.Hour))
			if tc.v0 {
				claims = v0Claims(time.Now().Add(time.Hour))
			}
			for k, c := range tc.claims {
				claims[k] = c
			}
			_, err = v.Verify(context.Background(), s.sign(t, nil, claims))
			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.err)
			}
		})
	}
}

func TestVerifyLeeway(t *testing.T) {
	s := newSigner(t)
	v := staticVerifier(t, s)
	// Expired, but within the leeway.
	_, err := v.Verify(context.Background(), s.sign(t, nil, v0Claims(time.Now().Add(-30*time.Second))))
	require.NoError(t, err)
	// Not valid yet, but within the leeway.
	c := v1Claims(time.Now().Add(time.Hour))
	c["nbf"] = time.Now().Add(30 * time.Second).Unix()
	_, err = v.Verify(context.Background(), s.sign(t, nil, c))
	require.NoError(t, err)
	// A version 0 token may carry an audience; an array must contain "snap".
	c = v0Claims(time.Now().Add(time.Hour))
	c["aud"] = []string{"other", "snap"}
	_, err = v.Verify(context.Background(), s.sign(t, nil, c))
	require.NoError(t, err)
	c["aud"] = []string{"other"}
	_, err = v.Verify(context.Background(), s.sign(t, nil, c))
	require.ErrorContains(t, err, "audience")
}

func TestParsePublicKeyPEM(t *testing.T) {
	s := newSigner(t)
	der, err := x509.MarshalPKIXPublicKey(s.pub)
	require.NoError(t, err)
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: der}
	key, err := server.ParsePublicKeyPEM(pem.EncodeToMemory(block))
	require.NoError(t, err)
	assert.Equal(t, s.pub, key)

	_, err = server.ParsePublicKeyPEM([]byte("not PEM"))
	require.Error(t, err)
	_, err = server.ParsePublicKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	require.Error(t, err)
}

func TestNewVerifierNeedsAKey(t *testing.T) {
	_, err := server.NewVerifier(server.VerifierConfig{})
	require.Error(t, err)
}

// jwksServer serves a JWK set that the test can change, and counts requests.
type jwksServer struct {
	mu       sync.Mutex
	keys     map[string]ed25519.PublicKey
	requests atomic.Int32
	*httptest.Server
}

func newJWKSServer(t *testing.T, keys map[string]ed25519.PublicKey) *jwksServer {
	j := &jwksServer{keys: keys}
	j.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		j.requests.Add(1)
		j.mu.Lock()
		defer j.mu.Unlock()
		var set []map[string]string
		for kid, k := range j.keys {
			set = append(set, map[string]string{
				"kid": kid, "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
				"x": base64.RawURLEncoding.EncodeToString(k),
			})
		}
		// Keys without kid and of other types are skipped.
		set = append(set,
			map[string]string{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"},
			map[string]string{"kid": "rsa", "kty": "RSA", "n": "AQAB", "e": "AQAB"})
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": set})
	}))
	t.Cleanup(j.Close)
	return j
}

func (j *jwksServer) set(kid string, key ed25519.PublicKey) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.keys[kid] = key
}

func (j *jwksServer) remove(kid string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	delete(j.keys, kid)
}

func newStore(t *testing.T, url string, refresh time.Duration) *server.JWKSStore {
	t.Helper()
	store, err := server.NewJWKSStore(url, refresh)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestJWKSKeyIDs(t *testing.T) {
	static, jwksKey, late := newSigner(t), newSigner(t), newSigner(t)
	j := newJWKSServer(t, map[string]ed25519.PublicKey{"k1": jwksKey.pub})
	store := newStore(t, j.URL, time.Hour)
	v, err := server.NewVerifier(server.VerifierConfig{StaticKey: static.pub, JWKS: store})
	require.NoError(t, err)
	ctx := context.Background()
	exp := time.Now().Add(time.Hour)

	// A known kid uses the JWKS key.
	_, err = v.Verify(ctx, jwksKey.sign(t, map[string]any{"kid": "k1"}, v0Claims(exp)))
	require.NoError(t, err)
	// No kid uses the static key.
	_, err = v.Verify(ctx, static.sign(t, nil, v0Claims(exp)))
	require.NoError(t, err)
	// A kid never falls back to the static key.
	_, err = v.Verify(ctx, static.sign(t, map[string]any{"kid": "k9"}, v0Claims(exp)))
	require.ErrorIs(t, err, server.ErrUnknownKeyID)
	// The rsa key was skipped.
	_, err = v.Verify(ctx, static.sign(t, map[string]any{"kid": "rsa"}, v0Claims(exp)))
	require.ErrorIs(t, err, server.ErrUnknownKeyID)

	// An unknown kid fetches the set again, which picks up a new key.
	before := j.requests.Load()
	j.set("k2", late.pub)
	_, err = v.Verify(ctx, late.sign(t, map[string]any{"kid": "k2"}, v0Claims(exp)))
	require.NoError(t, err)
	assert.Greater(t, j.requests.Load(), before)
}

func TestJWKSOnly(t *testing.T) {
	k := newSigner(t)
	j := newJWKSServer(t, map[string]ed25519.PublicKey{"k1": k.pub})
	v, err := server.NewVerifier(server.VerifierConfig{JWKS: newStore(t, j.URL, time.Hour)})
	require.NoError(t, err)
	_, err = v.Verify(context.Background(), k.sign(t, nil, v0Claims(time.Now().Add(time.Hour))))
	require.ErrorIs(t, err, server.ErrMissingKeyID)
}

func TestStaticKeyWithKeyIDAndNoJWKS(t *testing.T) {
	s := newSigner(t)
	v := staticVerifier(t, s)
	_, err := v.Verify(context.Background(),
		s.sign(t, map[string]any{"kid": "some-kid"}, v0Claims(time.Now().Add(time.Hour))))
	require.NoError(t, err)
}

func TestJWKSRefreshesPeriodically(t *testing.T) {
	old, rotated := newSigner(t), newSigner(t)
	j := newJWKSServer(t, map[string]ed25519.PublicKey{"k1": old.pub})
	store := newStore(t, j.URL, 30*time.Millisecond)
	ctx := context.Background()
	key, ok := store.Key(ctx, "k1")
	require.True(t, ok)
	assert.Equal(t, old.pub, key)

	// Key material changed under the same kid replaces the cached key.
	j.set("k1", rotated.pub)
	require.Eventually(t, func() bool {
		key, _ := store.Key(ctx, "k1")
		return key.Equal(rotated.pub)
	}, 2*time.Second, 10*time.Millisecond)
}

// TestJWKSRemovesKeys checks that a key is no longer valid after it disappears
// from the set, but that the keys stay if a fetch fails or finds none.
func TestJWKSRemovesKeys(t *testing.T) {
	kept, removed := newSigner(t), newSigner(t)
	j := newJWKSServer(t, map[string]ed25519.PublicKey{"k1": kept.pub, "k2": removed.pub})
	updates := make(chan []ed25519.PublicKey, 100)
	store, err := server.NewJWKSStore(j.URL, time.Hour,
		server.WithJWKSOnUpdate(func(keys []ed25519.PublicKey) { updates <- keys }))
	require.NoError(t, err)
	defer store.Close()
	ctx := context.Background()
	has := func(kid string) bool {
		_, ok := store.Key(ctx, kid)
		return ok
	}
	fetch := func() { require.False(t, has("unknown")) } // waits for a fetch
	require.True(t, has("k2"))
	assert.Len(t, <-updates, 2)

	j.remove("k2")
	fetch()
	assert.Equal(t, []ed25519.PublicKey{kept.pub}, <-updates)
	assert.True(t, has("k1"))
	assert.False(t, has("k2"))
	for len(updates) > 0 {
		<-updates
	}

	j.remove("k1")
	fetch()
	assert.True(t, has("k1"), "an empty set is taken for a mistake")
	j.Close()
	fetch()
	assert.True(t, has("k1"))
	assert.Empty(t, updates)
}

func TestJWKSUnreachable(t *testing.T) {
	j := newJWKSServer(t, nil)
	url := j.URL
	j.Close()
	store := newStore(t, url, time.Hour)
	_, ok := store.Key(context.Background(), "k1")
	assert.False(t, ok)

	// A cancelled context stops the wait.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, ok = store.Key(ctx, "k1")
	assert.False(t, ok)
}

func TestNewJWKSStoreValidation(t *testing.T) {
	for _, tc := range []struct {
		url     string
		refresh time.Duration
	}{{"ftp://x/jwks", time.Hour}, {"http://x/jwks", 0}, {"::", time.Hour}} {
		_, err := server.NewJWKSStore(tc.url, tc.refresh)
		assert.Error(t, err, fmt.Sprint(tc))
	}
}
