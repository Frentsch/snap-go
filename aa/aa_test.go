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
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	aav1 "github.com/frentsch/snap-go/gen/anapaya/aa/v1"
	"github.com/frentsch/snap-go/gen/anapaya/aa/v1/aav1connect"
)

const testAPIKey = "aakey_super-secret"

// jwt returns an unsigned JWT with the given exp claim and a unique ID.
func jwt(exp time.Time, id int) string {
	enc := base64.RawURLEncoding.EncodeToString
	header := enc([]byte(`{"alg":"none","typ":"JWT"}`))
	claims := enc([]byte(fmt.Sprintf(`{"exp":%d,"jti":"t%d"}`, exp.Unix(), id)))
	return header + "." + claims + ".sig"
}

// fakeAA is a fake AA. validity is the lifetime of the tokens it issues; a
// non-nil fail makes it fail instead.
type fakeAA struct {
	mu        sync.Mutex
	validity  time.Duration
	fail      *connect.Error
	discovery string
	exchanges int
	requests  []*aav1.AuthenticateByKeyRequest
}

func (f *fakeAA) AuthenticateByKey(
	_ context.Context,
	req *connect.Request[aav1.AuthenticateByKeyRequest],
) (*connect.Response[aav1.AuthenticateByKeyResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, req.Msg)
	if req.Msg.ApiKey != testAPIKey {
		return nil, connect.NewError(connect.CodeUnauthenticated, nil)
	}
	if f.fail != nil {
		return nil, f.fail
	}
	f.exchanges++
	rep := &aav1.AuthenticateByKeyResponse{
		SnapToken: jwt(time.Now().Add(f.validity), f.exchanges),
	}
	if f.discovery != "" {
		rep.Metadata = &aav1.Metadata{EndhostApiDiscoveryUrl: &f.discovery}
	}
	return connect.NewResponse(rep), nil
}

func (f *fakeAA) set(validity time.Duration, fail *connect.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.validity, f.fail = validity, fail
}

func (f *fakeAA) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exchanges
}

func (f *fakeAA) start(t *testing.T) *Client {
	mux := http.NewServeMux()
	mux.Handle(aav1connect.NewAuthServiceHandler(f))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL)
	require.NoError(t, err)
	return c
}

// startSource starts a token source with short timers.
func startSource(
	t *testing.T,
	c *Client,
	threshold, retry, minLifetime time.Duration,
) *TokenSource {
	t.Helper()
	ts := newTokenSource(c, testAPIKey)
	ts.refreshThreshold, ts.retryDelay, ts.minLifetime = threshold, retry, minLifetime
	require.NoError(t, ts.start(context.Background()))
	t.Cleanup(func() { _ = ts.Close() })
	return ts
}

func token(t *testing.T, ts *TokenSource) string {
	t.Helper()
	tok, err := ts.Token(context.Background())
	require.NoError(t, err)
	return tok
}

func TestCheckURL(t *testing.T) {
	for _, u := range []string{
		"https://auth.scion.anapaya.net",
		"http://localhost:8080",
		"http://LOCALHOST",
		"http://127.0.0.1:8080",
		"http://127.1.2.3",
		"http://[::1]:8080",
	} {
		assert.NoError(t, CheckURL(u), u)
	}
	for _, u := range []string{
		"http://auth.scion.anapaya.net",
		"http://10.0.2.2:8080",
		"http://[::2]",
		"http://localhost.example.org",
		"ftp://localhost",
	} {
		assert.Error(t, CheckURL(u), u)
	}
	_, err := NewClient("http://auth.example.org")
	assert.Error(t, err)
}

func TestRedirectIsNotFollowed(t *testing.T) {
	followed := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		followed = true
	}))
	defer target.Close()
	aa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer aa.Close()

	c, err := NewClient(aa.URL)
	require.NoError(t, err)
	_, err = c.AuthenticateByKey(context.Background(), testAPIKey, "device", 0)
	assert.Error(t, err)
	assert.False(t, IsTransient(err))
	assert.False(t, followed, "the API key must not follow a redirect")
}

func TestExpiresAt(t *testing.T) {
	now := time.Now()
	exp, err := expiresAt(jwt(now.Add(time.Hour), 1), now)
	require.NoError(t, err)
	assert.InDelta(t, time.Hour.Seconds(), exp.Sub(now).Seconds(), 1)

	_, err = expiresAt(jwt(now.Add(-time.Minute), 1), now)
	assert.ErrorIs(t, err, errExpInThePast)
	assert.True(t, IsTransient(err))

	enc := base64.RawURLEncoding.EncodeToString
	for name, tok := range map[string]string{
		"not a JWT":    "opaque-token",
		"no exp":       enc([]byte(`{}`)) + "." + enc([]byte(`{"sub":"x"}`)) + ".s",
		"string exp":   enc([]byte(`{}`)) + "." + enc([]byte(`{"exp":"soon"}`)) + ".s",
		"bad encoding": "a.!!!.c",
	} {
		_, err := expiresAt(tok, now)
		assert.Error(t, err, name)
		assert.False(t, IsTransient(err), name)
	}
}

func TestNewTokenSource(t *testing.T) {
	f := &fakeAA{validity: time.Hour, discovery: "https://discovery.example.org/"}
	c := f.start(t)

	ts, err := NewTokenSource(context.Background(), c, testAPIKey, WithDeviceID("dev-1"))
	require.NoError(t, err)
	defer ts.Close()
	exp, err := expiresAt(token(t, ts), time.Now())
	require.NoError(t, err)
	assert.InDelta(t, time.Hour.Seconds(), time.Until(exp).Seconds(), 2)
	assert.Equal(t, "https://discovery.example.org/", ts.DiscoveryURL())
	assert.Equal(t, 1, f.count())
	f.mu.Lock()
	assert.Equal(t, "dev-1", f.requests[0].DeviceId)
	assert.Equal(t, int32(0), f.requests[0].RequestedValidity)
	f.mu.Unlock()

	assert.NotContains(t, fmt.Sprintf("%v %+v %#v %s", ts, ts, ts, ts), testAPIKey)

	require.NoError(t, ts.Close())
	_, err = ts.Token(context.Background())
	assert.Error(t, err)
}

func TestNewTokenSourceValidity(t *testing.T) {
	f := &fakeAA{validity: time.Hour}
	c := f.start(t)
	ts, err := NewTokenSource(context.Background(), c, testAPIKey,
		WithValidity(15*time.Minute))
	require.NoError(t, err)
	defer ts.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	assert.Equal(t, int32(900), f.requests[0].RequestedValidity)
}

func TestNewTokenSourceDefaultDeviceID(t *testing.T) {
	f := &fakeAA{validity: time.Hour}
	ts, err := NewTokenSource(context.Background(), f.start(t), testAPIKey)
	require.NoError(t, err)
	defer ts.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	assert.Equal(t, DefaultDeviceID, f.requests[0].DeviceId)
}

func TestNewTokenSourceErrors(t *testing.T) {
	f := &fakeAA{validity: time.Hour}
	c := f.start(t)

	_, err := NewTokenSource(context.Background(), c, "aakey_wrong")
	require.Error(t, err)
	assert.False(t, IsTransient(err), "a rejected key is permanent: %v", err)

	f.set(time.Hour, connect.NewError(connect.CodeUnavailable, nil))
	_, err = NewTokenSource(context.Background(), c, testAPIKey)
	require.Error(t, err)
	assert.True(t, IsTransient(err), "%v", err)

	unreachable, err := NewClient("http://127.0.0.1:1")
	require.NoError(t, err)
	_, err = NewTokenSource(context.Background(), unreachable, testAPIKey)
	require.Error(t, err)
	assert.True(t, IsTransient(err), "%v", err)
}

func TestTokenSourceRenews(t *testing.T) {
	// Tokens valid for 3 s are renewed 2 s before they expire.
	f := &fakeAA{validity: 3 * time.Second}
	ts := startSource(t, f.start(t), 2*time.Second, 100*time.Millisecond, 500*time.Millisecond)
	first := token(t, ts)
	renewed := ts.Renewed()

	select {
	case <-renewed:
	case <-time.After(3 * time.Second):
		t.Fatal("token not renewed")
	}
	assert.NotEqual(t, first, token(t, ts))
	assert.NotEqual(t, renewed, ts.Renewed(), "Renewed must return a new channel")
	assert.GreaterOrEqual(t, f.count(), 2)
}

func TestTokenSourceKeepsValidTokenOnFailure(t *testing.T) {
	f := &fakeAA{validity: 3 * time.Second}
	ts := startSource(t, f.start(t), 2500*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond)
	first := token(t, ts)
	f.set(3*time.Second, connect.NewError(connect.CodeUnavailable, nil))

	// The renewal starts after about 0.5 s and fails. The token stays in
	// use while it is valid for longer than the minimum lifetime.
	time.Sleep(time.Second)
	assert.Equal(t, first, token(t, ts))
	select {
	case <-ts.Renewed():
		t.Fatal("a failed renewal must not signal a renewal")
	default:
	}
}

func TestTokenSourceWithdrawsExpiringToken(t *testing.T) {
	f := &fakeAA{validity: 2 * time.Second}
	ts := startSource(t, f.start(t), 2*time.Second, 50*time.Millisecond, 1500*time.Millisecond)
	f.set(time.Hour, connect.NewError(connect.CodeUnavailable, nil))

	// The failing renewals start at once; the token expires within 2 s, so
	// it is withdrawn and Token reports the renewal error.
	require.Eventually(t, func() bool {
		_, err := ts.Token(context.Background())
		return err != nil
	}, 3*time.Second, 20*time.Millisecond)
	_, err := ts.Token(context.Background())
	assert.True(t, IsTransient(err), "%v", err)

	// Once the AA answers again, a token is available again.
	renewed := ts.Renewed()
	f.set(time.Hour, nil)
	select {
	case <-renewed:
	case <-time.After(2 * time.Second):
		t.Fatal("token not renewed after the AA recovered")
	}
	token(t, ts)
}

func TestTokenSourceIgnoresShortLivedToken(t *testing.T) {
	// The AA issues tokens that live shorter than the minimum lifetime, so
	// each renewal is ignored and the first token stays.
	f := &fakeAA{validity: 4 * time.Second}
	ts := startSource(t, f.start(t), 4*time.Second, 50*time.Millisecond, 2*time.Second)
	first := token(t, ts)
	f.set(time.Second, nil)

	time.Sleep(500 * time.Millisecond)
	assert.Greater(t, f.count(), 1, "renewal should have been attempted")
	assert.Equal(t, first, token(t, ts))
	select {
	case <-ts.Renewed():
		t.Fatal("an ignored token must not signal a renewal")
	default:
	}
}

func TestTokenSourceCloseStopsRenewal(t *testing.T) {
	f := &fakeAA{validity: 2 * time.Second}
	ts := startSource(t, f.start(t), 2*time.Second, 10*time.Millisecond, 0)
	require.NoError(t, ts.Close())
	n := f.count()
	time.Sleep(200 * time.Millisecond)
	assert.Equal(t, n, f.count())
	require.NoError(t, ts.Close(), "Close is idempotent")
}
