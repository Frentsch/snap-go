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
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

func ident(b byte) snaptun.Key {
	var k snaptun.Key
	k[0] = b
	return k
}

// register registers an identity, always for the same subscription.
func register(t *testing.T, r *server.Registry, now time.Time, token string,
	identity snaptun.Key, lifetime time.Duration) bool {

	t.Helper()
	fresh, err := r.Register(now, server.Registration{
		TokenID: token, Identity: identity, Lifetime: lifetime,
	})
	require.NoError(t, err)
	return fresh
}

func TestRegistryRegisterAndExpire(t *testing.T) {
	r := server.NewRegistry()
	now := time.Now()
	assert.False(t, r.Authorized(now, ident(1)))

	assert.True(t, register(t, r, now, "jti-1", ident(1), time.Minute))
	assert.True(t, r.Authorized(now, ident(1)))
	assert.True(t, r.Authorized(now.Add(59*time.Second), ident(1)))
	assert.False(t, r.Authorized(now.Add(time.Minute), ident(1)))

	// Registering again with a renewed token extends the registration.
	assert.False(t, register(t, r, now.Add(30*time.Second), "jti-2", ident(1), time.Minute))
	assert.True(t, r.Authorized(now.Add(80*time.Second), ident(1)))
	assert.Equal(t, 1, r.Len())

	r.RemoveExpired(now.Add(80 * time.Second))
	assert.Equal(t, 1, r.Len())
	r.RemoveExpired(now.Add(90 * time.Second))
	assert.Equal(t, 0, r.Len())
	assert.True(t, register(t, r, now.Add(90*time.Second), "jti-2", ident(1), time.Minute))
}

func TestRegistryOneIdentityPerKey(t *testing.T) {
	r := server.NewRegistry()
	now := time.Now()
	register(t, r, now, "jti", ident(1), time.Minute)
	// Another identity under the same token replaces the first.
	assert.True(t, register(t, r, now, "jti", ident(2), time.Minute))
	assert.False(t, r.Authorized(now, ident(1)))
	assert.True(t, r.Authorized(now, ident(2)))
	assert.Equal(t, 1, r.Len())
}

func TestRegistryOneKeyPerIdentity(t *testing.T) {
	r := server.NewRegistry()
	now := time.Now()
	register(t, r, now, "jti-a", ident(1), time.Minute)
	register(t, r, now, "jti-b", ident(1), time.Minute)
	// jti-a no longer refers to identity 1, so registering identity 2 under
	// it leaves identity 1 alone.
	register(t, r, now, "jti-a", ident(2), time.Minute)
	assert.True(t, r.Authorized(now, ident(1)))
	assert.True(t, r.Authorized(now, ident(2)))
	// jti-b still does: identity 3 under jti-b replaces identity 1.
	register(t, r, now, "jti-b", ident(3), time.Minute)
	assert.False(t, r.Authorized(now, ident(1)))
	assert.Equal(t, 2, r.Len())
}

func TestRegistryRevocationEpoch(t *testing.T) {
	r := server.NewRegistry()
	now := time.Now()
	_, ok := r.Authorization(now, ident(1))
	assert.False(t, ok)

	epoch := r.RevocationEpoch()
	register(t, r, now, "jti-1", ident(1), time.Minute)
	auth, ok := r.Authorization(now, ident(1))
	assert.True(t, ok)
	assert.Equal(t, now.Add(time.Minute), auth.Until)
	_, ok = r.Authorization(now.Add(time.Minute), ident(1))
	assert.False(t, ok, "expired")
	assert.Equal(t, epoch, r.RevocationEpoch(), "a new registration revokes nothing")

	// A renewal extends the registration and revokes nothing.
	register(t, r, now.Add(10*time.Second), "jti-2", ident(1), time.Minute)
	assert.Equal(t, epoch, r.RevocationEpoch())

	// A registration that ends earlier shortens the authorization.
	register(t, r, now.Add(20*time.Second), "jti-3", ident(1), 10*time.Second)
	assert.NotEqual(t, epoch, r.RevocationEpoch())
	auth, _ = r.Authorization(now.Add(20*time.Second), ident(1))
	assert.Equal(t, now.Add(30*time.Second), auth.Until)

	// Another identity under the key revokes the first.
	epoch = r.RevocationEpoch()
	register(t, r, now.Add(20*time.Second), "jti-3", ident(2), time.Minute)
	assert.NotEqual(t, epoch, r.RevocationEpoch())
	_, ok = r.Authorization(now.Add(20*time.Second), ident(1))
	assert.False(t, ok)

	// Once removed as expired, a replaced identity revokes nothing.
	epoch = r.RevocationEpoch()
	r.RemoveExpired(now.Add(2 * time.Minute))
	register(t, r, now.Add(2*time.Minute), "jti-3", ident(3), time.Minute)
	assert.Equal(t, epoch, r.RevocationEpoch())
}

func TestRegistrySubscriptions(t *testing.T) {
	r := server.NewRegistry(server.WithLimits(server.LimitsConfig{
		Default: snaptun.Limits{UpBPS: 1000, DownBPS: 2000, Tunnels: 3},
	}))
	now := time.Now()
	subA, subB := uuid.New(), uuid.New()
	reg := func(sub uuid.UUID, token string, id snaptun.Key, issued time.Time,
		l snaptun.Limits) error {

		_, err := r.Register(now, server.Registration{
			TokenID: token, Subscription: sub, Identity: id, Lifetime: time.Minute,
			IssuedAt: issued, Limits: l,
		})
		return err
	}
	account := func(id snaptun.Key) *snaptun.Account {
		auth, ok := r.Authorization(now, id)
		require.True(t, ok)
		return auth.Account
	}

	// The identities of a subscription share an account, with the defaults
	// where the token has no limit.
	require.NoError(t, reg(subA, "a1", ident(1), now, snaptun.Limits{}))
	require.NoError(t, reg(subA, "a2", ident(2), now, snaptun.Limits{UpBPS: 500, DownBPS: 600}))
	require.NoError(t, reg(subB, "b1", ident(3), now, snaptun.Limits{Tunnels: 9}))
	assert.Same(t, account(ident(1)), account(ident(2)))
	assert.NotSame(t, account(ident(1)), account(ident(3)))
	assert.Equal(t, subA.String(), account(ident(1)).ID())
	assert.Equal(t, snaptun.Limits{UpBPS: 500, DownBPS: 600, Tunnels: 3},
		account(ident(1)).Limits())
	assert.Equal(t, snaptun.Limits{UpBPS: 1000, DownBPS: 2000, Tunnels: 9},
		account(ident(3)).Limits())
	assert.Len(t, r.Accounts(), 2)

	// An older token registers, but does not bring its limits back.
	require.NoError(t, reg(subA, "a0", ident(4), now.Add(-time.Minute),
		snaptun.Limits{UpBPS: 1e9, DownBPS: 1e9}))
	assert.Equal(t, uint64(500), account(ident(4)).Limits().UpBPS)

	// Another subscription cannot take an identity over, nor shorten its
	// registration, until that has expired.
	epoch := r.RevocationEpoch()
	require.ErrorIs(t, reg(subB, "b2", ident(1), now, snaptun.Limits{}), server.ErrIdentityTaken)
	assert.Equal(t, epoch, r.RevocationEpoch())
	assert.Equal(t, subA.String(), account(ident(1)).ID())
	now = now.Add(time.Minute)
	require.NoError(t, reg(subB, "b2", ident(1), now, snaptun.Limits{}))
	assert.Equal(t, subB.String(), account(ident(1)).ID())

	// The account goes with the last registration.
	r.RemoveExpired(now)
	require.Len(t, r.Accounts(), 1)
	assert.Equal(t, subB.String(), r.Accounts()[0].ID())
}

// TestRegistryRemoveRevoked checks that revoking a token key ends the
// registrations made with it, until a token of another key renews them.
func TestRegistryRemoveRevoked(t *testing.T) {
	now := time.Now()
	k1, k2 := newSigner(t).pub, newSigner(t).pub
	r := server.NewRegistry()
	reg := func(token string, id byte, key ed25519.PublicKey) server.Registration {
		return server.Registration{TokenID: token, Subscription: uuid.UUID{id}, Identity: ident(id),
			Lifetime: time.Hour, TokenKey: key}
	}
	for _, reg := range []server.Registration{
		reg("a", 1, k1), reg("b", 2, k2), reg("c", 3, nil), reg("d", 4, k1), reg("e", 4, k2),
	} {
		_, err := r.Register(now, reg)
		require.NoError(t, err)
	}
	epoch, version := r.RevocationEpoch(), r.Version()
	assert.Zero(t, r.RemoveRevoked([]ed25519.PublicKey{k2, k1}))
	assert.Equal(t, epoch, r.RevocationEpoch())
	assert.Equal(t, version, r.Version())

	assert.Equal(t, 1, r.RemoveRevoked([]ed25519.PublicKey{k2}))
	assert.NotEqual(t, epoch, r.RevocationEpoch(), "open tunnels must notice")
	assert.NotEqual(t, version, r.Version())
	assert.False(t, r.Authorized(now, ident(1)))
	assert.True(t, r.Authorized(now, ident(2)))
	assert.True(t, r.Authorized(now, ident(3)), "the key is not known")
	assert.True(t, r.Authorized(now, ident(4)), "renewed with another key")
	assert.Len(t, r.Registrations(now), 3)

	fresh, err := r.Register(now, reg("f", 1, k2))
	require.NoError(t, err)
	assert.True(t, fresh)
	assert.True(t, r.Authorized(now, ident(1)))
}

// TestRegistryRegistrations moves registrations to a new registry, as a
// restart does.
func TestRegistryRegistrations(t *testing.T) {
	now := time.Now()
	old := server.NewRegistry(server.WithLimits(server.LimitsConfig{
		Default: snaptun.Limits{UpBPS: 1000, DownBPS: 1000, Tunnels: 3},
	}))
	regs := []server.Registration{
		{TokenID: "a1", Subscription: uuid.New(), Identity: ident(1), Lifetime: time.Minute,
			IssuedAt: now.Add(-time.Minute), Limits: snaptun.Limits{UpBPS: 7, DownBPS: 8}},
		{TokenID: "b1", Subscription: uuid.New(), Identity: ident(2), Lifetime: time.Hour,
			TokenKey: newSigner(t).pub},
	}
	version := old.Version()
	for _, reg := range regs {
		_, err := old.Register(now, reg)
		require.NoError(t, err)
		assert.NotEqual(t, version, old.Version())
		version = old.Version()
	}
	assert.ElementsMatch(t, regs, old.Registrations(now))

	// The new registry has other defaults: they apply where the token has no
	// limit. The token's limits stay, and an older token does not change them.
	r := server.NewRegistry(server.WithLimits(server.LimitsConfig{
		Default: snaptun.Limits{UpBPS: 2000, DownBPS: 2000, Tunnels: 4},
	}))
	now = now.Add(30 * time.Second)
	for _, reg := range old.Registrations(now) {
		_, err := r.Register(now, reg)
		require.NoError(t, err)
	}
	a, ok := r.Authorization(now, ident(1))
	require.True(t, ok)
	assert.Equal(t, snaptun.Limits{UpBPS: 7, DownBPS: 8, Tunnels: 4}, a.Account.Limits())
	assert.False(t, r.Authorized(now.Add(30*time.Second), ident(1)), "the expiry stays")
	_, err := r.Register(now, server.Registration{TokenID: "a0", Subscription: regs[0].Subscription,
		Identity: ident(3), Lifetime: time.Minute, IssuedAt: now.Add(-time.Hour)})
	require.NoError(t, err)
	assert.Equal(t, uint64(7), a.Account.Limits().UpBPS)
	b, ok := r.Authorization(now, ident(2))
	require.True(t, ok)
	assert.Equal(t, snaptun.Limits{UpBPS: 2000, DownBPS: 2000, Tunnels: 4}, b.Account.Limits())

	assert.Len(t, old.Registrations(now.Add(30*time.Second)), 1, "without expired ones")
	version = old.Version()
	old.RemoveExpired(now.Add(30 * time.Second))
	assert.NotEqual(t, version, old.Version())
}
