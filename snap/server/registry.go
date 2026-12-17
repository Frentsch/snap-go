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
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/frentsch/snap-go/snap/snaptun"
)

// ErrIdentityTaken is returned by Registry.Register if the identity is
// registered for another subscription.
var ErrIdentityTaken = errors.New("identity is registered for another subscription")

// Registry holds the registered tunnel identities, each with an expiry and
// the subscription (purchase) that it was registered for. It implements
// snaptun.Authorizer, so the tunnel server accepts packets only from
// registered identities. It follows the Rust SNAP's IdentityRegistry:
//
//   - Each registration is stored under a key, the ID of the token it was made
//     with. A key has at most one identity: registering another identity under
//     a key removes the previous identity.
//   - An identity has at most one key: registering it under a new key removes
//     the old key, and its expiry becomes that of the new registration.
//   - An identity is authorized until its expiry.
//
// Unlike there, an identity belongs to one subscription until its expiry:
// tokens of another subscription cannot take it over.
//
// It also implements snaptun.ExpiringAuthorizer, so that the tunnel server
// does not ask for every packet, and so that the identities of a subscription
// share one snaptun.Account with its limits. The revocation epoch changes
// whenever an identity loses its authorization before its expiry, because
// another identity took its key, it was registered again with an earlier
// expiry, or RemoveRevoked removed it.
type Registry struct {
	cfg LimitsConfig

	mu       sync.RWMutex
	keys     map[string]snaptun.Key
	sessions map[snaptun.Key]session
	accounts map[uuid.UUID]*account
	// epoch is the revocation epoch. It changes under mu.
	epoch atomic.Uint64
	// version changes with every change of the registrations, under mu.
	version atomic.Uint64
}

// session is the registration of an identity.
type session struct {
	expiry       time.Time
	subscription uuid.UUID
	account      *snaptun.Account
	tokenKey     ed25519.PublicKey
}

// account is the account of a subscription. It exists while the subscription
// has a registered identity.
type account struct {
	*snaptun.Account
	// issued is when the token was issued that the limits are from, and
	// limits are those in the token, without the defaults.
	issued time.Time
	limits snaptun.Limits
}

// LimitsConfig configures the limits of subscriptions.
type LimitsConfig struct {
	// Default applies where a token gives no limit. Zero fields mean no
	// limit.
	Default snaptun.Limits
	// Account configures how the traffic is measured.
	Account snaptun.AccountConfig
}

// RegistryOption configures a Registry.
type RegistryOption func(*Registry)

// WithLimits sets the limits of subscriptions. By default, only the limits in
// tokens apply.
func WithLimits(cfg LimitsConfig) RegistryOption {
	return func(r *Registry) { r.cfg = cfg }
}

// NewRegistry creates an empty registry.
func NewRegistry(opts ...RegistryOption) *Registry {
	r := &Registry{
		keys:     map[string]snaptun.Key{},
		sessions: map[snaptun.Key]session{},
		accounts: map[uuid.UUID]*account{},
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Registration is the registration of an identity with a token.
type Registration struct {
	// TokenID is the ID of the token, the key of the registration.
	TokenID string
	// Subscription identifies the subscription of the token.
	Subscription uuid.UUID
	// Limits are the limits in the token. Zero fields take the defaults.
	Limits snaptun.Limits
	// IssuedAt is when the token was issued, or zero if unknown. The limits
	// of a subscription are those of its latest token, so that an older one
	// does not undo a change.
	IssuedAt time.Time
	// Identity is the identity to register.
	Identity snaptun.Key
	// Lifetime is how long the registration lasts.
	Lifetime time.Duration
	// TokenKey is the key that the token was signed with; see RemoveRevoked.
	// It is nil if not known.
	TokenKey ed25519.PublicKey
}

// Register registers an identity from now on. It reports whether the identity
// was not registered before, and fails with ErrIdentityTaken if it is
// registered for another subscription.
func (r *Registry) Register(now time.Time, reg Registration) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, known := r.sessions[reg.Identity]
	if known && old.subscription != reg.Subscription && old.expiry.After(now) {
		return false, ErrIdentityTaken
	}
	if prev, ok := r.keys[reg.TokenID]; ok && prev != reg.Identity {
		if _, ok := r.sessions[prev]; ok {
			delete(r.sessions, prev)
			r.epoch.Add(1)
		}
	}
	r.keys[reg.TokenID] = reg.Identity
	for k, id := range r.keys {
		if id == reg.Identity && k != reg.TokenID {
			delete(r.keys, k)
		}
	}
	s := session{
		expiry:       now.Add(reg.Lifetime),
		subscription: reg.Subscription,
		account:      r.account(reg),
		tokenKey:     reg.TokenKey,
	}
	if known && (s.expiry.Before(old.expiry) || s.account != old.account) {
		r.epoch.Add(1)
	}
	r.sessions[reg.Identity] = s
	r.version.Add(1)
	return !known, nil
}

// account returns the account of the registration's subscription, with the
// registration's limits unless they are older. The caller holds mu.
func (r *Registry) account(reg Registration) *snaptun.Account {
	a, ok := r.accounts[reg.Subscription]
	if !ok {
		a = &account{Account: snaptun.NewAccount(reg.Subscription.String(), r.cfg.Account)}
		r.accounts[reg.Subscription] = a
	}
	if ok && reg.IssuedAt.Before(a.issued) {
		return a.Account
	}
	a.issued, a.limits = reg.IssuedAt, reg.Limits
	l := reg.Limits
	if l.UpBPS == 0 {
		l.UpBPS = r.cfg.Default.UpBPS
	}
	if l.DownBPS == 0 {
		l.DownBPS = r.cfg.Default.DownBPS
	}
	if l.Tunnels == 0 {
		l.Tunnels = r.cfg.Default.Tunnels
	}
	a.SetLimits(l)
	return a.Account
}

// Authorized reports whether identity is registered and not expired at now.
func (r *Registry) Authorized(now time.Time, identity snaptun.Key) bool {
	_, ok := r.Authorization(now, identity)
	return ok
}

// Authorization returns the expiry of identity's registration and the account
// of its subscription, and false if it is not registered or has expired at
// now.
func (r *Registry) Authorization(now time.Time, identity snaptun.Key) (snaptun.Authorization,
	bool) {

	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.sessions[identity]
	if !ok || !s.expiry.After(now) {
		return snaptun.Authorization{}, false
	}
	return snaptun.Authorization{Until: s.expiry, Account: s.account}, true
}

// Accounts returns the accounts of the subscriptions that have a registered
// identity, with their limits and usage. The ID of an account is the
// subscription's UUID. An account starts anew when its subscription had no
// registered identity for a while.
func (r *Registry) Accounts() []*snaptun.Account {
	r.mu.RLock()
	defer r.mu.RUnlock()
	accounts := make([]*snaptun.Account, 0, len(r.accounts))
	for _, a := range r.accounts {
		accounts = append(accounts, a.Account)
	}
	return accounts
}

// RevocationEpoch returns the revocation epoch, which changes whenever an
// identity loses its authorization before its expiry.
func (r *Registry) RevocationEpoch() uint64 {
	return r.epoch.Load()
}

// RemoveExpired removes the registrations that have expired at now. Expired
// registrations are not authorized anyway; this frees their memory.
func (r *Registry) RemoveExpired(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	active := map[uuid.UUID]bool{}
	for id, s := range r.sessions {
		if s.expiry.After(now) {
			active[s.subscription] = true
		} else {
			delete(r.sessions, id)
			r.version.Add(1)
		}
	}
	for sub := range r.accounts {
		if !active[sub] {
			delete(r.accounts, sub)
		}
	}
	for k, id := range r.keys {
		if _, ok := r.sessions[id]; !ok {
			delete(r.keys, k)
		}
	}
}

// RemoveRevoked removes the registrations made with tokens whose key is not
// one of valid, and returns their number. Their tunnels stop at once. Those
// with an unknown key stay until they expire.
func (r *Registry) RemoveRevoked(valid []ed25519.PublicKey) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	removed := 0
	for id, s := range r.sessions {
		if s.tokenKey == nil || slices.ContainsFunc(valid, func(k ed25519.PublicKey) bool {
			return k.Equal(s.tokenKey)
		}) {
			continue
		}
		delete(r.sessions, id)
		removed++
	}
	if removed > 0 {
		for token, id := range r.keys {
			if _, ok := r.sessions[id]; !ok {
				delete(r.keys, token)
			}
		}
		r.epoch.Add(1)
		r.version.Add(1)
	}
	return removed
}

// Version returns a number that changes whenever Registrations does.
func (r *Registry) Version() uint64 {
	return r.version.Load()
}

// Registrations returns the registrations that have not expired at now, for
// registering them again after a restart: their Lifetime is what is left at
// now. Limits are those of the subscription's latest token, without the
// defaults.
func (r *Registry) Registrations(now time.Time) []Registration {
	r.mu.RLock()
	defer r.mu.RUnlock()
	regs := make([]Registration, 0, len(r.keys))
	for token, id := range r.keys {
		s, ok := r.sessions[id]
		if !ok || !s.expiry.After(now) {
			continue
		}
		a := r.accounts[s.subscription]
		regs = append(regs, Registration{
			TokenID:      token,
			Subscription: s.subscription,
			Limits:       a.limits,
			IssuedAt:     a.issued,
			Identity:     id,
			Lifetime:     s.expiry.Sub(now),
			TokenKey:     s.tokenKey,
		})
	}
	return regs
}

// RemoveExpiredEvery calls RemoveExpired every interval until ctx is done.
func (r *Registry) RemoveExpiredEvery(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			r.RemoveExpired(now)
		}
	}
}

// Len returns the number of registered identities, expired ones included
// until they are removed.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.sessions)
}

var _ snaptun.ExpiringAuthorizer = (*Registry)(nil)
