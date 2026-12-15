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
	"sync"
	"sync/atomic"
	"time"

	"github.com/frentsch/snap-go/snap/snaptun"
)

// Registry holds the registered tunnel identities, each with an expiry. It
// implements snaptun.Authorizer, so the tunnel server accepts packets only
// from registered identities. It follows the Rust SNAP's IdentityRegistry:
//
//   - Each registration is stored under a key, the ID of the token it was made
//     with. A key has at most one identity: registering another identity under
//     a key removes the previous identity.
//   - An identity has at most one key: registering it under a new key removes
//     the old key, and its expiry becomes that of the new registration.
//   - An identity is authorized until its expiry.
//
// It also implements snaptun.ExpiringAuthorizer, so that the tunnel server
// does not ask for every packet: the revocation epoch changes whenever an
// identity loses its authorization before its expiry, because another
// identity took its key or it was registered again with an earlier expiry.
type Registry struct {
	mu       sync.RWMutex
	keys     map[string]snaptun.Key
	sessions map[snaptun.Key]time.Time // identity → expiry
	// epoch is the revocation epoch. It changes under mu.
	epoch atomic.Uint64
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry {
	return &Registry{
		keys:     map[string]snaptun.Key{},
		sessions: map[snaptun.Key]time.Time{},
	}
}

// Register registers identity under key until now + lifetime. It reports
// whether the identity was not registered before.
func (r *Registry) Register(now time.Time, key string, identity snaptun.Key,
	lifetime time.Duration) bool {

	r.mu.Lock()
	defer r.mu.Unlock()
	oldExpiry, known := r.sessions[identity]
	if prev, ok := r.keys[key]; ok && prev != identity {
		if _, ok := r.sessions[prev]; ok {
			delete(r.sessions, prev)
			r.epoch.Add(1)
		}
	}
	r.keys[key] = identity
	for k, id := range r.keys {
		if id == identity && k != key {
			delete(r.keys, k)
		}
	}
	expiry := now.Add(lifetime)
	if known && expiry.Before(oldExpiry) {
		r.epoch.Add(1)
	}
	r.sessions[identity] = expiry
	return !known
}

// Authorized reports whether identity is registered and not expired at now.
func (r *Registry) Authorized(now time.Time, identity snaptun.Key) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	expiry, ok := r.sessions[identity]
	return ok && expiry.After(now)
}

// AuthorizedUntil returns the expiry of identity's registration, and false
// if it is not registered or has expired at now.
func (r *Registry) AuthorizedUntil(now time.Time, identity snaptun.Key) (time.Time, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	expiry, ok := r.sessions[identity]
	if !ok || !expiry.After(now) {
		return time.Time{}, false
	}
	return expiry, true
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
	for id, expiry := range r.sessions {
		if !expiry.After(now) {
			delete(r.sessions, id)
		}
	}
	for k, id := range r.keys {
		if _, ok := r.sessions[id]; !ok {
			delete(r.keys, k)
		}
	}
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
