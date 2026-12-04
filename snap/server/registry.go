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
type Registry struct {
	mu       sync.RWMutex
	keys     map[string]snaptun.Key
	sessions map[snaptun.Key]time.Time // identity → expiry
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
	_, known := r.sessions[identity]
	if prev, ok := r.keys[key]; ok && prev != identity {
		delete(r.sessions, prev)
	}
	r.keys[key] = identity
	for k, id := range r.keys {
		if id == identity && k != key {
			delete(r.keys, k)
		}
	}
	r.sessions[identity] = now.Add(lifetime)
	return !known
}

// Authorized reports whether identity is registered and not expired at now.
func (r *Registry) Authorized(now time.Time, identity snaptun.Key) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	expiry, ok := r.sessions[identity]
	return ok && expiry.After(now)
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

var _ snaptun.Authorizer = (*Registry)(nil)
