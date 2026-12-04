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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

func ident(b byte) snaptun.Key {
	var k snaptun.Key
	k[0] = b
	return k
}

func TestRegistryRegisterAndExpire(t *testing.T) {
	r := server.NewRegistry()
	now := time.Now()
	assert.False(t, r.Authorized(now, ident(1)))

	assert.True(t, r.Register(now, "jti-1", ident(1), time.Minute))
	assert.True(t, r.Authorized(now, ident(1)))
	assert.True(t, r.Authorized(now.Add(59*time.Second), ident(1)))
	assert.False(t, r.Authorized(now.Add(time.Minute), ident(1)))

	// Registering again with a renewed token extends the registration.
	assert.False(t, r.Register(now.Add(30*time.Second), "jti-2", ident(1), time.Minute))
	assert.True(t, r.Authorized(now.Add(80*time.Second), ident(1)))
	assert.Equal(t, 1, r.Len())

	r.RemoveExpired(now.Add(80 * time.Second))
	assert.Equal(t, 1, r.Len())
	r.RemoveExpired(now.Add(90 * time.Second))
	assert.Equal(t, 0, r.Len())
	assert.True(t, r.Register(now.Add(90*time.Second), "jti-2", ident(1), time.Minute))
}

func TestRegistryOneIdentityPerKey(t *testing.T) {
	r := server.NewRegistry()
	now := time.Now()
	r.Register(now, "jti", ident(1), time.Minute)
	// Another identity under the same token replaces the first.
	assert.True(t, r.Register(now, "jti", ident(2), time.Minute))
	assert.False(t, r.Authorized(now, ident(1)))
	assert.True(t, r.Authorized(now, ident(2)))
	assert.Equal(t, 1, r.Len())
}

func TestRegistryOneKeyPerIdentity(t *testing.T) {
	r := server.NewRegistry()
	now := time.Now()
	r.Register(now, "jti-a", ident(1), time.Minute)
	r.Register(now, "jti-b", ident(1), time.Minute)
	// jti-a no longer refers to identity 1, so registering identity 2 under
	// it leaves identity 1 alone.
	r.Register(now, "jti-a", ident(2), time.Minute)
	assert.True(t, r.Authorized(now, ident(1)))
	assert.True(t, r.Authorized(now, ident(2)))
	// jti-b still does: identity 3 under jti-b replaces identity 1.
	r.Register(now, "jti-b", ident(3), time.Minute)
	assert.False(t, r.Authorized(now, ident(1)))
	assert.Equal(t, 2, r.Len())
}
