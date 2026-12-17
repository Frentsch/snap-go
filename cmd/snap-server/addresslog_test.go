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

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

// readAddressLog returns the records in the file and checks their times.
func readAddressLog(t *testing.T, path string) []addressRecord {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	var records []addressRecord
	for line := range bytes.Lines(b) {
		var r addressRecord
		require.NoError(t, json.Unmarshal(line, &r))
		assert.WithinDuration(t, time.Now(), r.Time, time.Minute)
		records = append(records, r)
	}
	return records
}

func TestAddressLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "addresses.log")
	l, err := openAddressLog(path, addr.MustParseIA("1-ff00:0:110"), discard)
	require.NoError(t, err)
	peer := func(port uint16) snaptun.Peer {
		return snaptun.Peer{
			Remote:   netip.MustParseAddrPort("192.0.2.1:1234"),
			Assigned: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.5"), port),
		}
	}
	a := snaptun.NewAccount("sub-a", snaptun.AccountConfig{})
	b := snaptun.NewAccount("sub-b", snaptun.AccountConfig{})
	l.assigned(peer(31000), a)
	l.assigned(peer(31001), b)
	l.released(peer(31000))
	l.released(peer(31002)) // failed before it had an account
	l.assigned(peer(31000), b)

	records := readAddressLog(t, path)
	want := []addressRecord{
		{Event: "started"},
		{Event: "assigned", Subscription: "sub-a", Port: 31000},
		{Event: "assigned", Subscription: "sub-b", Port: 31001},
		{Event: "released", Subscription: "sub-a", Port: 31000},
		{Event: "assigned", Subscription: "sub-b", Port: 31000},
	}
	require.Len(t, records, len(want))
	for i, w := range want {
		w.Time = records[i].Time
		if w.Event != "started" {
			w.Address = "1-ff00:0:110,10.0.0.5"
		}
		if w.Event == "released" {
			w.Since = records[1].Time
		}
		assert.Equal(t, w, records[i])
	}
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(content), "192.0.2.1", "no client addresses")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// The operator rotates the file; then the tunnel gets another account.
	require.NoError(t, os.Rename(path, path+".1"))
	l.assigned(peer(31001), a)
	records = readAddressLog(t, path)
	require.Len(t, records, 2)
	assert.Equal(t, "released", records[0].Event)
	assert.Equal(t, "sub-b", records[0].Subscription)
	assert.Equal(t, "assigned", records[1].Event)
	assert.Equal(t, "sub-a", records[1].Subscription)

	// Without a file, nothing happens; one that cannot be written is an error.
	l, err = openAddressLog("", addr.IA(0), discard)
	require.NoError(t, err)
	l.assigned(peer(1), a)
	l.released(peer(1))
	_, err = openAddressLog(filepath.Join(t.TempDir(), "missing", "log"), addr.IA(0), discard)
	require.Error(t, err)
}

// TestVerifierRemovesOldStaticKey checks that registrations restored from the
// state end if the static key has changed since.
func TestVerifierRemovesOldStaticKey(t *testing.T) {
	current, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	old, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	registry := server.NewRegistry()
	for i, key := range []ed25519.PublicKey{current, old} {
		_, err := registry.Register(time.Now(), server.Registration{
			TokenID: uuid.NewString(), Subscription: uuid.New(), Identity: snaptun.Key{byte(i)},
			Lifetime: time.Hour, TokenKey: key,
		})
		require.NoError(t, err)
	}
	der, err := x509.MarshalPKIXPublicKey(current)
	require.NoError(t, err)
	var cfg config
	cfg.Tokens.PublicKey = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	_, _, err = newVerifier(&cfg, registry, discard)
	require.NoError(t, err)
	assert.True(t, registry.Authorized(time.Now(), snaptun.Key{0}))
	assert.False(t, registry.Authorized(time.Now(), snaptun.Key{1}))
}
