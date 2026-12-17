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
	"context"
	"crypto/ed25519"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/frentsch/snap-go/snap/gateway"
	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

var discard = slog.New(slog.DiscardHandler)

// testSNAP is the part of the server that has state, wired as in run.
type testSNAP struct {
	registry *server.Registry
	gateway  *gateway.Gateway
	saver    *stateSaver
	tunnel   *snaptun.Server
}

func startSNAP(t *testing.T, stateFile string, id snaptun.Identity, listen string) *testSNAP {
	t.Helper()
	s := &testSNAP{registry: server.NewRegistry()}
	var err error
	s.gateway, err = gateway.New(gateway.Config{
		IA: addr.MustParseIA("1-ff00:0:110"), IP: netip.MustParseAddr("127.0.0.1"),
		Ports: gateway.PortRange{First: 42200, Last: 42299},
	})
	require.NoError(t, err)
	s.saver, err = openState(stateFile, s.registry, s.gateway, discard)
	require.NoError(t, err)
	s.tunnel, err = snaptun.Listen("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(listen)),
		snaptun.ServerConfig{
			Identity: id, Authorizer: s.registry, Assign: s.gateway.Assign,
			OnPackets: s.gateway.HandlePackets, OnRemove: s.gateway.Remove,
		})
	require.NoError(t, err)
	s.gateway.SetWriter(s.tunnel)
	return s
}

// stop stops the SNAP in the order of run.
func (s *testSNAP) stop() {
	s.saver.close()
	_ = s.tunnel.Close()
	_ = s.gateway.Close()
}

// TestRestart checks that a client's tunnel continues with the same address
// after a restart with a state file, and ends without one.
func TestRestart(t *testing.T) {
	for name, stateFile := range map[string]string{
		"with state":    filepath.Join(t.TempDir(), "state.json"),
		"without state": "",
	} {
		t.Run(name, func(t *testing.T) {
			serverID, err := snaptun.NewIdentity()
			require.NoError(t, err)
			s := startSNAP(t, stateFile, serverID, "127.0.0.1:0")
			listen := s.tunnel.LocalAddr()

			dial := func() *snaptun.Tunnel {
				id, err := snaptun.NewIdentity()
				require.NoError(t, err)
				_, err = s.registry.Register(time.Now(), server.Registration{
					TokenID: uuid.NewString(), Subscription: uuid.New(), Identity: id.Public,
					Lifetime: time.Hour,
				})
				require.NoError(t, err)
				conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				require.NoError(t, err)
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				tun, err := snaptun.Dial(ctx, conn, snaptun.Config{
					Identity: id, ServerKey: serverID.Public, DataPlane: listen,
					Timers: snaptun.Timers{
						Keepalive: 100 * time.Millisecond, RekeyTimeout: 200 * time.Millisecond,
					},
				})
				require.NoError(t, err)
				t.Cleanup(func() { _ = tun.Close() })
				return tun
			}
			// The second client's port is not the first that a new gateway
			// assigns.
			first, second := dial(), dial()
			address := second.LocalAddr()
			require.NotEqual(t, first.LocalAddr(), address)
			require.NoError(t, first.Close())

			s.stop()
			s = startSNAP(t, stateFile, serverID, listen.String())
			defer s.stop()

			remote := second.Conn().LocalAddr().(*net.UDPAddr).AddrPort()
			works := func() bool {
				_ = second.WritePacket([]byte("noticed as lost"))
				if s.tunnel.WritePacket(remote, []byte("down")) != nil {
					return false
				}
				second.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				_, err := second.ReadPacket(make([]byte, 100))
				return err == nil
			}
			if stateFile == "" {
				require.Never(t, works, 1500*time.Millisecond, 20*time.Millisecond)
				return
			}
			require.Eventually(t, works, 3*time.Second, 20*time.Millisecond)
			assert.Equal(t, address, second.LocalAddr())
		})
	}
}

// TestStateSavedPeriodically checks that changes are saved without a
// shutdown, as before a crash, and that the file is private.
func TestStateSavedPeriodically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	id, err := snaptun.NewIdentity()
	require.NoError(t, err)
	s := startSNAP(t, path, id, "127.0.0.1:0")
	defer s.stop()
	sub := uuid.New()
	_, err = s.registry.Register(time.Now(), server.Registration{
		TokenID: "jti", Subscription: sub, Identity: snaptun.Key{1}, Lifetime: time.Hour,
		IssuedAt: time.Unix(1000, 0), Limits: snaptun.Limits{UpBPS: 5, DownBPS: 6, Tunnels: 7},
		TokenKey: ed25519.PublicKey("key"),
	})
	require.NoError(t, err)

	restored := func() []server.Registration {
		reg := server.NewRegistry()
		now := time.Now()
		saver := &stateSaver{path: path, registry: reg, gateway: s.gateway, log: discard}
		require.NoError(t, saver.restore(now))
		return reg.Registrations(now)
	}
	require.Eventually(t, func() bool { return len(restored()) == 1 },
		3*time.Second, 50*time.Millisecond)
	r := restored()[0]
	assert.Equal(t, "jti", r.TokenID)
	assert.Equal(t, sub, r.Subscription)
	assert.Equal(t, snaptun.Key{1}, r.Identity)
	assert.Equal(t, snaptun.Limits{UpBPS: 5, DownBPS: 6, Tunnels: 7}, r.Limits)
	assert.True(t, r.IssuedAt.Equal(time.Unix(1000, 0)))
	assert.Equal(t, ed25519.PublicKey("key"), r.TokenKey)
	assert.InDelta(t, time.Hour, r.Lifetime, float64(10*time.Second))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	files, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, files, 1, "no temporary files left")
}

func TestOpenStateErrors(t *testing.T) {
	newGateway := func() *gateway.Gateway {
		gw, err := gateway.New(gateway.Config{
			IA: addr.MustParseIA("1-ff00:0:110"), IP: netip.MustParseAddr("127.0.0.1"),
			Ports: gateway.PortRange{First: 42200, Last: 42299},
		})
		require.NoError(t, err)
		return gw
	}
	// An unusable file does not keep the server from starting.
	for name, content := range map[string]string{
		"truncated":       `{"version": 1, "registr`,
		"unknown version": `{"version": 99}`,
		"bad identity":    `{"version": 1, "ports": [{"port": 42200, "remote": "192.0.2.1:1", "identity": "AAAA"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
			s, err := openState(path, server.NewRegistry(), newGateway(), discard)
			require.NoError(t, err)
			s.close()
			b, err := os.ReadFile(path + ".bad")
			require.NoError(t, err)
			assert.Equal(t, content, string(b))
		})
	}
	// A file that cannot be written does.
	_, err := openState(filepath.Join(t.TempDir(), "missing", "state.json"),
		server.NewRegistry(), newGateway(), discard)
	require.Error(t, err)
}
