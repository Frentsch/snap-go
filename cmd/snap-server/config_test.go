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
	"encoding/hex"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/frentsch/snap-go/snap/gateway"
	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

const validConfig = `
topology = "topology.json"

[tunnel]
listen = "0.0.0.0:40000"
address = "192.0.2.1:40000"
key_file = "tunnel.key"

[gateway]
address = "10.0.0.5"
ports = "32000-32099"

[control]
listen = ":40001"
url = "https://snap.example.org:40001"

[tokens]
jwks_url = "https://aa.example.org/jwks.json"
`

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "snap.toml")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

func TestLoadConfig(t *testing.T) {
	c, err := loadConfig(writeConfig(t, validConfig))
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.1:40000", c.Tunnel.Address)
	assert.Equal(t, duration(10*time.Minute), c.Tokens.JWKSRefresh)
	assert.False(t, c.EndhostAPI.Enabled)
	assert.Nil(t, c.Gateway.AnswerSCMP, "on by default")
	assert.GreaterOrEqual(t, c.Tunnel.Sockets, 1)
	if runtime.GOOS == "linux" {
		assert.Equal(t, runtime.GOMAXPROCS(0), c.Tunnel.Sockets)
	}
	assert.Zero(t, c.Tunnel.ReadBuffer, "default left to snaptun")

	c, err = loadConfig(writeConfig(t,
		replace(validConfig, "[control]", "answer_scmp = false\n[control]")))
	require.NoError(t, err)
	require.NotNil(t, c.Gateway.AnswerSCMP)
	assert.False(t, *c.Gateway.AnswerSCMP)

	c, err = loadConfig(writeConfig(t, replace(replace(validConfig,
		`key_file = "tunnel.key"`, "key_file = \"tunnel.key\"\nsockets = 3\nread_buffer = 1048576"),
		"[control]", "read_buffer = -1\n[control]")))
	require.NoError(t, err)
	assert.Equal(t, 3, c.Tunnel.Sockets)
	assert.Equal(t, 1<<20, c.Tunnel.ReadBuffer)
	assert.Equal(t, -1, c.Gateway.ReadBuffer)
}

func TestLimitsConfig(t *testing.T) {
	c, err := loadConfig(writeConfig(t, validConfig))
	require.NoError(t, err)
	assert.Equal(t, server.LimitsConfig{
		Default: snaptun.Limits{UpBPS: 10e6, DownBPS: 10e6, Tunnels: 32},
	}, c.limits())

	c, err = loadConfig(writeConfig(t, validConfig+"[limits]\ndefault_rate_mbps = -1"))
	require.NoError(t, err)
	assert.Equal(t, snaptun.Limits{Tunnels: 32}, c.limits().Default)

	c, err = loadConfig(writeConfig(t, validConfig+`
[limits]
default_rate_mbps = 2.5
default_tunnels = -1
burst = "500ms"
min_packet = 128
`))
	require.NoError(t, err)
	assert.Equal(t, server.LimitsConfig{
		Default: snaptun.Limits{UpBPS: 2_500_000, DownBPS: 2_500_000},
		Account: snaptun.AccountConfig{Burst: 500 * time.Millisecond, MinPacket: 128},
	}, c.limits())
}

// TestSampleConfigs checks that the sample configurations in deploy are valid
// and that their token keys parse.
func TestSampleConfigs(t *testing.T) {
	for _, name := range []string{"snap.toml", "snap-test.toml"} {
		t.Run(name, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("../../deploy", name))
			require.NoError(t, err)
			content := strings.NewReplacer("CLIENT_IP", "192.0.2.10", "AS_IP", "10.0.0.10").
				Replace(string(b))
			c, err := loadConfig(writeConfig(t, content))
			require.NoError(t, err)
			assert.NotEmpty(t, c.Tokens.PublicKey)
			v, jwks, err := newVerifier(c, server.NewRegistry(), slog.New(slog.DiscardHandler))
			require.NoError(t, err)
			assert.NotNil(t, v)
			assert.Nil(t, jwks)
		})
	}
}

func TestLoadConfigErrors(t *testing.T) {
	for name, content := range map[string]string{
		"unknown field":     validConfig + "\nfoo = 1\n",
		"no token keys":     replace(validConfig, `jwks_url = "https://aa.example.org/jwks.json"`, ""),
		"wildcard address":  replace(validConfig, `address = "192.0.2.1:40000"`, ""),
		"bad ports":         replace(validConfig, `"32000-32099"`, `"32099-32000"`),
		"tls cert only":     replace(validConfig, "[tokens]", "tls_cert = \"c.pem\"\n[tokens]"),
		"missing topology":  replace(validConfig, `topology = "topology.json"`, ""),
		"bad jwks interval": replace(validConfig, "[tokens]", "[tokens]\njwks_refresh = \"soon\""),
		"two static keys": replace(validConfig, "[tokens]",
			"[tokens]\npublic_key = \"a\"\npublic_key_file = \"b\""),
		"empty issuer":     replace(validConfig, "[tokens]", "[tokens]\nissuers = [\"\"]"),
		"negative rate":    validConfig + "[limits]\ndefault_rate_mbps = -2",
		"negative tunnels": validConfig + "[limits]\ndefault_tunnels = -2",
		"negative burst":   validConfig + "[limits]\nburst = \"-1s\"",
		"negative sockets": replace(validConfig, `key_file = "tunnel.key"`, "key_file = \"tunnel.key\"\nsockets = -1"),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadConfig(writeConfig(t, content))
			assert.Error(t, err)
		})
	}
}

func replace(s, old, repl string) string {
	if !strings.Contains(s, old) {
		panic("not found: " + old)
	}
	return strings.Replace(s, old, repl, 1)
}

func TestParsePorts(t *testing.T) {
	r, err := parsePorts("32000-32099")
	require.NoError(t, err)
	assert.Equal(t, gateway.PortRange{First: 32000, Last: 32099}, r)
	r, err = parsePorts("40000")
	require.NoError(t, err)
	assert.Equal(t, gateway.PortRange{First: 40000, Last: 40000}, r)
	for _, s := range []string{"0-10", "10-9", "a-b", "70000"} {
		_, err := parsePorts(s)
		assert.Error(t, err, s)
	}
}

func TestLoadKey(t *testing.T) {
	id, err := snaptun.NewIdentity()
	require.NoError(t, err)
	p := filepath.Join(t.TempDir(), "tunnel.key")
	require.NoError(t, os.WriteFile(p, []byte(hex.EncodeToString(id.Private[:])+"\n"), 0o600))
	got, err := loadKey(p)
	require.NoError(t, err)
	assert.Equal(t, id, got)

	require.NoError(t, os.WriteFile(p, []byte("abcd"), 0o600))
	_, err = loadKey(p)
	assert.Error(t, err)
}
