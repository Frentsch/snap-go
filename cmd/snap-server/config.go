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
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/frentsch/snap-go/snap/gateway"
	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

// config is the configuration file of snap-server, in TOML.
type config struct {
	// Topology is the AS's topology.json: the ISD-AS, the border routers'
	// internal addresses, the dispatched ports and the control service.
	Topology string `toml:"topology"`
	// LogLevel is debug, info, warn or error. The default is info.
	LogLevel string `toml:"log_level"`
	// StateFile keeps the registered identities and the ports of the tunnels
	// across restarts, so that clients can continue with the address that
	// they had. The directory must exist and be writable. By default, a
	// restart loses them.
	StateFile string `toml:"state_file"`
	// AddressLog is a file that records which subscription had which SCION
	// address and port, from when to when, one JSON object per line. The
	// server only appends to it; the operator must delete old records. The
	// default is no such log.
	AddressLog string `toml:"address_log"`

	Tunnel struct {
		// Listen is the UDP address of the tunnel server.
		Listen string `toml:"listen"`
		// Address is the tunnel server's address as clients reach it. The
		// default is Listen, which then must have a specific IP.
		Address string `toml:"address"`
		// KeyFile holds the server's static x25519 private key as 64 hex
		// digits; see "snap-server keygen".
		KeyFile string `toml:"key_file"`
		// Sockets is the number of sockets on Listen, each read by a
		// goroutine of its own; the kernel spreads the clients across them
		// (SO_REUSEPORT). The default is the number of CPUs on Linux and 1
		// elsewhere, where more is not supported.
		Sockets int `toml:"sockets"`
		// ReadBuffer is the receive buffer of each socket in bytes. The
		// default is 4 MiB; -1 keeps the kernel's default. Without
		// CAP_NET_ADMIN, Linux grants at most net.core.rmem_max.
		ReadBuffer int `toml:"read_buffer"`
	} `toml:"tunnel"`

	Gateway struct {
		// Address is the SNAP's IP address in the AS. Clients get it as
		// their address, each with a port of its own.
		Address string `toml:"address"`
		// Ports is the range of ports for the tunnels, "first-last". It must
		// be in the AS's dispatched ports.
		Ports string `toml:"ports"`
		// AnswerSCMP answers SCMP echo and traceroute requests to Address,
		// which routers deliver to port 30041. The default is true. Turn it
		// off if another program, such as a dispatcher, answers them there.
		AnswerSCMP *bool `toml:"answer_scmp"`
		// ReadBuffer is the receive buffer of each tunnel's socket in the AS,
		// in bytes, as tunnel.read_buffer.
		ReadBuffer int `toml:"read_buffer"`
	} `toml:"gateway"`

	Control struct {
		// Listen is the TCP address of the HTTP server for the SNAP control
		// plane and the endhost API.
		Listen string `toml:"listen"`
		// URL is the base URL of that server as clients reach it. ListUnderlays
		// announces it.
		URL string `toml:"url"`
		// TLSCert and TLSKey enable HTTPS. Without them, the server uses
		// plain HTTP.
		TLSCert string `toml:"tls_cert"`
		TLSKey  string `toml:"tls_key"`
	} `toml:"control"`

	Tokens struct {
		// PublicKey is a static Ed25519 public key in PEM. Set this or
		// PublicKeyFile, not both.
		PublicKey string `toml:"public_key"`
		// PublicKeyFile is the file of a static Ed25519 public key in PEM.
		PublicKeyFile string `toml:"public_key_file"`
		// JWKSURL is the URL of a JWK set, for tokens with a key ID. With
		// only this key source, tokens without a key ID are rejected. When a
		// key disappears from the set, its tokens and the registrations made
		// with them end.
		JWKSURL string `toml:"jwks_url"`
		// JWKSRefresh is how often the JWK set is fetched, and so how long a
		// removed key can stay valid. The default is 10m.
		JWKSRefresh duration `toml:"jwks_refresh"`
		// Audience is the audience ("aud") that tokens must have, such as an
		// ID of this SNAP, so that tokens for other SNAPs are not valid here.
		// By default, a token must have the audience "snap", if it has one.
		Audience string `toml:"audience"`
		// Issuers are the accepted issuers ("iss"). By default, the issuer
		// is not checked.
		Issuers []string `toml:"issuers"`
		// RequireRate rejects tokens that set no rate in "snap_limits",
		// instead of applying limits.default_rate_mbps.
		RequireRate bool `toml:"require_rate"`
	} `toml:"tokens"`

	// Limits apply to each subscription (purchase), which the token's "pssid"
	// identifies: all tunnels of all its identities together. Tokens can set
	// the rates and the number of tunnels in their "snap_limits" claim.
	Limits struct {
		// DefaultRateMbps is the rate in Mbit/s in each direction for tokens
		// that set none. The default is 10; -1 means no limit.
		DefaultRateMbps float64 `toml:"default_rate_mbps"`
		// DefaultTunnels is the number of tunnels for tokens that set none.
		// Every SCION socket of a client needs a tunnel. The default is 32;
		// -1 means no limit.
		DefaultTunnels int `toml:"default_tunnels"`
		// Burst is how long an idle subscription can exceed its rate: it can
		// send what the rate allows in this time at once. The default is 1s.
		Burst duration `toml:"burst"`
		// MinPacket is the number of bytes that smaller packets count as. The
		// default is 256; -1 counts actual sizes.
		MinPacket int `toml:"min_packet"`
	} `toml:"limits"`

	Metrics struct {
		// Listen is the TCP address of an HTTP server with Prometheus metrics
		// at /metrics. They include the usage of each subscription, and the
		// server asks for no token: use an address that only the operator can
		// reach. The default is no metrics.
		Listen string `toml:"listen"`
	} `toml:"metrics"`

	EndhostAPI struct {
		// Enabled serves an interim endhost API (ListUnderlays, ListSegments)
		// next to the control plane.
		Enabled bool `toml:"enabled"`
		// ControlService is the gRPC address of the control service. The
		// default is the first one in the topology.
		ControlService string `toml:"control_service"`
	} `toml:"endhost_api"`
}

// Defaults of limits.default_rate_mbps and limits.default_tunnels.
const (
	defaultRateMbps = 10
	defaultTunnels  = 32
)

// duration is a time.Duration in TOML as a string such as "10m".
type duration time.Duration

func (d *duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	*d = duration(v)
	return err
}

func loadConfig(path string) (*config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c config
	dec := toml.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return &c, c.validate()
}

func (c *config) validate() error {
	var errs []error
	need := func(v, name string) {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	need(c.Topology, "topology")
	need(c.Tunnel.Listen, "tunnel.listen")
	need(c.Tunnel.KeyFile, "tunnel.key_file")
	need(c.Gateway.Address, "gateway.address")
	need(c.Gateway.Ports, "gateway.ports")
	need(c.Control.Listen, "control.listen")
	need(c.Control.URL, "control.url")
	if c.Tokens.PublicKey == "" && c.Tokens.PublicKeyFile == "" && c.Tokens.JWKSURL == "" {
		errs = append(errs, errors.New(
			"tokens.public_key, tokens.public_key_file or tokens.jwks_url is required"))
	}
	if c.Tokens.PublicKey != "" && c.Tokens.PublicKeyFile != "" {
		errs = append(errs, errors.New(
			"tokens.public_key and tokens.public_key_file exclude each other"))
	}
	if (c.Control.TLSCert == "") != (c.Control.TLSKey == "") {
		errs = append(errs, errors.New("control.tls_cert and control.tls_key go together"))
	}
	if slices.Contains(c.Tokens.Issuers, "") {
		errs = append(errs, errors.New("tokens.issuers must not contain an empty string"))
	}
	if c.Tokens.JWKSRefresh == 0 {
		c.Tokens.JWKSRefresh = duration(10 * time.Minute)
	}
	if c.Tunnel.Sockets < 0 {
		errs = append(errs, errors.New("tunnel.sockets must not be negative"))
	}
	if c.Tunnel.Sockets == 0 {
		c.Tunnel.Sockets = 1
		if runtime.GOOS == "linux" {
			c.Tunnel.Sockets = runtime.GOMAXPROCS(0)
		}
	}
	if c.Limits.DefaultRateMbps == 0 {
		c.Limits.DefaultRateMbps = defaultRateMbps
	}
	if r := c.Limits.DefaultRateMbps; r != -1 && !(r >= 0.001 && r <= 1e6) {
		errs = append(errs, errors.New("limits.default_rate_mbps must be from 0.001 to 1000000, "+
			"or -1 for no limit"))
	}
	if c.Limits.DefaultTunnels < -1 {
		errs = append(errs, errors.New("limits.default_tunnels must be positive, or -1 for no limit"))
	}
	if c.Limits.DefaultTunnels == 0 {
		c.Limits.DefaultTunnels = defaultTunnels
	}
	if c.Limits.Burst < 0 {
		errs = append(errs, errors.New("limits.burst must not be negative"))
	}
	if c.Tunnel.Address == "" {
		c.Tunnel.Address = c.Tunnel.Listen
	}
	if ap, err := netip.ParseAddrPort(c.Tunnel.Address); err != nil {
		errs = append(errs, fmt.Errorf("tunnel.address: %w", err))
	} else if ap.Addr().IsUnspecified() {
		errs = append(errs, errors.New("tunnel.address must be a specific address; "+
			"set it if tunnel.listen is a wildcard"))
	}
	if c.Gateway.Ports != "" {
		if _, err := parsePorts(c.Gateway.Ports); err != nil {
			errs = append(errs, fmt.Errorf("gateway.ports: %w", err))
		}
	}
	return errors.Join(errs...)
}

// limits returns the configuration of the registry's limits.
func (c *config) limits() server.LimitsConfig {
	rate := uint64(math.Round(max(c.Limits.DefaultRateMbps, 0) * 1e6))
	return server.LimitsConfig{
		Default: snaptun.Limits{
			UpBPS: rate, DownBPS: rate, Tunnels: max(c.Limits.DefaultTunnels, 0),
		},
		Account: snaptun.AccountConfig{
			Burst:     time.Duration(c.Limits.Burst),
			MinPacket: c.Limits.MinPacket,
		},
	}
}

func parsePorts(s string) (gateway.PortRange, error) {
	first, last, ok := strings.Cut(s, "-")
	if !ok {
		last = first
	}
	f, err1 := strconv.ParseUint(strings.TrimSpace(first), 10, 16)
	l, err2 := strconv.ParseUint(strings.TrimSpace(last), 10, 16)
	if err := errors.Join(err1, err2); err != nil {
		return gateway.PortRange{}, err
	}
	if f == 0 || l < f {
		return gateway.PortRange{}, fmt.Errorf("invalid port range %q", s)
	}
	return gateway.PortRange{First: uint16(f), Last: uint16(l)}, nil
}

func loadKey(path string) (snaptun.Identity, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return snaptun.Identity{}, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != snaptun.KeySize {
		return snaptun.Identity{}, fmt.Errorf("%s does not hold 64 hex digits", path)
	}
	var k snaptun.Key
	copy(k[:], raw)
	return snaptun.IdentityFromPrivate(k)
}
