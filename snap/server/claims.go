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
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/frentsch/snap-go/snap/snaptun"
)

// LimitsClaim is the name of the optional claim that holds the limits of the
// subscription. It is an extension of this server; other SNAPs ignore it. Its
// value is a JSON object with these optional fields, positive integers:
//
//   - up_bps and down_bps are the rates from and to the client in bit/s. If
//     only one is given, it applies to each direction.
//   - tunnels is the number of tunnels at a time.
//
// The server's defaults apply to what is not given.
const LimitsClaim = "snap_limits"

// Claims are the claims of a verified SNAP token. Version 0 tokens carry
// only ID, PSSID and Expiry; version 1 tokens carry all fields.
type Claims struct {
	// Version is the token format: 0 for tokens without a "ver" claim, or 1.
	Version int
	// ID is the token ID ("jti"). Identity registrations are stored under it.
	ID string
	// PSSID is the pseudo SCION subscriber identity: a UUID in version 0,
	// base64url(0x00 ‖ UUID) in version 1, as in the token.
	PSSID string
	// Subscription is the UUID in PSSID, which identifies the subscription
	// (purchase) that the token was issued for in both versions.
	Subscription uuid.UUID
	// Limits are the limits of the subscription, from the optional
	// LimitsClaim. Zero fields are not in the token.
	Limits snaptun.Limits
	// Expiry is the expiration time ("exp").
	Expiry time.Time
	// Key is the key that verified the token.
	Key ed25519.PublicKey
	// Issuer ("iss"), Audience ("aud"), NotBefore ("nbf") and IssuedAt
	// ("iat") are set in version 1 only.
	Issuer    string
	Audience  []string
	NotBefore time.Time
	IssuedAt  time.Time
}

// parseClaims decodes the JWT payload into Claims. As in the Rust SNAP
// (snap-tokens AnyClaims), the "ver" claim selects the format: missing means
// version 0, 1 means version 1, and anything else is an error. Every field of
// the selected format is required; other claims are ignored.
func parseClaims(payload []byte) (Claims, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		return Claims{}, fmt.Errorf("decoding claims: %w", err)
	}
	parse := parseV0
	if ver, ok := raw["ver"]; ok {
		v, err := parseUint(ver)
		if err != nil {
			return Claims{}, errors.New("invalid SNAP token: 'ver' claim must be a number")
		}
		if v != 1 {
			return Claims{}, fmt.Errorf("unsupported SNAP token version: %d", v)
		}
		parse = parseV1
	}
	c, err := parse(raw)
	if err != nil {
		return Claims{}, err
	}
	if c.Limits, err = limitsClaim(raw); err != nil {
		return Claims{}, err
	}
	return c, nil
}

// limitsClaim parses LimitsClaim. A malformed claim is an error, so that a
// mistake of the issuer does not lift a limit.
func limitsClaim(raw map[string]json.RawMessage) (snaptun.Limits, error) {
	v, ok := raw[LimitsClaim]
	if !ok {
		return snaptun.Limits{}, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(v, &fields); err != nil || fields == nil {
		return snaptun.Limits{}, fmt.Errorf("invalid claim %s: not an object", LimitsClaim)
	}
	var up, down, tunnels uint64
	for _, f := range []struct {
		name string
		dst  *uint64
	}{{"up_bps", &up}, {"down_bps", &down}, {"tunnels", &tunnels}} {
		v, ok := fields[f.name]
		if !ok {
			continue
		}
		var err error
		if *f.dst, err = parseUint(v); err != nil || *f.dst == 0 {
			return snaptun.Limits{}, fmt.Errorf("invalid claim %s: %s is not a positive integer",
				LimitsClaim, f.name)
		}
	}
	if up == 0 {
		up = down
	} else if down == 0 {
		down = up
	}
	return snaptun.Limits{
		UpBPS: up, DownBPS: down, Tunnels: int(min(tunnels, math.MaxInt32)),
	}, nil
}

func parseV0(raw map[string]json.RawMessage) (Claims, error) {
	var c Claims
	var pssid string
	var err error
	if pssid, err = stringClaim(raw, "pssid"); err != nil {
		return Claims{}, err
	}
	u, err := uuid.Parse(pssid)
	if err != nil {
		return Claims{}, fmt.Errorf("invalid claim pssid: %w", err)
	}
	c.PSSID, c.Subscription = u.String(), u
	if c.Expiry, err = timeClaim(raw, "exp"); err != nil {
		return Claims{}, err
	}
	if c.ID, err = stringClaim(raw, "jti"); err != nil {
		return Claims{}, err
	}
	return c, nil
}

func parseV1(raw map[string]json.RawMessage) (Claims, error) {
	c := Claims{Version: 1}
	var err error
	for _, f := range []struct {
		name string
		dst  *string
	}{{"iss", &c.Issuer}, {"jti", &c.ID}, {"pssid", &c.PSSID}} {
		if *f.dst, err = stringClaim(raw, f.name); err != nil {
			return Claims{}, err
		}
	}
	aud, ok := raw["aud"]
	if !ok {
		return Claims{}, errors.New("missing claim aud")
	}
	if c.Audience, err = parseAudience(aud); err != nil {
		return Claims{}, err
	}
	for _, f := range []struct {
		name string
		dst  *time.Time
	}{{"exp", &c.Expiry}, {"nbf", &c.NotBefore}, {"iat", &c.IssuedAt}} {
		if *f.dst, err = timeClaim(raw, f.name); err != nil {
			return Claims{}, err
		}
	}
	b, err := base64.RawURLEncoding.DecodeString(c.PSSID)
	switch {
	case err != nil:
		return Claims{}, fmt.Errorf("invalid claim pssid: %w", err)
	case len(b) != 17:
		return Claims{}, fmt.Errorf("invalid PSSID length: expected 17, got %d", len(b))
	case b[0] != 0:
		return Claims{}, fmt.Errorf("invalid PSSID version: expected 0, got %d", b[0])
	}
	c.Subscription = uuid.UUID(b[1:])
	return c, nil
}

// parseAudience parses an "aud" claim, a string or an array of strings.
func parseAudience(v json.RawMessage) ([]string, error) {
	var one *string
	if json.Unmarshal(v, &one) == nil && one != nil {
		return []string{*one}, nil
	}
	var many []string
	if json.Unmarshal(v, &many) != nil || many == nil {
		return nil, errors.New("invalid claim aud")
	}
	return many, nil
}

func stringClaim(raw map[string]json.RawMessage, name string) (string, error) {
	v, ok := raw[name]
	if !ok {
		return "", fmt.Errorf("missing claim %s", name)
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", fmt.Errorf("invalid claim %s: not a string", name)
	}
	return s, nil
}

func timeClaim(raw map[string]json.RawMessage, name string) (time.Time, error) {
	v, ok := raw[name]
	if !ok {
		return time.Time{}, fmt.Errorf("missing claim %s", name)
	}
	n, err := parseUint(v)
	if err != nil || n > 1<<62 {
		return time.Time{}, fmt.Errorf("invalid claim %s: not a timestamp", name)
	}
	return time.Unix(int64(n), 0), nil
}

// parseUint accepts a JSON non-negative integer, like serde's u64.
func parseUint(v json.RawMessage) (uint64, error) {
	return strconv.ParseUint(string(bytes.TrimSpace(v)), 10, 64)
}
