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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
)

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
	// Expiry is the expiration time ("exp").
	Expiry time.Time
	// Issuer ("iss"), Audience ("aud"), NotBefore ("nbf") and IssuedAt
	// ("iat") are set in version 1 only.
	Issuer    string
	Audience  string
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
	ver, ok := raw["ver"]
	if !ok {
		return parseV0(raw)
	}
	switch v, err := parseUint(ver); {
	case err != nil:
		return Claims{}, errors.New("invalid SNAP token: 'ver' claim must be a number")
	case v == 1:
		return parseV1(raw)
	default:
		return Claims{}, fmt.Errorf("unsupported SNAP token version: %d", v)
	}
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
	c.PSSID = u.String()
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
	}{{"iss", &c.Issuer}, {"aud", &c.Audience}, {"jti", &c.ID}, {"pssid", &c.PSSID}} {
		if *f.dst, err = stringClaim(raw, f.name); err != nil {
			return Claims{}, err
		}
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
	return c, nil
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
