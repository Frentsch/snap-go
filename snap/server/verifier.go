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
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Token validation parameters, those of the Rust SNAP (snap-control
// SnapTokenVerifier with jsonwebtoken's defaults).
const (
	// Audience is the audience a SNAP token must have, if it has one.
	Audience = "snap"
	// Leeway is the clock skew allowed when checking the expiration and
	// "not before" times.
	Leeway = 60 * time.Second
)

// Errors returned by Verifier.Verify, besides those for malformed or invalid
// tokens.
var (
	// ErrUnknownKeyID: the token names a key ID that the JWKS does not have.
	ErrUnknownKeyID = errors.New("JWKS key not found for kid")
	// ErrMissingKeyID: the token names no key ID and the verifier has no
	// static key.
	ErrMissingKeyID = errors.New("token carries no kid and the verifier has no static key")
)

// VerifierConfig configures a Verifier. At least one of the fields must be
// set.
type VerifierConfig struct {
	// StaticKey verifies tokens without a key ID, and all tokens if JWKS is
	// nil.
	StaticKey ed25519.PublicKey
	// JWKS provides the keys for tokens with a key ID.
	JWKS *JWKSStore
}

// Verifier verifies SNAP tokens: EdDSA (Ed25519) JWTs with the claims of
// version 0 or 1 (see Claims). It follows the Rust SNAP's verifier:
//
//   - A token with a key ID ("kid" header) is verified with that key from the
//     JWKS, if one is configured. A key ID that the JWKS lacks, even after
//     fetching it again, is an error; the static key is not tried.
//   - Any other token is verified with the static key.
//   - The token must not have expired more than Leeway ago. If it has an
//     audience, it must include Audience.
//   - Unlike the Rust SNAP, a "not before" time ("nbf") is checked if present:
//     it must not be more than Leeway in the future.
type Verifier struct {
	static ed25519.PublicKey
	jwks   *JWKSStore
	now    func() time.Time
}

// NewVerifier creates a verifier.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	if cfg.StaticKey == nil && cfg.JWKS == nil {
		return nil, errors.New("token verifier needs a static key or a JWKS")
	}
	if cfg.StaticKey != nil && len(cfg.StaticKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("static key has %d bytes, want %d",
			len(cfg.StaticKey), ed25519.PublicKeySize)
	}
	return &Verifier{static: cfg.StaticKey, jwks: cfg.JWKS, now: time.Now}, nil
}

// ParsePublicKeyPEM parses an Ed25519 public key in a PEM "PUBLIC KEY" block
// (SubjectPublicKeyInfo), the format of the Rust SNAP's static key.
func ParsePublicKeyPEM(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("PEM block is %q, want \"PUBLIC KEY\"", block.Type)
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing public key: %w", err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is %T, want Ed25519", key)
	}
	return pub, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

// Verify verifies a token and returns its claims. It may wait for a JWKS
// fetch if the token's key ID is not known yet.
func (v *Verifier) Verify(ctx context.Context, token string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, errors.New("malformed JWT: want three parts")
	}
	var header jwtHeader
	if err := decodeSegment(parts[0], &header); err != nil {
		return Claims{}, fmt.Errorf("failed to decode JWT header: %w", err)
	}
	if header.Alg != "EdDSA" {
		return Claims{}, fmt.Errorf("unsupported JWT algorithm %q, want EdDSA", header.Alg)
	}
	key := v.static
	if header.Kid != "" && v.jwks != nil {
		var ok bool
		if key, ok = v.jwks.Key(ctx, header.Kid); !ok {
			return Claims{}, fmt.Errorf("%w '%s'", ErrUnknownKeyID, header.Kid)
		}
	}
	if key == nil {
		return Claims{}, ErrMissingKeyID
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, fmt.Errorf("malformed JWT signature: %w", err)
	}
	if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return Claims{}, errors.New("token verification failed: invalid signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("malformed JWT payload: %w", err)
	}
	if err := v.validate(payload); err != nil {
		return Claims{}, fmt.Errorf("token verification failed: %w", err)
	}
	claims, err := parseClaims(payload)
	if err != nil {
		return Claims{}, fmt.Errorf("token verification failed: %w", err)
	}
	return claims, nil
}

// validate checks the registered claims, as jsonwebtoken does with the Rust
// SNAP's validation: "exp" is required and checked with Leeway, and "aud", a
// string or an array of strings, must contain Audience if present. In
// addition, "nbf" is checked with Leeway if present.
func (v *Verifier) validate(payload []byte) error {
	var std struct {
		Exp *json.RawMessage `json:"exp"`
		Aud *json.RawMessage `json:"aud"`
		Nbf *json.RawMessage `json:"nbf"`
	}
	if err := json.Unmarshal(payload, &std); err != nil {
		return fmt.Errorf("decoding claims: %w", err)
	}
	if std.Exp == nil {
		return errors.New("missing required claim exp")
	}
	exp, err := timeClaim(map[string]json.RawMessage{"exp": *std.Exp}, "exp")
	if err != nil {
		return err
	}
	now := v.now()
	if exp.Before(now.Add(-Leeway)) {
		return errors.New("token has expired")
	}
	if std.Nbf != nil {
		nbf, err := timeClaim(map[string]json.RawMessage{"nbf": *std.Nbf}, "nbf")
		if err != nil {
			return err
		}
		if nbf.After(now.Add(Leeway)) {
			return errors.New("token is not valid yet")
		}
	}
	if std.Aud != nil {
		var one string
		var many []string
		switch {
		case json.Unmarshal(*std.Aud, &one) == nil:
			many = []string{one}
		case json.Unmarshal(*std.Aud, &many) == nil:
		default:
			return errors.New("invalid claim aud")
		}
		if !slices.Contains(many, Audience) {
			return errors.New("invalid audience")
		}
	}
	return nil
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
