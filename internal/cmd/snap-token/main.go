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

// Command snap-token issues SNAP tokens for tests, signed with a local
// Ed25519 key, so that a test SNAP can run without an AA.
//
//	snap-token keygen <dir>                  writes <dir>/token.key and <dir>/token.pub (PEM)
//	snap-token sign [flags] <key> [validity] prints a version 1 token (default validity 1h)
//
// The flags of sign set the subscription and its limits; see "snap-token sign
// -h". Limits are per subscription: give the tokens of one customer the same
// -subscription.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"github.com/frentsch/snap-go/snap/server"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 2 && args[0] == "keygen":
		return keygen(args[1])
	case len(args) > 0 && args[0] == "sign":
		return runSign(args[1:])
	}
	return errUsage
}

var errUsage = errors.New(
	"usage: snap-token keygen <dir> | snap-token sign [flags] <key file> [validity]")

func runSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	subscription := fs.String("subscription", "", "UUID of the subscription (default random)")
	up := fs.Float64("up", 0, "rate from the client in Mbit/s (default the other "+
		"direction's, or if neither is set, the SNAP's default)")
	down := fs.Float64("down", 0, "rate to the client in Mbit/s (default as for -up)")
	tunnels := fs.Uint("tunnels", 0, "number of tunnels (default the SNAP's default)")
	var h header
	fs.StringVar(&h.audience, "audience", server.Audience, "audience, as tokens.audience of the SNAP")
	fs.StringVar(&h.issuer, "issuer", "snap-token", "issuer, one of tokens.issuers of the SNAP")
	fs.StringVar(&h.keyID, "key-id", "", "key ID in the SNAP's JWKS (default none)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 && fs.NArg() != 2 {
		return errUsage
	}
	validity := time.Hour
	if fs.NArg() == 2 {
		var err error
		if validity, err = time.ParseDuration(fs.Arg(1)); err != nil {
			return err
		}
	}
	sub := uuid.New()
	if *subscription != "" {
		var err error
		if sub, err = uuid.Parse(*subscription); err != nil {
			return fmt.Errorf("-subscription: %w", err)
		}
	}
	limits := map[string]uint64{}
	for name, mbps := range map[string]float64{"up_bps": *up, "down_bps": *down} {
		if mbps < 0 || mbps > 1e6 || mbps > 0 && mbps < 0.001 {
			return errors.New("-up and -down must be from 0.001 to 1000000")
		}
		if mbps > 0 {
			limits[name] = uint64(math.Round(mbps * 1e6))
		}
	}
	if *tunnels > 0 {
		limits["tunnels"] = uint64(*tunnels)
	}
	return sign(fs.Arg(0), validity, h, sub, limits)
}

// header is what identifies the issuer, its key and the SNAP in a token.
type header struct {
	issuer, audience, keyID string
}

func keygen(dir string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "token.key"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "token.pub"),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644)
}

func sign(keyFile string, validity time.Duration, h header, subscription uuid.UUID,
	limits map[string]uint64) error {

	b, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return fmt.Errorf("%s: no PEM block", keyFile)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return fmt.Errorf("%s: not an Ed25519 key", keyFile)
	}
	var id [16]byte
	_, _ = rand.Read(id[:])
	now := time.Now()
	claims := map[string]any{
		"ver": 1, "iss": h.issuer, "aud": h.audience,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(validity).Unix(),
		"jti":   fmt.Sprintf("%x", id),
		"pssid": base64.RawURLEncoding.EncodeToString(append([]byte{0}, subscription[:]...)),
	}
	if len(limits) > 0 {
		claims[server.LimitsClaim] = limits
	}
	enc := func(v any) string {
		j, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(j)
	}
	jwtHeader := map[string]string{"alg": "EdDSA", "typ": "JWT"}
	if h.keyID != "" {
		jwtHeader["kid"] = h.keyID
	}
	msg := enc(jwtHeader) + "." + enc(claims)
	fmt.Println(msg + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(msg))))
	return nil
}
