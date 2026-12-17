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
//	snap-token keygen <dir>          writes <dir>/token.key and <dir>/token.pub (PEM)
//	snap-token sign <key> [validity] prints a version 1 token (default validity 1h)
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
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
	case (len(args) == 2 || len(args) == 3) && args[0] == "sign":
		validity := time.Hour
		if len(args) == 3 {
			var err error
			if validity, err = time.ParseDuration(args[2]); err != nil {
				return err
			}
		}
		return sign(args[1], validity)
	}
	return errors.New("usage: snap-token keygen <dir> | snap-token sign <key file> [validity]")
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

func sign(keyFile string, validity time.Duration) error {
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
	var id, sub [16]byte
	_, _ = rand.Read(id[:])
	_, _ = rand.Read(sub[:])
	now := time.Now()
	claims := map[string]any{
		"ver": 1, "iss": "snap-token", "aud": "snap",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(validity).Unix(),
		"jti":   fmt.Sprintf("%x", id),
		"pssid": base64.RawURLEncoding.EncodeToString(append([]byte{0}, sub[:]...)),
	}
	enc := func(v any) string {
		j, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(j)
	}
	msg := enc(map[string]string{"alg": "EdDSA", "typ": "JWT"}) + "." + enc(claims)
	fmt.Println(msg + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(msg))))
	return nil
}
