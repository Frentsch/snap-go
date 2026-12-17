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

package snaptun

import (
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDataMessageFormat checks the sealed bytes against a data message that
// is put together field by field, with the AEAD code of the handshake.
func TestDataMessageFormat(t *testing.T) {
	key := Key{1, 2, 3}
	const counter = 0x0102030405060708
	plaintext := []byte("SCION packet")
	want, err := hex.DecodeString("04000000" + "ddccbbaa" + "0807060504030201")
	require.NoError(t, err)
	want = append(want, seal(key, counter, nil, plaintext, nil)...)

	s := newSession(0x11223344, 0xaabbccdd, sessionKeys{send: key}, time.Now())
	s.sendCounter = counter
	got, err := s.appendSealed([]byte("before"), plaintext)
	require.NoError(t, err)
	assert.Equal(t, append([]byte("before"), want...), got)

	r := newSession(0xaabbccdd, 0x11223344, sessionKeys{recv: key}, time.Now())
	hdr, ok := parseDataHeader(want)
	require.True(t, ok)
	forged := append([]byte(nil), want...)
	forged[len(forged)-1]++
	_, err = r.open(forged, hdr)
	assert.Error(t, err)
	replay := append([]byte(nil), want...)
	plain, err := r.open(want, hdr)
	require.NoError(t, err, "a forged message does not use up the counter")
	assert.Equal(t, plaintext, plain)
	_, err = r.open(replay, hdr)
	assert.Error(t, err, "replayed")
}
