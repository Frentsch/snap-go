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
	"crypto/cipher"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/scionproto/scion/pkg/private/serrors"
)

// session holds the keys and counters of one established handshake. It is
// safe for concurrent use.
type session struct {
	localIndex uint32
	peerIndex  uint32
	created    time.Time

	sendAEAD cipher.AEAD
	recvAEAD cipher.AEAD

	sendMu      sync.Mutex
	sendCounter uint64

	recvMu sync.Mutex
	replay replayWindow
}

func newSession(localIndex, peerIndex uint32, keys sessionKeys, created time.Time) *session {
	send, err := chacha20poly1305.New(keys.send[:])
	if err != nil {
		panic(err) // the key size is fixed
	}
	recv, err := chacha20poly1305.New(keys.recv[:])
	if err != nil {
		panic(err) // the key size is fixed
	}
	return &session{
		localIndex: localIndex,
		peerIndex:  peerIndex,
		created:    created,
		sendAEAD:   send,
		recvAEAD:   recv,
	}
}

// seal returns the data message that carries plaintext, in new memory. An
// empty plaintext is a keepalive.
func (s *session) seal(plaintext []byte) ([]byte, error) {
	return s.appendSealed(make([]byte, 0, len(plaintext)+dataOverhead), plaintext)
}

// appendSealed appends the data message that carries plaintext to dst and
// returns the extended slice. It does not allocate if dst has dataOverhead
// bytes of capacity more than plaintext needs. plaintext must not overlap
// that capacity.
func (s *session) appendSealed(dst, plaintext []byte) ([]byte, error) {
	s.sendMu.Lock()
	counter := s.sendCounter
	if counter >= rejectAfterMessages {
		s.sendMu.Unlock()
		return nil, serrors.New("session counter exhausted")
	}
	s.sendCounter++
	s.sendMu.Unlock()

	// The nonce is four zero bytes and the counter, which is the header from
	// the receiver index on while the index is still zero. Using it there
	// saves allocating the nonce.
	start := len(dst)
	var hdr [dataHeaderLen]byte
	dst = append(dst, hdr[:]...)
	putDataHeader(dst[start:], 0, counter)
	dst = s.sendAEAD.Seal(dst, dst[start+dataNonceOff:start+dataHeaderLen], plaintext, nil)
	putDataHeader(dst[start:], s.peerIndex, counter)
	return dst, nil
}

// open authenticates and decrypts a data message in place: the plaintext is
// part of pkt, and the rest of pkt is of no use afterwards. It rejects
// replayed messages.
func (s *session) open(pkt []byte, hdr dataHeader) ([]byte, error) {
	s.recvMu.Lock()
	ok := s.replay.check(hdr.counter)
	s.recvMu.Unlock()
	if !ok {
		return nil, serrors.New("replayed or too old counter", "counter", hdr.counter)
	}
	// As in appendSealed, the header without the index is the nonce.
	putDataHeader(pkt, 0, hdr.counter)
	ciphertext := pkt[dataHeaderLen:]
	plain, err := s.recvAEAD.Open(ciphertext[:0], pkt[dataNonceOff:dataHeaderLen], ciphertext, nil)
	if err != nil {
		return nil, errDecrypt
	}
	// Record the counter only for authenticated messages, so that forged
	// messages cannot move the window.
	s.recvMu.Lock()
	ok = s.replay.accept(hdr.counter)
	s.recvMu.Unlock()
	if !ok {
		return nil, serrors.New("replayed counter", "counter", hdr.counter)
	}
	return plain, nil
}
