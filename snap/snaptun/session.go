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

// seal returns the data message that carries plaintext. An empty plaintext
// is a keepalive.
func (s *session) seal(plaintext []byte) ([]byte, error) {
	s.sendMu.Lock()
	counter := s.sendCounter
	if counter >= rejectAfterMessages {
		s.sendMu.Unlock()
		return nil, serrors.New("session counter exhausted")
	}
	s.sendCounter++
	s.sendMu.Unlock()

	pkt := make([]byte, dataHeaderLen, dataHeaderLen+len(plaintext)+aeadTagLen)
	putDataHeader(pkt, s.peerIndex, counter)
	return s.sendAEAD.Seal(pkt, nonce(counter), plaintext, nil), nil
}

// open authenticates and decrypts a data message. It rejects replayed
// messages.
func (s *session) open(pkt []byte, hdr dataHeader) ([]byte, error) {
	s.recvMu.Lock()
	ok := s.replay.check(hdr.counter)
	s.recvMu.Unlock()
	if !ok {
		return nil, serrors.New("replayed or too old counter", "counter", hdr.counter)
	}
	plain, err := s.recvAEAD.Open(nil, nonce(hdr.counter), pkt[dataHeaderLen:], nil)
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
