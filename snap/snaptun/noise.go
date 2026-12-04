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
	"crypto/hmac"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"hash"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"

	"github.com/scionproto/scion/pkg/private/serrors"
)

// KeySize is the size of keys in bytes.
const KeySize = 32

// Key is an x25519 key or a symmetric key.
type Key [KeySize]byte

var (
	labelMAC1   = []byte("mac1----")
	labelCookie = []byte("cookie--")

	// initialChainKey is HASH("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s").
	initialChainKey = Key{
		0x60, 0xe2, 0x6d, 0xae, 0xf3, 0x27, 0xef, 0xc0,
		0x2e, 0xc3, 0x35, 0xe2, 0xa0, 0x25, 0xd2, 0xd0,
		0x16, 0xeb, 0x42, 0x06, 0xf8, 0x72, 0x77, 0xf5,
		0x2d, 0x38, 0xd1, 0x98, 0x8b, 0x78, 0xcd, 0x36,
	}
	// initialHash is HASH(initialChainKey || "WireGuard v1 zx2c4 Jason@zx2c4.com").
	initialHash = Key{
		0x22, 0x11, 0xb3, 0x61, 0x08, 0x1a, 0xc5, 0x66,
		0x69, 0x12, 0x43, 0xdb, 0x45, 0x8a, 0xd5, 0x32,
		0x2d, 0x9c, 0x6c, 0x66, 0x22, 0x93, 0xe8, 0xb7,
		0x0e, 0xe1, 0x9c, 0x65, 0xba, 0x07, 0x9e, 0xf3,
	}

	errDecrypt = serrors.New("decryption failed")
)

// Identity is the static x25519 key pair of a client.
type Identity struct {
	Private Key
	Public  Key
}

// NewIdentity generates a new random identity.
func NewIdentity() (Identity, error) {
	var id Identity
	if _, err := rand.Read(id.Private[:]); err != nil {
		return Identity{}, serrors.Wrap("generating private key", err)
	}
	pub, err := curve25519.X25519(id.Private[:], curve25519.Basepoint)
	if err != nil {
		return Identity{}, serrors.Wrap("deriving public key", err)
	}
	copy(id.Public[:], pub)
	return id, nil
}

// IdentityFromPrivate derives the identity of a private key.
func IdentityFromPrivate(private Key) (Identity, error) {
	pub, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		return Identity{}, serrors.Wrap("deriving public key", err)
	}
	id := Identity{Private: private}
	copy(id.Public[:], pub)
	return id, nil
}

func newBlake2s() hash.Hash {
	h, _ := blake2s.New256(nil)
	return h
}

func mixHash(h Key, data []byte) Key {
	d := newBlake2s()
	d.Write(h[:])
	d.Write(data)
	var out Key
	d.Sum(out[:0])
	return out
}

func hashOf(a, b []byte) Key {
	d := newBlake2s()
	d.Write(a)
	d.Write(b)
	var out Key
	d.Sum(out[:0])
	return out
}

func hmac1(key []byte, data ...[]byte) Key {
	m := hmac.New(newBlake2s, key)
	for _, d := range data {
		m.Write(d)
	}
	var out Key
	m.Sum(out[:0])
	return out
}

// kdf1 returns the first output of the WireGuard KDF.
func kdf1(key Key, input []byte) Key {
	t0 := hmac1(key[:], input)
	return hmac1(t0[:], []byte{1})
}

// kdf2 returns the first two outputs of the WireGuard KDF.
func kdf2(key Key, input []byte) (Key, Key) {
	t0 := hmac1(key[:], input)
	t1 := hmac1(t0[:], []byte{1})
	t2 := hmac1(t0[:], t1[:], []byte{2})
	return t1, t2
}

// kdf3 returns the first three outputs of the WireGuard KDF.
func kdf3(key Key, input []byte) (Key, Key, Key) {
	t0 := hmac1(key[:], input)
	t1 := hmac1(t0[:], []byte{1})
	t2 := hmac1(t0[:], t1[:], []byte{2})
	t3 := hmac1(t0[:], t2[:], []byte{3})
	return t1, t2, t3
}

// mac16 is the keyed 16-byte BLAKE2s MAC.
func mac16(key, data []byte) [16]byte {
	m, err := blake2s.New128(key)
	if err != nil {
		// Only happens for an empty or too long key, which the callers never pass.
		panic(err)
	}
	m.Write(data)
	var out [16]byte
	m.Sum(out[:0])
	return out
}

func dh(private, public Key) (Key, error) {
	shared, err := curve25519.X25519(private[:], public[:])
	if err != nil {
		// X25519 rejects low-order points, which give an all-zero secret.
		return Key{}, serrors.Wrap("x25519", err)
	}
	var out Key
	copy(out[:], shared)
	return out, nil
}

func nonce(counter uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.LittleEndian.PutUint64(n[4:], counter)
	return n
}

func seal(key Key, counter uint64, dst, plaintext, aad []byte) []byte {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		panic(err) // the key size is fixed
	}
	return aead.Seal(dst, nonce(counter), plaintext, aad)
}

func open(key Key, counter uint64, dst, ciphertext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		panic(err) // the key size is fixed
	}
	out, err := aead.Open(dst, nonce(counter), ciphertext, aad)
	if err != nil {
		return nil, errDecrypt
	}
	return out, nil
}

// tai64n encodes t as TAI64N. The base matches the SNAP data plane and JPAN.
func tai64n(t time.Time) [12]byte {
	const base = uint64(1)<<62 + 37
	var out [12]byte
	binary.BigEndian.PutUint64(out[:8], base+uint64(t.Unix()))
	binary.BigEndian.PutUint32(out[8:], uint32(t.Nanosecond()))
	return out
}

// initiation is the initiator state of one handshake.
type initiation struct {
	localIndex   uint32
	ephemeral    Key
	chainKey     Key
	hash         Key
	packet       []byte
	mac1         [16]byte
	presharedKey Key
	createdAt    time.Time
}

// newInitiation creates a handshake initiation to the responder with the
// static public key peer. cookie is the last cookie from a cookie reply, or
// nil.
func newInitiation(
	localIndex uint32,
	id Identity,
	peer Key,
	psk Key,
	cookie []byte,
	now time.Time,
) (*initiation, error) {
	var ephemeral Key
	if _, err := rand.Read(ephemeral[:]); err != nil {
		return nil, serrors.Wrap("generating ephemeral key", err)
	}
	ephemeralPub, err := curve25519.X25519(ephemeral[:], curve25519.Basepoint)
	if err != nil {
		return nil, serrors.Wrap("deriving ephemeral key", err)
	}

	ck := initialChainKey
	h := mixHash(initialHash, peer[:])
	h = mixHash(h, ephemeralPub)
	ck = kdf1(ck, ephemeralPub)

	es, err := dh(ephemeral, peer)
	if err != nil {
		return nil, err
	}
	ck, key := kdf2(ck, es[:])
	encStatic := seal(key, 0, nil, id.Public[:], h[:])
	h = mixHash(h, encStatic)

	ss, err := dh(id.Private, peer)
	if err != nil {
		return nil, err
	}
	ck, key = kdf2(ck, ss[:])
	ts := tai64n(now)
	encTimestamp := seal(key, 0, nil, ts[:], h[:])
	h = mixHash(h, encTimestamp)

	pkt := make([]byte, handshakeInitLen)
	binary.LittleEndian.PutUint32(pkt[0:], typeHandshakeInit)
	binary.LittleEndian.PutUint32(pkt[4:], localIndex)
	copy(pkt[8:], ephemeralPub)
	copy(pkt[40:], encStatic)
	copy(pkt[88:], encTimestamp)

	mac1Key := hashOf(labelMAC1, peer[:])
	mac1 := mac16(mac1Key[:], pkt[:handshakeInitMAC1Off])
	copy(pkt[handshakeInitMAC1Off:], mac1[:])
	setMAC2(pkt, handshakeInitMAC2Off, cookie)

	return &initiation{
		localIndex:   localIndex,
		ephemeral:    ephemeral,
		chainKey:     ck,
		hash:         h,
		packet:       pkt,
		mac1:         mac1,
		presharedKey: psk,
		createdAt:    now,
	}, nil
}

// setMAC2 sets mac2 of a handshake message: MAC(cookie, msg[:off]) with a
// cookie, all zeros without.
func setMAC2(pkt []byte, off int, cookie []byte) {
	var mac2 [16]byte
	if cookie != nil {
		mac2 = mac16(cookie, pkt[:off])
	}
	copy(pkt[off:], mac2[:])
}

// sessionKeys are the result of a completed handshake.
type sessionKeys struct {
	send, recv Key
	// assigned is the client's socket address that the data plane assigned.
	assigned addrPort20
}

// complete completes the handshake with the responder's response. It
// returns errDecrypt if the response cannot be authenticated, for example
// because of a wrong server key or PSK.
func (i *initiation) complete(id Identity, resp handshakeResponse) (sessionKeys, error) {
	ck := i.chainKey
	h := mixHash(i.hash, resp.ephemeral[:])
	ck = kdf1(ck, resp.ephemeral[:])

	ee, err := dh(i.ephemeral, resp.ephemeral)
	if err != nil {
		return sessionKeys{}, err
	}
	ck = kdf1(ck, ee[:])
	se, err := dh(id.Private, resp.ephemeral)
	if err != nil {
		return sessionKeys{}, err
	}
	ck = kdf1(ck, se[:])

	ck, tau, key := kdf3(ck, i.presharedKey[:])
	h = mixHash(h, tau[:])

	plain, err := open(key, 0, nil, resp.encryptedAddr[:], h[:])
	if err != nil {
		return sessionKeys{}, err
	}
	var assigned addrPort20
	copy(assigned[:], plain)

	send, recv := kdf2(ck, nil)
	return sessionKeys{send: send, recv: recv, assigned: assigned}, nil
}

// verifyResponseMAC1 checks mac1 of a handshake response, which the
// responder computes with the initiator's static public key.
func verifyResponseMAC1(pkt []byte, id Identity) bool {
	if len(pkt) != handshakeResponseLen {
		return false
	}
	key := hashOf(labelMAC1, id.Public[:])
	want := mac16(key[:], pkt[:handshakeResponseMAC1Off])
	got := pkt[handshakeResponseMAC1Off : handshakeResponseMAC1Off+16]
	return subtle.ConstantTimeCompare(want[:], got) == 1
}

// decryptCookie decrypts the cookie of a cookie reply to the initiation
// whose mac1 is mac1.
func decryptCookie(reply cookieReply, peer Key, mac1 [16]byte) ([]byte, error) {
	key := hashOf(labelCookie, peer[:])
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		panic(err) // the key size is fixed
	}
	cookie, err := aead.Open(nil, reply.nonce[:], reply.encryptedCookie[:], mac1[:])
	if err != nil {
		return nil, errDecrypt
	}
	return cookie, nil
}

// receivedInitiation is an authenticated handshake initiation, as the
// responder sees it.
type receivedInitiation struct {
	senderIndex uint32
	// peer is the static public key of the initiator.
	peer      Key
	timestamp [12]byte
	ephemeral Key
	chainKey  Key
	hash      Key
}

// verifyInitMAC1 checks mac1 of a handshake initiation to the responder with
// the static public key server, and returns mac1.
func verifyInitMAC1(pkt []byte, server Key) ([16]byte, bool) {
	if len(pkt) != handshakeInitLen || messageType(pkt) != typeHandshakeInit {
		return [16]byte{}, false
	}
	key := hashOf(labelMAC1, server[:])
	want := mac16(key[:], pkt[:handshakeInitMAC1Off])
	var got [16]byte
	copy(got[:], pkt[handshakeInitMAC1Off:handshakeInitMAC2Off])
	return got, subtle.ConstantTimeCompare(want[:], got[:]) == 1
}

// verifyMAC2 checks mac2 of a handshake initiation against a cookie.
func verifyMAC2(pkt []byte, cookie []byte) bool {
	want := mac16(cookie, pkt[:handshakeInitMAC2Off])
	return subtle.ConstantTimeCompare(want[:], pkt[handshakeInitMAC2Off:handshakeInitLen]) == 1
}

// consumeInitiation authenticates a handshake initiation to the responder
// id. It proves that the initiator holds the private key of its static key.
// The caller checks mac1 and mac2 first.
func consumeInitiation(id Identity, pkt []byte) (*receivedInitiation, error) {
	if len(pkt) != handshakeInitLen || messageType(pkt) != typeHandshakeInit {
		return nil, serrors.New("not a handshake initiation")
	}
	var ei Key
	copy(ei[:], pkt[8:40])
	ck := initialChainKey
	h := mixHash(initialHash, id.Public[:])
	h = mixHash(h, ei[:])
	ck = kdf1(ck, ei[:])
	es, err := dh(id.Private, ei)
	if err != nil {
		return nil, err
	}
	ck, key := kdf2(ck, es[:])
	staticPlain, err := open(key, 0, nil, pkt[40:88], h[:])
	if err != nil {
		return nil, err
	}
	h = mixHash(h, pkt[40:88])
	var peer Key
	copy(peer[:], staticPlain)
	ss, err := dh(id.Private, peer)
	if err != nil {
		return nil, err
	}
	ck, key = kdf2(ck, ss[:])
	ts, err := open(key, 0, nil, pkt[88:116], h[:])
	if err != nil {
		return nil, err
	}
	h = mixHash(h, pkt[88:116])
	r := &receivedInitiation{
		senderIndex: binary.LittleEndian.Uint32(pkt[4:]),
		peer:        peer,
		ephemeral:   ei,
		chainKey:    ck,
		hash:        h,
	}
	copy(r.timestamp[:], ts)
	return r, nil
}

// respond creates the handshake response that assigns the client the
// address assigned, and returns it with the responder's session keys.
func (r *receivedInitiation) respond(
	localIndex uint32,
	psk Key,
	assigned addrPort20,
) ([]byte, sessionKeys, error) {
	var er Key
	if _, err := rand.Read(er[:]); err != nil {
		return nil, sessionKeys{}, serrors.Wrap("generating ephemeral key", err)
	}
	erPub, err := curve25519.X25519(er[:], curve25519.Basepoint)
	if err != nil {
		return nil, sessionKeys{}, serrors.Wrap("deriving ephemeral key", err)
	}
	h := mixHash(r.hash, erPub)
	ck := kdf1(r.chainKey, erPub)
	ee, err := dh(er, r.ephemeral)
	if err != nil {
		return nil, sessionKeys{}, err
	}
	ck = kdf1(ck, ee[:])
	se, err := dh(er, r.peer)
	if err != nil {
		return nil, sessionKeys{}, err
	}
	ck = kdf1(ck, se[:])
	ck, tau, key := kdf3(ck, psk[:])
	h = mixHash(h, tau[:])
	encAddr := seal(key, 0, nil, assigned[:], h[:])

	pkt := make([]byte, handshakeResponseLen)
	binary.LittleEndian.PutUint32(pkt[0:], typeHandshakeResponse)
	binary.LittleEndian.PutUint32(pkt[4:], localIndex)
	binary.LittleEndian.PutUint32(pkt[8:], r.senderIndex)
	copy(pkt[12:], erPub)
	copy(pkt[44:], encAddr)
	mac1Key := hashOf(labelMAC1, r.peer[:])
	mac1 := mac16(mac1Key[:], pkt[:handshakeResponseMAC1Off])
	copy(pkt[handshakeResponseMAC1Off:], mac1[:])
	// mac2 stays zero: the responder has no cookie from the initiator.

	initSend, respSend := kdf2(ck, nil)
	return pkt, sessionKeys{send: respSend, recv: initSend, assigned: assigned}, nil
}

// cookieReplyPacket creates the cookie reply to the handshake message with
// the sender index receiverIndex and mac1, from the responder with the static
// public key server.
func cookieReplyPacket(receiverIndex uint32, cookie []byte, mac1 [16]byte, server Key) []byte {
	key := hashOf(labelCookie, server[:])
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		panic(err) // the key size is fixed
	}
	pkt := make([]byte, 32, cookieReplyLen)
	binary.LittleEndian.PutUint32(pkt[0:], typeCookieReply)
	binary.LittleEndian.PutUint32(pkt[4:], receiverIndex)
	if _, err := rand.Read(pkt[8:32]); err != nil {
		panic(err) // crypto/rand does not fail
	}
	return aead.Seal(pkt, pkt[8:32], cookie, mac1[:])
}
