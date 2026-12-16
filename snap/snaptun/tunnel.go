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

// Package snaptun implements the SNAP tunnel (snaptun-ng): the client side
// (Tunnel) and the responder side of a SNAP data plane (Server).
//
// The tunnel uses the WireGuard messages and the WireGuard Noise IKpsk2
// handshake. It differs from WireGuard in one point: the handshake response
// carries the client's socket address, as the SNAP data plane observes it,
// encrypted in place of the empty payload. The data plane uses this address
// as the client's SCION host address. The tunnel carries raw SCION packets
// without padding.
//
// The data plane binds a tunnel to the client's socket address and static
// identity. A client that reuses a local port must reuse the identity;
// otherwise the data plane drops the new identity's packets on that address
// for several minutes.
package snaptun

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"

	"github.com/frentsch/snap-go/internal/udpsock"
)

// Default timers. They follow WireGuard and the Rust SNAP client.
const (
	DefaultRekeyAfter        = 120 * time.Second
	DefaultRejectAfter       = 180 * time.Second
	DefaultRekeyTimeout      = 5 * time.Second
	DefaultRekeyAttemptTime  = 90 * time.Second
	DefaultKeepalive         = 10 * time.Second
	DefaultRehandshakeBudget = 600 * time.Second
	// cookieLifetime is how long a cookie from a cookie reply is used. The
	// responder rotates its secret every 120 s.
	cookieLifetime = 115 * time.Second
	// receiveQueueLen is the number of received packets that the tunnel
	// buffers for the reader. More wait in the socket's receive buffer; see
	// Tunnel.deliver.
	receiveQueueLen = 256
	// readerTimeout is how long the tunnel waits for the reader when the
	// receive queue is full before it takes the reader as idle.
	readerTimeout = 100 * time.Millisecond
	// receiveBatch is the largest number of messages that the tunnel
	// receives at once.
	receiveBatch = 32
)

const (
	// Overhead is the number of bytes that the tunnel adds to every SCION
	// packet: the outer IPv4 (20) and UDP (8) headers, the data message
	// header (16) and the Poly1305 tag (16). SNAP does not pad the packets,
	// and the data plane is reachable over IPv4 only.
	Overhead = 60
	// DefaultLinkMTU is the MTU of the link to the data plane that a tunnel
	// assumes if Config.LinkMTU is zero.
	DefaultLinkMTU = 1500
	// DefaultReadBuffer is the receive buffer that tunnels and servers ask
	// for on their sockets unless configured otherwise: 4 MiB, about 3 ms
	// at 10 Gbit/s.
	DefaultReadBuffer = udpsock.DefaultReadBuffer
	// minLinkMTU is the smallest link MTU that a tunnel accepts: IPv4's
	// minimum.
	minLinkMTU = 576
)

// MTU returns the largest SCION packet that a tunnel carries over a link
// with the given MTU, or over a link of DefaultLinkMTU if linkMTU is zero. It
// is at most MaxPacket.
func MTU(linkMTU uint16) uint16 {
	if linkMTU == 0 {
		linkMTU = DefaultLinkMTU
	}
	return min(linkMTU-Overhead, MaxPacket)
}

var (
	// ErrAddressChanged is returned when a re-handshake assigns a different
	// address than the first handshake. The application's SCION address is
	// then no longer valid.
	ErrAddressChanged = errors.New("SNAP data plane assigned a different address")
	// ErrHandshakeTimeout is returned when no handshake completes in time.
	ErrHandshakeTimeout = errors.New("SNAP handshake timed out")
	// ErrSessionExpired is returned when the session could not be renewed
	// within the re-handshake budget.
	ErrSessionExpired = errors.New("SNAP session expired and could not be renewed")
	// ErrNoSession is returned by WritePacket while no usable session exists.
	ErrNoSession = errors.New("no usable SNAP session")
	// ErrPacketTooBig is returned by WritePacket for a SCION packet larger
	// than the tunnel's MTU.
	ErrPacketTooBig = errors.New("SCION packet too big for the SNAP tunnel")
)

// Timers configures the timing of the tunnel. A zero field takes the
// default. Tests use shorter timers.
type Timers struct {
	// RekeyAfter is the session age after which a new handshake starts.
	RekeyAfter time.Duration
	// RejectAfter is the session age after which the session is not used.
	RejectAfter time.Duration
	// RekeyTimeout is the time after which a handshake initiation is sent
	// again if no response arrived.
	RekeyTimeout time.Duration
	// RekeyAttemptTime is the time after which one handshake attempt gives
	// up.
	RekeyAttemptTime time.Duration
	// Keepalive is the idle time after which a keepalive is sent.
	Keepalive time.Duration
	// RehandshakeBudget is how long a tunnel tries to renew an expired
	// session before it closes.
	RehandshakeBudget time.Duration
}

func (t Timers) withDefaults() Timers {
	set := func(d *time.Duration, def time.Duration) {
		if *d <= 0 {
			*d = def
		}
	}
	set(&t.RekeyAfter, DefaultRekeyAfter)
	set(&t.RejectAfter, DefaultRejectAfter)
	set(&t.RekeyTimeout, DefaultRekeyTimeout)
	set(&t.RekeyAttemptTime, DefaultRekeyAttemptTime)
	set(&t.Keepalive, DefaultKeepalive)
	set(&t.RehandshakeBudget, DefaultRehandshakeBudget)
	return t
}

// Config configures a tunnel.
type Config struct {
	// Identity is the client's static identity. It must be registered with
	// the SNAP control plane before the handshake.
	Identity Identity
	// ServerKey is the static public key of the data plane.
	ServerKey Key
	// DataPlane is the UDP address of the data plane.
	DataPlane netip.AddrPort
	// PresharedKey is the WireGuard PSK. The SNAP data plane uses none, which
	// is the zero key.
	PresharedKey Key
	// Timers configures the timing; zero fields take the defaults.
	Timers Timers
	// LinkMTU is the MTU of the link to the data plane. The tunnel carries
	// SCION packets of up to LinkMTU - Overhead bytes, but at most
	// MaxPacket. Zero means DefaultLinkMTU.
	LinkMTU uint16
	// ReadBuffer is the receive buffer, in bytes, to ask for on the tunnel's
	// socket. Zero takes DefaultReadBuffer; a negative value
	// keeps the kernel's default. Linux grants at most net.core.rmem_max
	// unless the process has CAP_NET_ADMIN.
	ReadBuffer int
}

// Tunnel is an established SNAP tunnel. It is safe for concurrent use.
type Tunnel struct {
	cfg    Config
	timers Timers
	conn   *udpsock.Conn

	established chan struct{}
	done        chan struct{}
	wg          sync.WaitGroup
	queue       chan received
	// readerIdle is set while nobody seems to read packets. Only the read
	// loop uses it.
	readerIdle bool

	mu           sync.Mutex
	current      *session
	previous     *session
	pending      *initiation
	attemptStart time.Time
	lastInitSent time.Time
	cookie       []byte
	cookieAt     time.Time
	assigned     netip.AddrPort
	lastSent     time.Time
	lostSince    time.Time
	closed       bool
	err          error
	readDeadline time.Time
	deadlineCh   chan struct{}

	// unanswered is when the first packet was sent after the last message
	// that arrived from the data plane, in Unix nanoseconds, or zero.
	unanswered atomic.Int64
}

// received is a packet in the receive queue. packet is a part of buf, which
// goes back to messageBufs once the packet is read.
type received struct {
	buf    *messageBuf
	packet []byte
}

// read copies the packet to b and recycles its buffer.
func (r received) read(b []byte) int {
	n := copy(b, r.packet)
	messageBufs.Put(r.buf)
	return n
}

// Dial performs the handshake with the data plane over conn and returns the
// established tunnel. The tunnel takes ownership of conn and closes it when
// it is closed. ctx limits the handshake only.
func Dial(ctx context.Context, conn *net.UDPConn, cfg Config) (*Tunnel, error) {
	if !cfg.DataPlane.IsValid() {
		return nil, serrors.New("invalid data plane address")
	}
	cfg.DataPlane = netip.AddrPortFrom(cfg.DataPlane.Addr().Unmap(), cfg.DataPlane.Port())
	if cfg.LinkMTU == 0 {
		cfg.LinkMTU = DefaultLinkMTU
	}
	if cfg.LinkMTU < minLinkMTU {
		return nil, serrors.New("link MTU too small", "link_mtu", cfg.LinkMTU, "min", minLinkMTU)
	}
	if size := udpsock.ReadBufferSize(cfg.ReadBuffer); size > 0 {
		granted, err := udpsock.SetReadBuffer(conn, size)
		if err != nil {
			return nil, err
		}
		if granted < size {
			log.Debug("SNAP tunnel: receive buffer smaller than requested",
				"requested", size, "granted", granted)
		}
	}
	batchConn, err := udpsock.NewConn(conn)
	if err != nil {
		return nil, err
	}
	t := &Tunnel{
		cfg:         cfg,
		timers:      cfg.Timers.withDefaults(),
		conn:        batchConn,
		established: make(chan struct{}),
		done:        make(chan struct{}),
		queue:       make(chan received, receiveQueueLen),
		deadlineCh:  make(chan struct{}),
	}
	t.wg.Add(2)
	go func() {
		defer log.HandlePanic()
		defer t.wg.Done()
		t.readLoop()
	}()

	t.mu.Lock()
	pkt, err := t.startInitiationLocked(time.Now(), true)
	t.mu.Unlock()
	if err != nil {
		t.wg.Done()
		_ = t.Close()
		return nil, err
	}
	t.send(pkt)

	go func() {
		defer log.HandlePanic()
		defer t.wg.Done()
		t.timerLoop()
	}()

	select {
	case <-t.established:
		return t, nil
	case <-t.done:
		return nil, t.Err()
	case <-ctx.Done():
		_ = t.Close()
		return nil, serrors.Wrap("SNAP handshake", ctx.Err())
	}
}

// LocalAddr returns the socket address that the data plane assigned to this
// client. The client uses it as its SCION host address and port.
func (t *Tunnel) LocalAddr() netip.AddrPort {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.assigned
}

// DataPlane returns the address of the data plane.
func (t *Tunnel) DataPlane() netip.AddrPort {
	return t.cfg.DataPlane
}

// Conn returns the UDP socket of the tunnel.
func (t *Tunnel) Conn() *net.UDPConn {
	return t.conn.UDPConn
}

// Done is closed when the tunnel closes.
func (t *Tunnel) Done() <-chan struct{} {
	return t.done
}

// Err returns why the tunnel closed, or nil if it is open or was closed by
// Close.
func (t *Tunnel) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

// Close closes the tunnel and its UDP socket.
func (t *Tunnel) Close() error {
	t.closeWithError(nil)
	t.wg.Wait()
	return nil
}

func (t *Tunnel) closeWithError(err error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	t.err = err
	t.mu.Unlock()
	close(t.done)
	_ = t.conn.Close()
	if err != nil {
		log.Info("SNAP tunnel closed", "data_plane", t.cfg.DataPlane, "err", err)
	}
}

// WritePacket sends a SCION packet through the tunnel. A packet larger than
// MTU fails with ErrPacketTooBig and is not sent.
func (t *Tunnel) WritePacket(p []byte) error {
	if mtu := t.MTU(); len(p) > int(mtu) {
		return fmt.Errorf("%w: %d bytes, MTU %d", ErrPacketTooBig, len(p), mtu)
	}
	now := time.Now()
	t.mu.Lock()
	if t.closed {
		err := t.closedErrLocked()
		t.mu.Unlock()
		return err
	}
	s := t.current
	t.mu.Unlock()
	if s == nil || now.Sub(s.created) >= t.timers.RejectAfter {
		return ErrNoSession
	}
	// p fits into the buffer, because the MTU is at most MaxPacket.
	buf := messageBufs.Get().(*messageBuf)
	defer messageBufs.Put(buf)
	pkt, err := s.appendSealed(buf[:0], p)
	if err != nil {
		return err
	}
	if _, err := t.conn.WriteToUDPAddrPort(pkt, t.cfg.DataPlane); err != nil {
		return err
	}
	if t.unanswered.Load() == 0 {
		t.unanswered.CompareAndSwap(0, now.UnixNano())
	}
	t.mu.Lock()
	t.lastSent = now
	t.mu.Unlock()
	return nil
}

// answered records that a message arrived from the data plane.
func (t *Tunnel) answered() {
	if t.unanswered.Load() != 0 {
		t.unanswered.Store(0)
	}
}

// silent reports whether the data plane has not answered for so long that it
// has probably lost the session, for example in a restart. It answers packets
// after Keepalive at the latest, with a keepalive. The rule is WireGuard's.
func (t *Tunnel) silent(now time.Time) bool {
	since := t.unanswered.Load()
	return since != 0 &&
		now.Sub(time.Unix(0, since)) >= t.timers.Keepalive+t.timers.RekeyTimeout
}

// MTU returns the largest SCION packet that the tunnel carries.
func (t *Tunnel) MTU() uint16 {
	return MTU(t.cfg.LinkMTU)
}

// ReadPacket reads the next SCION packet from the tunnel into b. A packet
// larger than b is truncated, as with a UDP socket.
func (t *Tunnel) ReadPacket(b []byte) (int, error) {
	for {
		t.mu.Lock()
		deadline, changed, closed := t.readDeadline, t.deadlineCh, t.closed
		t.mu.Unlock()
		if closed {
			// As with a UDP socket, a closed tunnel reports that it is
			// closed, even if the deadline has passed.
			n, _, err := t.readOnce(b, nil, nil)
			return n, err
		}

		var timer *time.Timer
		var timeout <-chan time.Time
		d := time.Until(deadline)
		if !deadline.IsZero() && d <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		// Do without the timer if a packet is there.
		select {
		case p := <-t.queue:
			return p.read(b), nil
		default:
		}
		if !deadline.IsZero() {
			timer = time.NewTimer(d)
			timeout = timer.C
		}
		n, retry, err := t.readOnce(b, timeout, changed)
		if timer != nil {
			timer.Stop()
		}
		if !retry {
			return n, err
		}
	}
}

func (t *Tunnel) readOnce(
	b []byte,
	timeout <-chan time.Time,
	deadlineChanged <-chan struct{},
) (int, bool, error) {
	select {
	case p := <-t.queue:
		return p.read(b), false, nil
	case <-t.done:
		// Deliver what is already queued first.
		select {
		case p := <-t.queue:
			return p.read(b), false, nil
		default:
		}
		t.mu.Lock()
		err := t.closedErrLocked()
		t.mu.Unlock()
		return 0, false, err
	case <-timeout:
		return 0, false, os.ErrDeadlineExceeded
	case <-deadlineChanged:
		return 0, true, nil
	}
}

// SetReadDeadline sets the deadline for ReadPacket. A zero value disables
// the deadline.
func (t *Tunnel) SetReadDeadline(d time.Time) {
	t.mu.Lock()
	t.readDeadline = d
	close(t.deadlineCh)
	t.deadlineCh = make(chan struct{})
	t.mu.Unlock()
}

func (t *Tunnel) closedErrLocked() error {
	if t.err != nil {
		return t.err
	}
	return net.ErrClosed
}

func (t *Tunnel) send(pkt []byte) {
	if _, err := t.conn.WriteToUDPAddrPort(pkt, t.cfg.DataPlane); err != nil {
		log.Debug("SNAP tunnel send failed", "err", err)
		return
	}
	t.mu.Lock()
	t.lastSent = time.Now()
	t.mu.Unlock()
}

// startInitiationLocked creates a new handshake initiation. newAttempt starts
// a new attempt; otherwise it is a retransmission within the attempt.
func (t *Tunnel) startInitiationLocked(now time.Time, newAttempt bool) ([]byte, error) {
	var idx [4]byte
	if _, err := rand.Read(idx[:]); err != nil {
		return nil, serrors.Wrap("generating index", err)
	}
	var cookie []byte
	if t.cookie != nil && now.Sub(t.cookieAt) < cookieLifetime {
		cookie = t.cookie
	}
	init, err := newInitiation(binary.LittleEndian.Uint32(idx[:]), t.cfg.Identity,
		t.cfg.ServerKey, t.cfg.PresharedKey, cookie, now)
	if err != nil {
		return nil, err
	}
	t.pending = init
	t.lastInitSent = now
	if newAttempt {
		t.attemptStart = now
	}
	return init.packet, nil
}

func (t *Tunnel) readLoop() {
	// The batch grows while more messages arrive than it takes, so that an
	// idle tunnel holds a single buffer.
	bufs := []*messageBuf{messageBufs.Get().(*messageBuf)}
	msgs := []udpsock.Message{{Buf: bufs[0][:]}}
	waiting := time.NewTimer(time.Hour)
	waiting.Stop()
	for {
		n, err := t.conn.ReadBatch(msgs)
		if err != nil {
			select {
			case <-t.done:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			t.closeWithError(serrors.Wrap("reading from SNAP data plane", err))
			return
		}
		for i, m := range msgs[:n] {
			if m.Addr != t.cfg.DataPlane {
				continue
			}
			pkt := m.Buf[:m.N]
			switch messageType(pkt) {
			case typeData:
				plain := t.openData(pkt)
				if len(plain) == 0 {
					continue // dropped, or a keepalive
				}
				if t.deliver(received{buf: bufs[i], packet: plain}, waiting) {
					// The buffer is the reader's now.
					bufs[i] = messageBufs.Get().(*messageBuf)
					msgs[i].Buf = bufs[i][:]
				}
			case typeHandshakeResponse:
				t.handleResponse(pkt)
			case typeCookieReply:
				t.handleCookieReply(pkt)
			default:
				log.Debug("SNAP tunnel: ignoring unknown message", "type", messageType(pkt))
			}
		}
		if n == len(msgs) && n < receiveBatch {
			for range n {
				buf := messageBufs.Get().(*messageBuf)
				bufs = append(bufs, buf)
				msgs = append(msgs, udpsock.Message{Buf: buf[:]})
			}
		}
	}
}

// openData decrypts a data message in place. It returns nil if the message
// is to be dropped, and an empty packet for a keepalive.
func (t *Tunnel) openData(pkt []byte) []byte {
	hdr, ok := parseDataHeader(pkt)
	if !ok {
		return nil
	}
	now := time.Now()
	t.mu.Lock()
	var s *session
	switch {
	case t.current != nil && hdr.receiverIndex == t.current.localIndex:
		s = t.current
	case t.previous != nil && hdr.receiverIndex == t.previous.localIndex:
		s = t.previous
	}
	t.mu.Unlock()
	if s == nil || now.Sub(s.created) >= t.timers.RejectAfter {
		return nil
	}
	plain, err := s.open(pkt, hdr)
	if err != nil {
		log.Debug("SNAP tunnel: dropping data message", "err", err)
		return nil
	}
	t.answered()
	return plain
}

// deliver puts a packet into the receive queue and reports whether it did.
//
// If the queue is full, it waits for the reader, so that further packets
// queue up in the socket's receive buffer as they do for a plain UDP socket.
// But the read loop must also get the handshake responses, which come
// through the same socket, or the session is never renewed. So deliver drops
// the packet instead while a handshake is going on, and if nobody has read
// for readerTimeout, for example because the application only sends; then it
// does not wait again until the queue has space.
func (t *Tunnel) deliver(p received, waiting *time.Timer) bool {
	select {
	case t.queue <- p:
		t.readerIdle = false
		return true
	default:
	}
	if t.readerIdle {
		return false
	}
	t.mu.Lock()
	handshaking := t.pending != nil
	t.mu.Unlock()
	if handshaking {
		return false
	}
	waiting.Reset(readerTimeout)
	defer waiting.Stop()
	select {
	case t.queue <- p:
		return true
	case <-waiting.C:
		log.Debug("SNAP tunnel: receive queue full and nobody reads, dropping packets")
		t.readerIdle = true
		return false
	case <-t.done:
		return false
	}
}

func (t *Tunnel) handleResponse(pkt []byte) {
	resp, ok := parseHandshakeResponse(pkt)
	if !ok {
		return
	}
	now := time.Now()
	t.mu.Lock()
	init := t.pending
	if init == nil || resp.receiverIndex != init.localIndex {
		t.mu.Unlock()
		return
	}
	if !verifyResponseMAC1(pkt, t.cfg.Identity) {
		t.mu.Unlock()
		log.Debug("SNAP tunnel: handshake response with invalid mac1")
		return
	}
	keys, err := init.complete(t.cfg.Identity, resp)
	if err != nil {
		t.mu.Unlock()
		log.Debug("SNAP tunnel: cannot authenticate handshake response", "err", err)
		return
	}
	assigned, err := keys.assigned.AddrPort()
	if err != nil {
		t.mu.Unlock()
		t.closeWithError(serrors.Wrap("invalid assigned address", err))
		return
	}
	first := !t.assigned.IsValid()
	if !first && assigned != t.assigned {
		t.mu.Unlock()
		t.closeWithError(serrors.JoinNoStack(ErrAddressChanged, nil,
			"old", t.assigned, "new", assigned))
		return
	}
	s := newSession(init.localIndex, resp.senderIndex, keys, now)
	t.previous = t.current
	t.current = s
	t.pending = nil
	t.lostSince = time.Time{}
	t.assigned = assigned
	t.answered()
	t.mu.Unlock()

	// The responder can use the session only after it received a data
	// message, so confirm the session with a keepalive right away.
	if ka, err := s.seal(nil); err == nil {
		t.send(ka)
	}
	if first {
		log.Debug("SNAP tunnel established", "data_plane", t.cfg.DataPlane,
			"assigned", assigned)
		close(t.established)
	}
}

func (t *Tunnel) handleCookieReply(pkt []byte) {
	reply, ok := parseCookieReply(pkt)
	if !ok {
		return
	}
	now := time.Now()
	t.mu.Lock()
	init := t.pending
	if init == nil || reply.receiverIndex != init.localIndex {
		t.mu.Unlock()
		return
	}
	cookie, err := decryptCookie(reply, t.cfg.ServerKey, init.mac1)
	if err != nil {
		t.mu.Unlock()
		log.Debug("SNAP tunnel: cannot decrypt cookie reply", "err", err)
		return
	}
	t.cookie = cookie
	t.cookieAt = now
	// The data plane is under load. Send the initiation again with mac2.
	resend, err := t.startInitiationLocked(now, false)
	t.mu.Unlock()
	if err == nil {
		t.send(resend)
	}
}

func (t *Tunnel) timerLoop() {
	tick := min(t.timers.RekeyTimeout, t.timers.Keepalive) / 5
	tick = max(tick, 10*time.Millisecond)
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-t.done:
			return
		case now := <-ticker.C:
			t.onTick(now)
		}
	}
}

func (t *Tunnel) onTick(now time.Time) {
	var out [][]byte
	var fail error

	t.mu.Lock()
	cur := t.current
	if cur != nil && now.Sub(cur.created) >= t.timers.RejectAfter {
		if t.lostSince.IsZero() {
			t.lostSince = now
		}
		if now.Sub(t.lostSince) >= t.timers.RehandshakeBudget {
			fail = ErrSessionExpired
		}
	}
	switch {
	case fail != nil:
	case t.pending != nil:
		switch {
		case now.Sub(t.attemptStart) >= t.timers.RekeyAttemptTime:
			t.pending = nil
			if cur == nil {
				fail = ErrHandshakeTimeout
			}
			// Otherwise, the next tick starts a new attempt while the
			// re-handshake budget lasts.
		case now.Sub(t.lastInitSent) >= t.timers.RekeyTimeout:
			if pkt, err := t.startInitiationLocked(now, false); err == nil {
				out = append(out, pkt)
			}
		}
	case cur != nil && (now.Sub(cur.created) >= t.timers.RekeyAfter || t.silent(now)):
		if pkt, err := t.startInitiationLocked(now, true); err == nil {
			out = append(out, pkt)
		}
	case cur != nil && now.Sub(t.lastSent) >= t.timers.Keepalive:
		if ka, err := cur.seal(nil); err == nil {
			out = append(out, ka)
		}
	}
	t.mu.Unlock()

	if fail != nil {
		t.closeWithError(fail)
		return
	}
	for _, pkt := range out {
		t.send(pkt)
	}
}
