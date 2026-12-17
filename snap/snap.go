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

// Package snap connects a host to SCION through a SNAP.
//
// A SNAP lets a host without a local SCION installation use SCION. The host
// sends its SCION packets through a tunnel to the SNAP's data plane, which
// forwards them to the routers of its AS. The SNAP control plane tells the
// host where the data plane is and authorizes the host's tunnel identity. The
// SNAP token, a bearer token, authenticates the host.
//
// The data plane assigns each tunnel the socket address that it observes,
// and the host uses this address as its SCION host address and port. Thus
// every SCION socket has its own tunnel.
//
// The SNAP data plane accepts only packets with a standard SCION path or an
// empty path, and only with the assigned IP as the SCION source address.
//
// Use a Dialer as the Underlay of an snet.SCIONNetwork.
package snap

import (
	"context"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"connectrpc.com/connect"

	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/snet"

	"github.com/frentsch/snap-go/endhost"
	pb "github.com/frentsch/snap-go/gen/anapaya/snap/v1"
	"github.com/frentsch/snap-go/gen/anapaya/snap/v1/snapv1connect"
	"github.com/frentsch/snap-go/snap/snaptun"
)

// DataPlane describes the data plane of a SNAP.
type DataPlane struct {
	// Address is the UDP address of the data plane.
	Address netip.AddrPort
	// ServerKey is the static public key of the data plane.
	ServerKey snaptun.Key
	// TunControlURL is the URL of the API where the client registers its
	// tunnel identity. It may be the SNAP control plane itself.
	TunControlURL string
}

// ControlClient is a client of the SNAP control plane.
type ControlClient struct {
	url    string
	client snapv1connect.SnapControlClient
}

// ControlOption configures a ControlClient.
type ControlOption func(*controlOptions)

type controlOptions struct {
	httpClient  connect.HTTPClient
	tokenSource endhost.TokenSource
}

// WithHTTPClient sets the HTTP client. The default is http.DefaultClient.
func WithHTTPClient(c connect.HTTPClient) ControlOption {
	return func(o *controlOptions) {
		o.httpClient = c
	}
}

// WithTokenSource sets the source of the SNAP token.
func WithTokenSource(ts endhost.TokenSource) ControlOption {
	return func(o *controlOptions) {
		o.tokenSource = ts
	}
}

// NewControlClient creates a client for the SNAP control plane at url. A URL
// without a scheme uses "https".
func NewControlClient(url string, opts ...ControlOption) (*ControlClient, error) {
	o := controlOptions{httpClient: http.DefaultClient}
	for _, opt := range opts {
		opt(&o)
	}
	if url == "" {
		return nil, serrors.New("empty SNAP control plane URL")
	}
	url = normalizeURL(url)
	var clientOpts []connect.ClientOption
	if o.tokenSource != nil {
		clientOpts = append(clientOpts, connect.WithInterceptors(bearer{ts: o.tokenSource}))
	}
	return &ControlClient{
		url:    url,
		client: snapv1connect.NewSnapControlClient(o.httpClient, url, clientOpts...),
	}, nil
}

func normalizeURL(url string) string {
	if !strings.Contains(url, "://") {
		url = "https://" + url
	}
	return strings.TrimSuffix(url, "/")
}

// DataPlane returns the details of the SNAP's data plane. A host name in the
// data plane address is resolved to an IPv4 address, because the data plane
// accepts IPv4 only.
func (c *ControlClient) DataPlane(ctx context.Context) (DataPlane, error) {
	rep, err := c.client.GetSnapDataPlaneAddress(ctx,
		connect.NewRequest(&pb.GetSnapDataPlaneAddressRequest{}))
	if err != nil {
		return DataPlane{}, serrors.Wrap("getting SNAP data plane address", err)
	}
	msg := rep.Msg
	key := msg.GetSnapStaticX25519()
	if len(key) != snaptun.KeySize {
		return DataPlane{}, serrors.New("SNAP data plane key has the wrong size",
			"size", len(key))
	}
	address, err := resolveIPv4(ctx, msg.GetAddress())
	if err != nil {
		return DataPlane{}, err
	}
	dp := DataPlane{Address: address, TunControlURL: c.url}
	copy(dp.ServerKey[:], key)
	if u := msg.GetSnapTunControlAddress(); u != "" {
		dp.TunControlURL = normalizeURL(u)
	}
	return dp, nil
}

// RegisterIdentity registers the static public key of a tunnel identity. It
// returns the PSK share of the server. The SNAP data plane currently uses no
// PSK, so the tunnel ignores it.
func (c *ControlClient) RegisterIdentity(ctx context.Context, public snaptun.Key) ([]byte, error) {
	rep, err := c.client.RegisterSnapTunIdentity(ctx, connect.NewRequest(
		&pb.RegisterSnapTunIdentityRequest{
			InitiatorStaticX25519: public[:],
			PskShare:              make([]byte, snaptun.KeySize),
		}))
	if err != nil {
		return nil, serrors.Wrap("registering SNAP tunnel identity", err)
	}
	return rep.Msg.GetPskShare(), nil
}

func resolveIPv4(ctx context.Context, hostPort string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(hostPort); err == nil {
		if !ap.Addr().Unmap().Is4() {
			return netip.AddrPort{}, serrors.New("SNAP data plane address is not IPv4",
				"address", hostPort)
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return netip.AddrPort{}, serrors.Wrap("parsing SNAP data plane address", err,
			"address", hostPort)
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return netip.AddrPort{}, serrors.Wrap("parsing SNAP data plane port", err,
			"address", hostPort)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, serrors.Wrap("resolving SNAP data plane address", err,
			"address", hostPort)
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(port)), nil
}

// Config configures a Dialer.
type Config struct {
	// ControlURL is the URL of the SNAP control plane.
	ControlURL string
	// TokenSource provides the SNAP token.
	TokenSource endhost.TokenSource
	// HTTPClient is the HTTP client for the control plane. The default is
	// http.DefaultClient.
	HTTPClient connect.HTTPClient
	// Identity is the tunnel identity. If it is nil, the dialer generates
	// one. An application that binds its tunnels to fixed local ports must
	// keep its identity across restarts; see package snaptun.
	Identity *snaptun.Identity
	// Timers configures the tunnels; zero fields take the defaults.
	Timers snaptun.Timers
	// LinkMTU is the MTU of the link to the data plane. The tunnels carry
	// SCION packets of up to LinkMTU - snaptun.Overhead bytes. Zero means
	// snaptun.DefaultLinkMTU.
	LinkMTU uint16
	// ReadBuffer is the receive buffer of the tunnels' sockets; see
	// snaptun.Config.ReadBuffer.
	ReadBuffer int
}

// RenewingTokenSource is a token source whose token is replaced over time,
// for example aa.TokenSource.
type RenewingTokenSource interface {
	endhost.TokenSource
	// Renewed returns a channel that is closed when the token is next
	// replaced by a renewed one.
	Renewed() <-chan struct{}
}

// Identity registration retries. The values are those of the Rust SNAP
// client (snap-tun SnapTunEndpoint).
const (
	registrationMinDelay = 1 * time.Second
	registrationMaxDelay = 20 * time.Second
	registrationFactor   = 1.2
	registrationJitter   = 100 * time.Millisecond
	// registrationMaxAttempts is the number of attempts after a token
	// renewal. The first registration uses half of them.
	registrationMaxAttempts = 10
	// registrationTimeout bounds each attempt, like the request timeout of
	// the Rust client.
	registrationTimeout = 30 * time.Second
)

// registrationBackoff returns the delay before the given retry: the minimum
// delay times the factor to the power of attempt, at most the maximum delay,
// plus a random jitter of at most min(jitter, delay).
func registrationBackoff(attempt int) time.Duration {
	delay := min(
		float64(registrationMinDelay)*math.Pow(registrationFactor, float64(attempt)),
		float64(registrationMaxDelay),
	)
	jitter := min(float64(registrationJitter), delay) * rand.Float64()
	return time.Duration(delay + jitter)
}

// Dialer opens SNAP tunnels to one SNAP. All tunnels share one identity.
// The dialer registers the identity with the SNAP and, if the token source
// is a RenewingTokenSource, registers it again after every token renewal:
// the registration expires with the token that it was made with. Dialer
// implements snet.UnderlayDialer.
type Dialer struct {
	dataPlane  DataPlane
	identity   snaptun.Identity
	timers     snaptun.Timers
	linkMTU    uint16
	readBuffer int
	tunControl *ControlClient

	cancel context.CancelFunc
	done   chan struct{}
}

// NewDialer gets the data plane details from the SNAP control plane and
// registers the tunnel identity. Close the dialer to stop registering the
// identity again after token renewals.
func NewDialer(ctx context.Context, cfg Config) (*Dialer, error) {
	opts := []ControlOption{}
	if cfg.HTTPClient != nil {
		opts = append(opts, WithHTTPClient(cfg.HTTPClient))
	}
	if cfg.TokenSource != nil {
		opts = append(opts, WithTokenSource(cfg.TokenSource))
	}
	control, err := NewControlClient(cfg.ControlURL, opts...)
	if err != nil {
		return nil, err
	}
	dp, err := control.DataPlane(ctx)
	if err != nil {
		return nil, err
	}

	var id snaptun.Identity
	if cfg.Identity != nil {
		id = *cfg.Identity
	} else if id, err = snaptun.NewIdentity(); err != nil {
		return nil, err
	}

	tunControl := control
	if dp.TunControlURL != control.url {
		if tunControl, err = NewControlClient(dp.TunControlURL, opts...); err != nil {
			return nil, err
		}
	}
	d := &Dialer{
		dataPlane:  dp,
		identity:   id,
		timers:     cfg.Timers,
		linkMTU:    cfg.LinkMTU,
		readBuffer: cfg.ReadBuffer,
		tunControl: tunControl,
		done:       make(chan struct{}),
	}
	// Take the renewal channel before the first registration, so that a
	// renewal in between is not missed.
	rts, renewing := cfg.TokenSource.(RenewingTokenSource)
	var renewed <-chan struct{}
	if renewing {
		renewed = rts.Renewed()
	}
	if err := d.register(ctx, registrationMaxAttempts/2); err != nil {
		return nil, err
	}
	log.Debug("SNAP identity registered", "data_plane", dp.Address)

	loopCtx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	if !renewing {
		close(d.done)
		return d, nil
	}
	go func() {
		defer log.HandlePanic()
		defer close(d.done)
		d.registrationLoop(loopCtx, rts, renewed)
	}()
	return d, nil
}

// Close stops registering the identity again after token renewals. Tunnels
// that the dialer opened stay open.
func (d *Dialer) Close() error {
	if d.cancel != nil {
		d.cancel()
	}
	<-d.done
	return nil
}

// register registers the identity, with up to maxAttempts attempts and
// exponential backoff between them.
func (d *Dialer) register(ctx context.Context, maxAttempts int) error {
	for attempt := 0; ; {
		actx, cancel := context.WithTimeout(ctx, registrationTimeout)
		_, err := d.tunControl.RegisterIdentity(actx, d.identity.Public)
		cancel()
		if err == nil {
			return nil
		}
		if attempt == maxAttempts-1 || ctx.Err() != nil {
			return err
		}
		attempt++
		delay := registrationBackoff(attempt)
		log.Debug("SNAP identity registration failed, retrying", "err", err,
			"attempt", attempt, "retry", delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
	}
}

// registrationLoop registers the identity again after each token renewal.
func (d *Dialer) registrationLoop(
	ctx context.Context,
	ts RenewingTokenSource,
	renewed <-chan struct{},
) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-renewed:
		}
		renewed = ts.Renewed()
		if err := d.register(ctx, registrationMaxAttempts); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Error("Registering SNAP identity after token renewal failed",
				"data_plane", d.dataPlane.Address, "err", err)
			continue
		}
		log.Debug("SNAP identity registered again after token renewal",
			"data_plane", d.dataPlane.Address)
	}
}

// DataPlane returns the data plane of the SNAP.
func (d *Dialer) DataPlane() DataPlane {
	return d.dataPlane
}

// MTU returns the largest SCION packet that the dialer's tunnels carry.
func (d *Dialer) MTU() uint16 {
	return snaptun.MTU(d.linkMTU)
}

// DialTunnel opens a tunnel from a new UDP socket on local. local may be nil
// or have an unspecified IP or a zero port.
func (d *Dialer) DialTunnel(ctx context.Context, local *net.UDPAddr) (*snaptun.Tunnel, error) {
	bind := &net.UDPAddr{}
	if local != nil {
		bind.Port = local.Port
		if !local.IP.IsUnspecified() {
			bind.IP = local.IP
		}
	}
	conn, err := net.ListenUDP("udp4", bind)
	if err != nil {
		return nil, serrors.Wrap("opening SNAP tunnel socket", err)
	}
	tun, err := snaptun.Dial(ctx, conn, snaptun.Config{
		Identity:   d.identity,
		ServerKey:  d.dataPlane.ServerKey,
		DataPlane:  d.dataPlane.Address,
		Timers:     d.timers,
		LinkMTU:    d.linkMTU,
		ReadBuffer: d.readBuffer,
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tun, nil
}

// DialUnderlay implements snet.UnderlayDialer.
func (d *Dialer) DialUnderlay(ctx context.Context, local *net.UDPAddr) (snet.UnderlayConn, error) {
	tun, err := d.DialTunnel(ctx, local)
	if err != nil {
		return nil, err
	}
	return NewUnderlayConn(tun), nil
}

// UnderlayConn carries the SCION packets of one socket through a SNAP
// tunnel. Its local address is the address that the data plane assigned.
// It implements snet.UnderlayConn.
type UnderlayConn struct {
	tun       *snaptun.Tunnel
	local     *net.UDPAddr
	dataPlane *net.UDPAddr

	mu            sync.Mutex
	writeDeadline time.Time
}

// NewUnderlayConn wraps an established tunnel.
func NewUnderlayConn(tun *snaptun.Tunnel) *UnderlayConn {
	return &UnderlayConn{
		tun:       tun,
		local:     net.UDPAddrFromAddrPort(tun.LocalAddr()),
		dataPlane: net.UDPAddrFromAddrPort(tun.DataPlane()),
	}
}

// Tunnel returns the tunnel of the connection.
func (c *UnderlayConn) Tunnel() *snaptun.Tunnel {
	return c.tun
}

// ReadFrom reads a SCION packet. The address is the data plane, which is
// the last hop of every packet.
func (c *UnderlayConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.tun.ReadPacket(b)
	if err != nil {
		return 0, nil, err
	}
	return n, c.dataPlane, nil
}

// WriteTo sends a SCION packet through the tunnel. The address, the next hop
// of the path, is ignored, because the data plane forwards every packet.
func (c *UnderlayConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	deadline := c.writeDeadline
	c.mu.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	if err := c.tun.WritePacket(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Close closes the tunnel.
func (c *UnderlayConn) Close() error {
	return c.tun.Close()
}

// LocalAddr returns the assigned address.
func (c *UnderlayConn) LocalAddr() net.Addr {
	return c.local
}

// SetDeadline sets the read and write deadlines.
func (c *UnderlayConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

// SetReadDeadline sets the read deadline.
func (c *UnderlayConn) SetReadDeadline(t time.Time) error {
	c.tun.SetReadDeadline(t)
	return nil
}

// SetWriteDeadline sets the write deadline. Writes do not block, so the
// deadline only makes writes fail once it has passed.
func (c *UnderlayConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}

// SyscallConn returns the raw connection of the tunnel's UDP socket.
func (c *UnderlayConn) SyscallConn() (syscall.RawConn, error) {
	return c.tun.Conn().SyscallConn()
}

// SetReadBuffer sets the receive buffer of the tunnel's UDP socket.
func (c *UnderlayConn) SetReadBuffer(bytes int) error {
	return c.tun.Conn().SetReadBuffer(bytes)
}

// SetWriteBuffer sets the send buffer of the tunnel's UDP socket.
func (c *UnderlayConn) SetWriteBuffer(bytes int) error {
	return c.tun.Conn().SetWriteBuffer(bytes)
}

// bearer adds the SNAP token to each request.
type bearer struct {
	ts endhost.TokenSource
}

func (b bearer) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		token, err := b.ts.Token(ctx)
		if err != nil {
			return nil, serrors.Wrap("getting SNAP token", err)
		}
		if token != "" {
			req.Header().Set("Authorization", "Bearer "+token)
		}
		return next(ctx, req)
	}
}

func (b bearer) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (b bearer) WrapStreamingHandler(
	next connect.StreamingHandlerFunc,
) connect.StreamingHandlerFunc {
	return next
}
