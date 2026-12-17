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

// Package server implements the SNAP control plane: the ConnectRPC service
// anapaya.snap.v1.SnapControl, which tells clients where the data plane is
// and registers their tunnel identities, and the verification of SNAP
// tokens. It follows the Rust SNAP (scion-sdk snap-control), so the Rust,
// Java and Go SNAP clients can use it.
//
// A SNAP server combines it with a tunnel server: the Registry is the tunnel
// server's authorizer, so a tunnel only carries packets while its client's
// identity is registered with a valid token.
//
//	reg := server.NewRegistry()
//	tun, _ := snaptun.NewServer(conn, snaptun.ServerConfig{Identity: id, Authorizer: reg})
//	path, h, _ := server.NewControlHandler(server.ControlConfig{
//		Verifier:  verifier,
//		Registry:  reg,
//		DataPlane: server.StaticDataPlane{Address: addr, StaticKey: id.Public},
//	})
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"connectrpc.com/connect"

	pb "github.com/frentsch/snap-go/gen/anapaya/snap/v1"
	"github.com/frentsch/snap-go/gen/anapaya/snap/v1/snapv1connect"
	"github.com/frentsch/snap-go/snap/snaptun"
)

// DataPlane describes a SNAP data plane, as returned by
// GetSnapDataPlaneAddress.
type DataPlane struct {
	// Address is the UDP address of the tunnel server.
	Address netip.AddrPort
	// StaticKey is the static public key of the tunnel server.
	StaticKey snaptun.Key
	// TunControlAddress is the address or URL of the control plane where
	// clients register their identity for this data plane. If empty, the Go
	// and Java clients use the control plane they asked, but Anapaya's Rust
	// client (scion-stack) fails: set it to support that one.
	TunControlAddress string
}

// DataPlaneResolver picks the data plane for a client.
type DataPlaneResolver interface {
	// DataPlane returns the data plane for the client with the given IP
	// address.
	DataPlane(client netip.Addr) (DataPlane, error)
}

// StaticDataPlane is a DataPlaneResolver that returns the same data plane
// for every client.
type StaticDataPlane DataPlane

// DataPlane implements DataPlaneResolver.
func (d StaticDataPlane) DataPlane(netip.Addr) (DataPlane, error) {
	return DataPlane(d), nil
}

// ControlConfig configures the control plane handler.
type ControlConfig struct {
	// Verifier verifies the SNAP token of every request. Required.
	Verifier *Verifier
	// Registry stores the identity registrations. Required.
	Registry *Registry
	// DataPlane picks the data plane for GetSnapDataPlaneAddress. Required.
	DataPlane DataPlaneResolver
	// Logger logs rejected tokens and registrations. The default discards.
	Logger *slog.Logger
}

type claimsKey struct{}

// ClaimsFromContext returns the verified token claims of a request to the
// control plane handler.
func ClaimsFromContext(ctx context.Context) (Claims, bool) {
	c, ok := ctx.Value(claimsKey{}).(Claims)
	return c, ok
}

// NewControlHandler returns the path and handler of the SnapControl service,
// for an http.ServeMux. Every request needs a SNAP token as bearer token; as
// in the Rust SNAP, a request without a valid one gets HTTP 401 (connect
// code Unauthenticated) with the reason in the body.
func NewControlHandler(cfg ControlConfig,
	opts ...connect.HandlerOption) (string, http.Handler, error) {

	switch {
	case cfg.Verifier == nil:
		return "", nil, errors.New("control plane needs a token verifier")
	case cfg.Registry == nil:
		return "", nil, errors.New("control plane needs an identity registry")
	case cfg.DataPlane == nil:
		return "", nil, errors.New("control plane needs a data plane resolver")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	svc := &controlService{cfg: cfg, now: time.Now}
	path, h := snapv1connect.NewSnapControlHandler(svc, opts...)
	return path, RequireToken(h, cfg.Verifier, cfg.Logger), nil
}

// RequireToken wraps a handler so that it only serves requests with a valid
// SNAP token as bearer token, and answers others with HTTP 401, as the
// control plane does. The handler finds the claims with ClaimsFromContext. A
// nil logger discards.
func RequireToken(next http.Handler, v *Verifier, log *slog.Logger) http.Handler {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &authHandler{next: next, verifier: v, log: log}
}

type authHandler struct {
	next     http.Handler
	verifier *Verifier
	log      *slog.Logger
}

func (a *authHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, err := bearerToken(r.Header)
	if err == nil {
		var claims Claims
		if claims, err = a.verifier.Verify(r.Context(), token); err == nil {
			a.next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), claimsKey{}, claims)))
			return
		}
	}
	a.log.Debug("Rejected SNAP token", "remote", r.RemoteAddr, "err", err)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	fmt.Fprintf(w, "SNAP Token validation failed: %v", err)
}

func bearerToken(h http.Header) (string, error) {
	v := h.Values("Authorization")
	if len(v) == 0 {
		return "", errors.New("authorization header is missing")
	}
	token, ok := strings.CutPrefix(v[0], "Bearer ")
	if !ok {
		return "", errors.New("authorization header is not a bearer token")
	}
	return token, nil
}

type controlService struct {
	cfg ControlConfig
	now func() time.Time
}

func (s *controlService) GetSnapDataPlaneAddress(ctx context.Context,
	req *connect.Request[pb.GetSnapDataPlaneAddressRequest],
) (*connect.Response[pb.GetSnapDataPlaneAddressResponse], error) {

	client, err := peerIP(req.Peer().Addr)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	dp, err := s.cfg.DataPlane.DataPlane(client)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable,
			fmt.Errorf("resolving data plane: %w", err))
	}
	rep := &pb.GetSnapDataPlaneAddressResponse{
		Address:          dp.Address.String(),
		SnapStaticX25519: dp.StaticKey[:],
	}
	if dp.TunControlAddress != "" {
		rep.SnapTunControlAddress = &dp.TunControlAddress
	}
	return connect.NewResponse(rep), nil
}

func (s *controlService) RegisterSnapTunIdentity(ctx context.Context,
	req *connect.Request[pb.RegisterSnapTunIdentityRequest],
) (*connect.Response[pb.RegisterSnapTunIdentityResponse], error) {

	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeInternal, errors.New("no token claims"))
	}
	now := s.now()
	lifetime := claims.Expiry.Sub(now)
	if lifetime < 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("expiration time is in the past"))
	}
	if len(req.Msg.GetInitiatorStaticX25519()) != snaptun.KeySize {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("initiator identity is not 32 bytes"))
	}
	// The PSK share is not used yet, but it must be well-formed, as in the
	// Rust SNAP: 32 bytes, or 32 zero bytes for none.
	if len(req.Msg.GetPskShare()) != snaptun.KeySize {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("psk share is not 32 bytes"))
	}
	var identity snaptun.Key
	copy(identity[:], req.Msg.GetInitiatorStaticX25519())
	fresh, err := s.cfg.Registry.Register(now, Registration{
		TokenID:      claims.ID,
		Subscription: claims.Subscription,
		Limits:       claims.Limits,
		IssuedAt:     claims.IssuedAt,
		Identity:     identity,
		Lifetime:     lifetime,
		TokenKey:     claims.Key,
	})
	if err != nil {
		s.cfg.Logger.Info("Refused identity", "key", claims.ID,
			"subscription", claims.Subscription, "err", err)
		return nil, connect.NewError(connect.CodeAlreadyExists, err)
	}
	if fresh {
		s.cfg.Logger.Info("Registered identity", "key", claims.ID,
			"subscription", claims.Subscription,
			"identity", fmt.Sprintf("%x", identity[:4]), "lifetime", lifetime.Round(time.Second))
	} else {
		s.cfg.Logger.Info("Re-registered identity", "key", claims.ID,
			"subscription", claims.Subscription)
	}
	return connect.NewResponse(&pb.RegisterSnapTunIdentityResponse{
		PskShare: make([]byte, snaptun.KeySize),
	}), nil
}

func peerIP(addr string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parsing client address %q: %w", addr, err)
	}
	return ip.Unmap(), nil
}

var _ snapv1connect.SnapControlHandler = (*controlService)(nil)
