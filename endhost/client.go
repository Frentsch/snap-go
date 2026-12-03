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

// Package endhost implements a client for the SCION endhost API, as specified
// in scionproto's doc/dev/design/endhost-api.rst.
//
// This package is an interim replacement for the official client, which is
// being merged into scionproto (scionproto/scion#5037 and the parts of #5013).
// It talks to the same endpoints. Once the official client is merged, switch
// to it and delete this package together with proto/scion/endhost and
// gen/scion/endhost: two generated copies of scion.endhost.v1 cannot be linked
// into one binary.
//
// The client covers the mandatory services: underlay discovery
// (UnderlayService) and path segment retrieval (SegmentsService). The optional
// TrustService and DRKey service are not implemented yet.
package endhost

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"connectrpc.com/connect"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	seg "github.com/scionproto/scion/pkg/segment"

	pb "github.com/frentsch/snap-go/gen/scion/endhost/v1"
	"github.com/frentsch/snap-go/gen/scion/endhost/v1/endhostv1connect"
)

const (
	// APIVersionHeader is the response header that carries the API version
	// of the server.
	APIVersionHeader = "Endhost-API-Version"
	// ServerVersionHeader is the response header that carries the
	// implementation version of the server. It is only for diagnostics.
	ServerVersionHeader = "Endhost-API-Server-Version"

	// MaxPageSize is the largest page size that a server returns.
	MaxPageSize = 64
)

// TokenSource provides the bearer token that the client sends with each
// request. A SNAP host typically uses its SNAP token.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// StaticToken is a TokenSource that always returns the same token.
type StaticToken string

// Token returns the token.
func (t StaticToken) Token(context.Context) (string, error) {
	return string(t), nil
}

// Option configures a Client.
type Option func(*options)

type options struct {
	httpClient  connect.HTTPClient
	tokenSource TokenSource
}

// WithHTTPClient sets the HTTP client. The default is http.DefaultClient.
func WithHTTPClient(c connect.HTTPClient) Option {
	return func(o *options) {
		o.httpClient = c
	}
}

// WithTokenSource sets the source of the bearer token. Without a token
// source, the client sends no Authorization header.
func WithTokenSource(ts TokenSource) Option {
	return func(o *options) {
		o.tokenSource = ts
	}
}

// Client is a client for the SCION endhost API. It is safe for concurrent
// use.
type Client struct {
	underlays endhostv1connect.UnderlayServiceClient
	segments  endhostv1connect.SegmentsServiceClient

	mu            sync.Mutex
	apiVersion    string
	serverVersion string
}

// NewClient creates a client for the endhost API at baseURL. The base URL
// contains the scheme, host, port and an optional path prefix, for example
// "https://endhost.example.org:443". A base URL without a scheme uses
// "https".
func NewClient(baseURL string, opts ...Option) (*Client, error) {
	o := options{httpClient: http.DefaultClient}
	for _, opt := range opts {
		opt(&o)
	}
	if baseURL == "" {
		return nil, serrors.New("empty endhost API URL")
	}
	if !strings.Contains(baseURL, "://") {
		baseURL = "https://" + baseURL
	}
	baseURL = strings.TrimSuffix(baseURL, "/")

	c := &Client{}
	interceptors := []connect.Interceptor{versionInterceptor{c: c}}
	if o.tokenSource != nil {
		interceptors = append(interceptors, bearerInterceptor{ts: o.tokenSource})
	}
	// The endhost API requires the binary protobuf encoding
	// (application/proto), which is the connect default.
	clientOpts := []connect.ClientOption{connect.WithInterceptors(interceptors...)}
	c.underlays = endhostv1connect.NewUnderlayServiceClient(o.httpClient, baseURL, clientOpts...)
	c.segments = endhostv1connect.NewSegmentsServiceClient(o.httpClient, baseURL, clientOpts...)
	return c, nil
}

// APIVersion returns the API version that the server reported in its last
// response, for example "1.0". It returns the empty string before the first
// response. A server that sends no version header implements minor version
// 0 of the major version in the request path.
func (c *Client) APIVersion() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.apiVersion
}

// ServerVersion returns the server implementation version that the server
// reported in its last response. It is only for diagnostics.
func (c *Client) ServerVersion() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.serverVersion
}

// Underlays describes the transport underlays of the local ASes.
type Underlays struct {
	// Routers are the SCION routers of the UDP/IP underlay.
	Routers []Router
	// LocalASes are the local ASes of the UDP/IP underlay.
	LocalASes []LocalAS
	// Snaps are the SNAPs of the SNAP underlay.
	Snaps []Snap
}

// Router is a SCION router of the UDP/IP underlay.
type Router struct {
	// IA is the AS of the router.
	IA addr.IA
	// Address is the UDP endpoint of the router's internal interface.
	Address netip.AddrPort
	// Interfaces are the external SCION interface IDs of the router.
	Interfaces []uint16
	// DirectPorts is the inclusive range of direct ports. Start > End is the
	// empty range. A server that sends no range makes all ports direct.
	DirectPorts PortRange
}

// PortRange is an inclusive range of ports. A range with Start > End is
// empty.
type PortRange struct {
	Start uint16
	End   uint16
}

// AllPorts is the port range that contains all ports.
var AllPorts = PortRange{Start: 1, End: 65535}

// Empty returns whether the range contains no port.
func (r PortRange) Empty() bool {
	return r.Start > r.End
}

// LocalAS is a local AS of the UDP/IP underlay.
type LocalAS struct {
	IA addr.IA
	// MTU is the maximum size in bytes of a SCION packet inside the AS.
	MTU uint16
}

// Snap is a SNAP of the SNAP underlay.
type Snap struct {
	// Address is the address (host:port) of the SNAP control plane API. It
	// may contain a host name.
	Address string
	// IAs are the ASes that the SNAP serves.
	IAs []addr.IA
}

// LocalIAs returns all ASes that the underlays mention, without duplicates,
// in the order in which they first appear.
func (u Underlays) LocalIAs() []addr.IA {
	seen := map[addr.IA]struct{}{}
	var ias []addr.IA
	add := func(ia addr.IA) {
		if ia.IsZero() {
			return
		}
		if _, ok := seen[ia]; ok {
			return
		}
		seen[ia] = struct{}{}
		ias = append(ias, ia)
	}
	for _, as := range u.LocalASes {
		add(as.IA)
	}
	for _, r := range u.Routers {
		add(r.IA)
	}
	for _, s := range u.Snaps {
		for _, ia := range s.IAs {
			add(ia)
		}
	}
	return ias
}

// ListUnderlays returns the underlays of the local AS ia. The zero IA
// requests the underlays of all local ASes.
func (c *Client) ListUnderlays(ctx context.Context, ia addr.IA) (Underlays, error) {
	req := &pb.ListUnderlaysRequest{}
	if !ia.IsZero() {
		v := uint64(ia)
		req.IsdAs = &v
	}
	rep, err := c.underlays.ListUnderlays(ctx, connect.NewRequest(req))
	if err != nil {
		return Underlays{}, serrors.Wrap("listing underlays", err)
	}
	return underlaysFromPB(rep.Msg)
}

func underlaysFromPB(msg *pb.ListUnderlaysResponse) (Underlays, error) {
	var u Underlays
	if udp := msg.GetUdp(); udp != nil {
		for _, r := range udp.GetRouters() {
			router, err := routerFromPB(r)
			if err != nil {
				return Underlays{}, err
			}
			u.Routers = append(u.Routers, router)
		}
		for _, as := range udp.GetLocalAses() {
			mtu := as.GetMtu()
			if mtu > 0xffff {
				return Underlays{}, serrors.New("MTU out of range",
					"isd_as", addr.IA(as.GetIsdAs()), "mtu", mtu)
			}
			u.LocalASes = append(u.LocalASes, LocalAS{
				IA:  addr.IA(as.GetIsdAs()),
				MTU: uint16(mtu),
			})
		}
	}
	if snap := msg.GetSnap(); snap != nil {
		for _, s := range snap.GetSnaps() {
			if s.GetAddress() == "" {
				return Underlays{}, serrors.New("SNAP without address")
			}
			ias := make([]addr.IA, 0, len(s.GetIsdAses()))
			for _, ia := range s.GetIsdAses() {
				ias = append(ias, addr.IA(ia))
			}
			u.Snaps = append(u.Snaps, Snap{Address: s.GetAddress(), IAs: ias})
		}
	}
	return u, nil
}

func routerFromPB(r *pb.Router) (Router, error) {
	address, err := netip.ParseAddrPort(r.GetAddress())
	if err != nil {
		return Router{}, serrors.Wrap("parsing router address", err,
			"isd_as", addr.IA(r.GetIsdAs()), "address", r.GetAddress())
	}
	ifIDs := make([]uint16, 0, len(r.GetInterfaces()))
	for _, id := range r.GetInterfaces() {
		if id > 0xffff {
			return Router{}, serrors.New("interface ID out of range",
				"isd_as", addr.IA(r.GetIsdAs()), "interface", id)
		}
		ifIDs = append(ifIDs, uint16(id))
	}
	ports := AllPorts
	if dp := r.GetDirectPorts(); dp != nil {
		if dp.GetStart() > 0xffff || dp.GetEnd() > 0xffff {
			return Router{}, serrors.New("direct port out of range",
				"start", dp.GetStart(), "end", dp.GetEnd())
		}
		ports = PortRange{Start: uint16(dp.GetStart()), End: uint16(dp.GetEnd())}
	}
	return Router{
		IA:          addr.IA(r.GetIsdAs()),
		Address:     address,
		Interfaces:  ifIDs,
		DirectPorts: ports,
	}, nil
}

// Segments are the path segments between two ASes, sorted by type.
type Segments struct {
	Up   seg.Segments
	Core seg.Segments
	Down seg.Segments
}

// Len returns the total number of segments.
func (s Segments) Len() int {
	return len(s.Up) + len(s.Core) + len(s.Down)
}

// ListSegmentsOptions configures ListSegments.
type ListSegmentsOptions struct {
	// PageSize is the number of segments per page. Zero lets the server
	// choose, which is 64.
	PageSize int32
	// MaxPages is the maximum number of pages to fetch. Each page contains
	// enough segments for at least one end-to-end path, so one page serves
	// the common case. Values below 1 mean 1.
	MaxPages int
}

// ListSegments returns the path segments from src to dst. It fetches up to
// opts.MaxPages pages and removes segments that appear on more than one page.
//
// The segments are not verified against the CP-PKI. The endhost API design
// plans client-side verification with the optional TrustService.
func (c *Client) ListSegments(
	ctx context.Context,
	src, dst addr.IA,
	opts ListSegmentsOptions,
) (Segments, error) {
	maxPages := max(opts.MaxPages, 1)
	var result Segments
	seen := map[string]struct{}{}
	add := func(list *seg.Segments, pbs []*cppb.PathSegment) error {
		for _, p := range pbs {
			s, err := seg.SegmentFromPB(p)
			if err != nil {
				return serrors.Wrap("parsing path segment", err)
			}
			id := string(s.FullID())
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			*list = append(*list, s)
		}
		return nil
	}

	token := ""
	for page := 0; page < maxPages; page++ {
		rep, err := c.segments.ListSegments(ctx, connect.NewRequest(&pb.ListSegmentsRequest{
			SrcIsdAs:  uint64(src),
			DstIsdAs:  uint64(dst),
			PageSize:  opts.PageSize,
			PageToken: token,
		}))
		if err != nil {
			if page > 0 && connect.CodeOf(err) == connect.CodeInvalidArgument {
				// The page token expired. The pages so far are
				// self-sufficient, so return what we have.
				break
			}
			return Segments{}, serrors.Wrap("listing segments", err,
				"src", src, "dst", dst, "page", page)
		}
		msg := rep.Msg
		if err := add(&result.Up, msg.GetUpSegments()); err != nil {
			return Segments{}, err
		}
		if err := add(&result.Core, msg.GetCoreSegments()); err != nil {
			return Segments{}, err
		}
		if err := add(&result.Down, msg.GetDownSegments()); err != nil {
			return Segments{}, err
		}
		token = msg.GetNextPageToken()
		if token == "" {
			break
		}
	}
	return result, nil
}

// versionInterceptor records the version headers of the server.
type versionInterceptor struct {
	c *Client
}

func (v versionInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		rep, err := next(ctx, req)
		var h http.Header
		var cerr *connect.Error
		switch {
		case err == nil:
			h = rep.Header()
		case errors.As(err, &cerr):
			h = cerr.Meta()
		}
		if h != nil {
			v.c.mu.Lock()
			if s := h.Get(APIVersionHeader); s != "" {
				v.c.apiVersion = s
			}
			if s := h.Get(ServerVersionHeader); s != "" {
				v.c.serverVersion = s
			}
			v.c.mu.Unlock()
		}
		return rep, err
	}
}

func (v versionInterceptor) WrapStreamingClient(
	next connect.StreamingClientFunc,
) connect.StreamingClientFunc {
	return next
}

func (v versionInterceptor) WrapStreamingHandler(
	next connect.StreamingHandlerFunc,
) connect.StreamingHandlerFunc {
	return next
}

// bearerInterceptor adds the bearer token to each request.
type bearerInterceptor struct {
	ts TokenSource
}

func (b bearerInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		token, err := b.ts.Token(ctx)
		if err != nil {
			return nil, serrors.Wrap("getting bearer token", err)
		}
		if token != "" {
			req.Header().Set("Authorization", "Bearer "+token)
		}
		return next(ctx, req)
	}
}

func (b bearerInterceptor) WrapStreamingClient(
	next connect.StreamingClientFunc,
) connect.StreamingClientFunc {
	return next
}

func (b bearerInterceptor) WrapStreamingHandler(
	next connect.StreamingHandlerFunc,
) connect.StreamingHandlerFunc {
	return next
}
