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

// Package server is an interim, minimal SCION endhost API server
// (scion.endhost.v1) for the AS of a SNAP: ListUnderlays announces the SNAP,
// and ListSegments gets the segments from the AS's control service, as the
// daemon does. It exists so that SNAP clients can use our SNAP before
// scionproto offers an endhost API server; like the interim client in package
// endhost, it is to be replaced by the official implementation.
//
// It returns all segments in one page.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"

	"connectrpc.com/connect"
	"github.com/scionproto/scion/pkg/addr"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	seg "github.com/scionproto/scion/pkg/segment"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	pb "github.com/frentsch/snap-go/gen/scion/endhost/v1"
	"github.com/frentsch/snap-go/gen/scion/endhost/v1/endhostv1connect"
)

// SegmentLookup asks a control service for segments.
type SegmentLookup interface {
	// Segments returns the segments from src to dst, by segment type. Either
	// may be a wildcard (ISD-0).
	Segments(ctx context.Context, src, dst addr.IA) (map[cppb.SegmentType][]*cppb.PathSegment,
		error)
}

// Config configures the endhost API server.
type Config struct {
	// IA is the local AS.
	IA addr.IA
	// Core reports whether the local AS is a core AS.
	Core bool
	// SnapControlURL is the URL of the SNAP control plane that ListUnderlays
	// announces.
	SnapControlURL string
	// Lookup gets the segments from the control service.
	Lookup SegmentLookup
	// Logger logs failed segment requests. The default discards.
	Logger *slog.Logger
}

// Handlers returns the paths and handlers of the underlay and segments
// services.
func Handlers(cfg Config, opts ...connect.HandlerOption) (map[string]http.Handler, error) {
	if cfg.Lookup == nil || cfg.SnapControlURL == "" || cfg.IA.IsZero() {
		return nil, errors.New("endhost API server needs the IA, a SNAP URL and a lookup")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	s := &service{cfg: cfg}
	hs := map[string]http.Handler{}
	p, h := endhostv1connect.NewUnderlayServiceHandler(s, opts...)
	hs[p] = h
	p, h = endhostv1connect.NewSegmentsServiceHandler(s, opts...)
	hs[p] = h
	return hs, nil
}

type service struct {
	cfg Config
}

func (s *service) ListUnderlays(ctx context.Context,
	req *connect.Request[pb.ListUnderlaysRequest],
) (*connect.Response[pb.ListUnderlaysResponse], error) {

	// Zero, which Anapaya's client sends, stands for every local AS.
	if !matches(addr.IA(req.Msg.GetIsdAs()), s.cfg.IA) {
		return connect.NewResponse(&pb.ListUnderlaysResponse{}), nil
	}
	return connect.NewResponse(&pb.ListUnderlaysResponse{
		Snap: &pb.SnapUnderlay{Snaps: []*pb.Snap{{
			Address: s.cfg.SnapControlURL,
			IsdAses: []uint64{uint64(s.cfg.IA)},
		}}},
	}), nil
}

// matches reports whether ia is in pattern, in which an ISD or AS of zero is a
// wildcard.
func matches(pattern, ia addr.IA) bool {
	return (pattern.ISD() == 0 || pattern.ISD() == ia.ISD()) &&
		(pattern.AS() == 0 || pattern.AS() == ia.AS())
}

// ListSegments gets the segments that the combinator needs for paths from
// the local AS to dst, as the daemon's segment fetcher does: up segments to
// the local cores, down segments from the destination's cores, and core
// segments between them. The local control service forwards the requests.
func (s *service) ListSegments(ctx context.Context,
	req *connect.Request[pb.ListSegmentsRequest],
) (*connect.Response[pb.ListSegmentsResponse], error) {

	src, dst := addr.IA(req.Msg.GetSrcIsdAs()), addr.IA(req.Msg.GetDstIsdAs())
	if src != s.cfg.IA {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("source %s is not the local AS %s", src, s.cfg.IA))
	}
	if dst.ISD() == 0 || dst.AS() == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("invalid destination %s", dst))
	}
	if req.Msg.GetPageToken() != "" {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("unknown page token"))
	}

	rep := &pb.ListSegmentsResponse{}
	srcCores := map[addr.IA]bool{}
	if s.cfg.Core {
		srcCores[src] = true
	}
	dstCores := map[addr.IA]bool{dst: true} // in case dst is a core AS
	var mu sync.Mutex
	var wg sync.WaitGroup
	lookup := func(src, dst addr.IA, typ cppb.SegmentType, out *[]*cppb.PathSegment,
		cores map[addr.IA]bool) {

		defer wg.Done()
		segs, err := s.cfg.Lookup.Segments(ctx, src, dst)
		if err != nil {
			s.cfg.Logger.Debug("Segment request failed", "src", src, "dst", dst, "err", err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, p := range segs[typ] {
			*out = append(*out, p)
			if cores == nil {
				continue
			}
			if ps, err := seg.SegmentFromPB(p); err == nil {
				cores[ps.FirstIA()] = true
			}
		}
	}
	if !s.cfg.Core {
		wg.Add(1)
		go lookup(src, addr.MustIAFrom(src.ISD(), 0), cppb.SegmentType_SEGMENT_TYPE_UP,
			&rep.UpSegments, srcCores)
	}
	if dst != src {
		wg.Add(1)
		go lookup(addr.MustIAFrom(dst.ISD(), 0), dst, cppb.SegmentType_SEGMENT_TYPE_DOWN,
			&rep.DownSegments, dstCores)
	}
	wg.Wait()

	for s1 := range srcCores {
		for d := range dstCores {
			if s1 != d {
				wg.Add(1)
				go lookup(s1, d, cppb.SegmentType_SEGMENT_TYPE_CORE, &rep.CoreSegments, nil)
			}
		}
	}
	wg.Wait()
	return connect.NewResponse(rep), nil
}

// GRPCLookup asks a control service for segments with gRPC over TCP.
type GRPCLookup struct {
	conn   *grpc.ClientConn
	client cppb.SegmentLookupServiceClient
}

// NewGRPCLookup creates a lookup at the control service at address
// (host:port).
func NewGRPCLookup(address string) (*GRPCLookup, error) {
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	return &GRPCLookup{conn: conn, client: cppb.NewSegmentLookupServiceClient(conn)}, nil
}

// Segments implements SegmentLookup.
func (l *GRPCLookup) Segments(ctx context.Context, src, dst addr.IA,
) (map[cppb.SegmentType][]*cppb.PathSegment, error) {

	rep, err := l.client.Segments(ctx, &cppb.SegmentsRequest{
		SrcIsdAs: uint64(src), DstIsdAs: uint64(dst),
	})
	if err != nil {
		return nil, err
	}
	out := map[cppb.SegmentType][]*cppb.PathSegment{}
	for typ, segs := range rep.GetSegments() {
		out[cppb.SegmentType(typ)] = segs.GetSegments()
	}
	return out, nil
}

// Close closes the connection.
func (l *GRPCLookup) Close() error {
	return l.conn.Close()
}
