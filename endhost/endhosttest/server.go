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

// Package endhosttest provides a fake SCION endhost API server for tests.
package endhosttest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"

	"connectrpc.com/connect"

	cppb "github.com/scionproto/scion/pkg/proto/control_plane"

	pb "github.com/frentsch/snap-go/gen/scion/endhost/v1"
	"github.com/frentsch/snap-go/gen/scion/endhost/v1/endhostv1connect"
)

// Page is one page of segments that the fake server returns.
type Page struct {
	Up, Core, Down []*cppb.PathSegment
}

// Server is a fake endhost API. Set the fields before the first request.
type Server struct {
	// Underlays is the response to ListUnderlays.
	Underlays *pb.ListUnderlaysResponse
	// Pages are the pages that ListSegments returns, in order, for any
	// source and destination.
	Pages []Page
	// Token is the bearer token that the server requires. Empty accepts any
	// request.
	Token string
	// APIVersion is sent in the Endhost-API-Version header if not empty.
	APIVersion string

	mu       sync.Mutex
	requests []*pb.ListSegmentsRequest
}

// Start starts the server. The caller closes the returned server.
func (s *Server) Start() *httptest.Server {
	mux := http.NewServeMux()
	mux.Handle(endhostv1connect.NewUnderlayServiceHandler(s))
	mux.Handle(endhostv1connect.NewSegmentsServiceHandler(s))
	return httptest.NewServer(mux)
}

// SegmentRequests returns the ListSegments requests the server received.
func (s *Server) SegmentRequests() []*pb.ListSegmentsRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*pb.ListSegmentsRequest(nil), s.requests...)
}

func (s *Server) check(h http.Header) error {
	if s.Token != "" && h.Get("Authorization") != "Bearer "+s.Token {
		return connect.NewError(connect.CodeUnauthenticated, nil)
	}
	return nil
}

func (s *Server) setHeaders(h http.Header) {
	if s.APIVersion != "" {
		h.Set("Endhost-API-Version", s.APIVersion)
	}
}

// ListUnderlays implements the UnderlayService.
func (s *Server) ListUnderlays(
	_ context.Context,
	req *connect.Request[pb.ListUnderlaysRequest],
) (*connect.Response[pb.ListUnderlaysResponse], error) {
	if err := s.check(req.Header()); err != nil {
		return nil, err
	}
	msg := s.Underlays
	if msg == nil {
		msg = &pb.ListUnderlaysResponse{}
	}
	rep := connect.NewResponse(msg)
	s.setHeaders(rep.Header())
	return rep, nil
}

// ListSegments implements the SegmentsService. The page token is the index
// of the next page.
func (s *Server) ListSegments(
	_ context.Context,
	req *connect.Request[pb.ListSegmentsRequest],
) (*connect.Response[pb.ListSegmentsResponse], error) {
	if err := s.check(req.Header()); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.requests = append(s.requests, req.Msg)
	s.mu.Unlock()

	idx := 0
	if t := req.Msg.GetPageToken(); t != "" {
		var err error
		idx, err = strconv.Atoi(t)
		if err != nil || idx < 0 || idx >= len(s.Pages) {
			return nil, connect.NewError(connect.CodeInvalidArgument, nil)
		}
	}
	msg := &pb.ListSegmentsResponse{}
	if idx < len(s.Pages) {
		p := s.Pages[idx]
		msg.UpSegments = p.Up
		msg.CoreSegments = p.Core
		msg.DownSegments = p.Down
		if idx+1 < len(s.Pages) {
			msg.NextPageToken = strconv.Itoa(idx + 1)
		}
	}
	rep := connect.NewResponse(msg)
	s.setHeaders(rep.Header())
	return rep, nil
}
