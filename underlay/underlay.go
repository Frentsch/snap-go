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

// Package underlay selects the underlay of the SCION sockets of a host: UDP
// to the routers of the local AS, or a SNAP tunnel. The result plugs into
// snet.SCIONNetwork.Underlay.
package underlay

import (
	"context"
	"net"

	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/snet"

	"github.com/frentsch/snap-go/endhost"
	"github.com/frentsch/snap-go/snap"
)

// Mode selects the underlay.
type Mode string

const (
	// Auto uses a SNAP if the local AS offers SNAPs but no UDP routers.
	Auto Mode = "auto"
	// UDP sends SCION packets over UDP to the routers of the local AS.
	UDP Mode = "udp"
	// SNAP sends SCION packets through a SNAP tunnel.
	SNAP Mode = "snap"
)

// ParseMode parses "auto", "udp" or "snap". The empty string is Auto.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case "":
		return Auto, nil
	case Auto, UDP, SNAP:
		return m, nil
	default:
		return "", serrors.New("invalid underlay", "underlay", s)
	}
}

// UnderlayLister is a connector that knows the underlays of the local AS,
// such as endhost.Connector, which reports what the endhost API lists.
type UnderlayLister interface {
	Underlays() endhost.Underlays
}

// Select returns the underlay dialer for the SCION sockets of a host, or nil
// for the UDP underlay, which snet uses when SCIONNetwork.Underlay is nil,
// and the connector for the host's paths.
//
// A SNAP requires a connector that lists the SNAPs of the local AS
// (UnderlayLister), such as the endhost API's. With a SNAP, the returned
// connector wraps conn: the next hop of its paths is the SNAP data plane,
// and their MTU and the local AS's are at most the tunnel's MTU, the largest
// SCION packet that the tunnel carries. Use it instead of conn. With the UDP
// underlay, it is conn. ts authenticates the host at the SNAP; it is usually
// the same token source as for the endhost API. linkMTU is the MTU of the
// link to the SNAP; zero means snaptun.DefaultLinkMTU.
func Select(
	ctx context.Context,
	conn daemon.Connector,
	mode Mode,
	ts endhost.TokenSource,
	linkMTU uint16,
) (snet.UnderlayDialer, daemon.Connector, error) {
	dialer, err := selectSNAP(ctx, conn, mode, ts, linkMTU)
	if err != nil || dialer == nil {
		return nil, conn, err
	}
	return dialer, newSNAPConnector(conn,
		net.UDPAddrFromAddrPort(dialer.DataPlane().Address), dialer.MTU()), nil
}

// selectSNAP returns a dialer for a SNAP of the local AS, or nil for the UDP
// underlay.
func selectSNAP(
	ctx context.Context,
	conn daemon.Connector,
	mode Mode,
	ts endhost.TokenSource,
	linkMTU uint16,
) (*snap.Dialer, error) {
	if mode == UDP {
		return nil, nil
	}
	ul, ok := conn.(UnderlayLister)
	if !ok {
		if mode == SNAP {
			return nil, serrors.New("the SNAP underlay requires the endhost API")
		}
		return nil, nil
	}
	localIA, err := conn.LocalIA(ctx)
	if err != nil {
		return nil, err
	}
	u := ul.Underlays()
	var snaps []endhost.Snap
	for _, s := range u.Snaps {
		for _, ia := range s.IAs {
			if ia == localIA {
				snaps = append(snaps, s)
				break
			}
		}
	}
	hasRouters := false
	for _, r := range u.Routers {
		if r.IA == localIA {
			hasRouters = true
			break
		}
	}
	switch {
	case len(snaps) == 0 && mode == SNAP:
		return nil, serrors.New("the endhost API reports no SNAP for the local AS",
			"isd_as", localIA)
	case len(snaps) == 0, mode == Auto && hasRouters:
		return nil, nil
	}

	var lastErr error
	for _, s := range snaps {
		dialer, err := snap.NewDialer(ctx, snap.Config{
			ControlURL:  s.Address,
			TokenSource: ts,
			LinkMTU:     linkMTU,
		})
		if err != nil {
			log.Debug("SNAP not usable", "control", s.Address, "err", err)
			lastErr = err
			continue
		}
		log.Debug("Using SNAP underlay", "control", s.Address,
			"data_plane", dialer.DataPlane().Address, "mtu", dialer.MTU())
		return dialer, nil
	}
	return nil, serrors.Wrap("no usable SNAP", lastErr)
}
