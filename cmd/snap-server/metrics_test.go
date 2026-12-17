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

package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gopacket/gopacket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/slayers"
	"github.com/scionproto/scion/pkg/slayers/path/empty"

	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

// scrape returns the samples at url: the value as text by the metric with
// its labels.
func scrape(t *testing.T, url string) map[string]string {
	t.Helper()
	resp, err := http.Get(url)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	samples := map[string]string{}
	for line := range strings.Lines(string(b)) {
		if i := strings.LastIndexByte(line, ' '); i > 0 && line[0] != '#' {
			samples[line[:i]] = strings.TrimSpace(line[i:])
		}
	}
	return samples
}

func TestMetrics(t *testing.T) {
	serverID, err := snaptun.NewIdentity()
	require.NoError(t, err)
	s := startSNAP(t, "", serverID, "127.0.0.1:0")
	defer s.stop()
	srv := httptest.NewServer(metricsHandler(s.registry, s.gateway, s.tunnel))
	defer srv.Close()

	// At 8 kbit/s with a burst of 1 s, 1000 bytes pass at once: one packet of
	// the test, but not two.
	id, err := snaptun.NewIdentity()
	require.NoError(t, err)
	sub := uuid.New()
	_, err = s.registry.Register(time.Now(), server.Registration{
		TokenID: "jti", Subscription: sub, Identity: id.Public, Lifetime: time.Hour,
		Limits: snaptun.Limits{UpBPS: 8000, DownBPS: 8000, Tunnels: 1},
	})
	require.NoError(t, err)
	dial := func(id snaptun.Identity, timeout time.Duration) (*snaptun.Tunnel, error) {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return snaptun.Dial(ctx, conn, snaptun.Config{
			Identity: id, ServerKey: serverID.Public, DataPlane: s.tunnel.LocalAddr(),
			Timers: snaptun.Timers{Keepalive: time.Minute},
		})
	}
	tun, err := dial(id, 2*time.Second)
	require.NoError(t, err)
	defer tun.Close()
	// A second tunnel, and one with an unknown identity.
	_, err = dial(id, 200*time.Millisecond)
	require.Error(t, err)
	unknown, err := snaptun.NewIdentity()
	require.NoError(t, err)
	_, err = dial(unknown, 200*time.Millisecond)
	require.Error(t, err)

	host, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer host.Close()
	pkt := scionPacket(t, tun.LocalAddr(), host.LocalAddr().(*net.UDPAddr).AddrPort(), 600)
	require.Less(t, len(pkt)+snaptun.Overhead, 1000-256, "fits next to the first keepalive")

	// One packet and one above the rate in each direction, and one message
	// that cannot be decrypted.
	for range 2 {
		require.NoError(t, tun.WritePacket(pkt))
	}
	// Answer only once the packet has arrived: if both ends of a UDP flow send
	// their first packet at the same time, Linux's connection tracking can
	// drop one of them.
	require.NoError(t, host.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, err := host.Read(make([]byte, 2000))
	require.NoError(t, err)
	require.Equal(t, len(pkt), n)
	gatewayPort := net.UDPAddrFromAddrPort(tun.LocalAddr())
	for range 2 {
		_, err = host.WriteToUDP(pkt, gatewayPort)
		require.NoError(t, err)
	}
	_, err = host.WriteToUDPAddrPort(append([]byte{4, 0, 0, 0}, make([]byte, 60)...),
		s.tunnel.LocalAddr())
	require.NoError(t, err)

	size, wire := itoa(len(pkt)), itoa(len(pkt)+snaptun.Overhead)
	up, down := `{direction="up",subscription="`+sub.String()+`"}`,
		`{direction="down",subscription="`+sub.String()+`"}`
	only := `{subscription="` + sub.String() + `"}`
	want := map[string]string{
		"snap_to_scion_router_packets_total":                                     "1",
		"snap_to_scion_router_bytes_total":                                       size,
		`snap_to_scion_router_dropped_packets_total{reason="rate_limited"}`:      "1",
		`snap_to_scion_router_dropped_packets_total{reason="policy"}`:            "0",
		`snap_to_scion_router_dropped_datagrams_total{reason="wireguard_error"}`: "1",
		"snap_to_endhost_packets_total":                                          "1",
		"snap_to_endhost_bytes_total":                                            size,
		`snap_to_endhost_dropped_packets_total{reason="rate_limited"}`:           "1",
		`snap_to_endhost_dropped_packets_total{reason="send_failed"}`:            "0",
		"snap_tunnels":                                 "1",
		"snap_tunnel_ports":                            "100",
		"snap_registered_identities":                   "1",
		`snap_handshakes_total{result="accepted"}`:     "1",
		`snap_handshakes_total{result="tunnel_limit"}`: "1",
		`snap_handshakes_total{result="unauthorized"}`: "1",

		"snap_subscription_rate_limit_bits_per_second" + up: "8000",
		"snap_subscription_tunnel_limit" + only:             "1",
		"snap_subscription_tunnels" + only:                  "1",
		"snap_subscription_refused_handshakes_total" + only: "1",
		"snap_subscription_packets_total" + up:              "2", // with the first keepalive
		"snap_subscription_bytes_total" + up:                itoa(len(pkt) + 2*snaptun.Overhead),
		"snap_subscription_dropped_packets_total" + up:      "1",
		"snap_subscription_dropped_bytes_total" + up:        wire,
		"snap_subscription_packets_total" + down:            "1",
		"snap_subscription_bytes_total" + down:              wire,
		"snap_subscription_dropped_packets_total" + down:    "1",
	}
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		got := scrape(t, srv.URL+"/metrics")
		for k, v := range want {
			assert.Equal(c, v, got[k], k)
		}
	}, 3*time.Second, 50*time.Millisecond)
	assert.Contains(t, scrape(t, srv.URL+"/metrics"), "go_goroutines")
}

func itoa(n int) string { return strconv.Itoa(n) }

// scionPacket returns a SCION/UDP packet within the AS of startSNAP.
func scionPacket(t *testing.T, src, dst netip.AddrPort, size int) []byte {
	t.Helper()
	ia := addr.MustParseIA("1-ff00:0:110")
	scn := &slayers.SCION{
		PathType: empty.PathType, Path: empty.Path{}, SrcIA: ia, DstIA: ia,
		NextHdr: slayers.L4UDP,
	}
	require.NoError(t, scn.SetSrcAddr(addr.HostIP(src.Addr())))
	require.NoError(t, scn.SetDstAddr(addr.HostIP(dst.Addr())))
	udp := &slayers.UDP{}
	udp.SrcPort, udp.DstPort = src.Port(), dst.Port()
	udp.SetNetworkLayerForChecksum(scn)
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf,
		gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		scn, udp, gopacket.Payload(make([]byte, size-44))))
	return buf.Bytes()
}
