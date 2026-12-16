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
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/frentsch/snap-go/snap/gateway"
	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

// The metrics. Those that Anapaya's SNAP data plane has too have its names;
// the reasons for drops are partly our own. Sizes are those of SCION packets,
// except for subscriptions: there they are on the wire, as for the rate
// limits.
var (
	fromClientsPackets = desc("snap_to_scion_router_packets_total",
		"Packets from clients that the SNAP sent into its AS.")
	fromClientsBytes = desc("snap_to_scion_router_bytes_total",
		"Bytes of the packets in snap_to_scion_router_packets_total.")
	fromClientsDropped = desc("snap_to_scion_router_dropped_packets_total",
		"Packets from clients that the SNAP dropped, by reason.", "reason")
	fromClientsDroppedDatagrams = desc("snap_to_scion_router_dropped_datagrams_total",
		"Data messages that arrived on the tunnel sockets and that the SNAP dropped, by "+
			"reason. Anybody can send invalid ones.", "reason")
	toClientsPackets = desc("snap_to_endhost_packets_total",
		"Packets that the SNAP sent to clients.")
	toClientsBytes = desc("snap_to_endhost_bytes_total",
		"Bytes of the packets in snap_to_endhost_packets_total.")
	toClientsDropped = desc("snap_to_endhost_dropped_packets_total",
		"Packets to clients that the SNAP dropped, by reason.", "reason")
	tunnels = desc("snap_tunnels",
		"Current number of tunnels. A tunnel stays until it expires, also after the client "+
			"has closed it.")
	tunnelPorts = desc("snap_tunnel_ports",
		"Number of ports for tunnels: the largest possible number of tunnels.")
	identities = desc("snap_registered_identities",
		"Current number of registered identities.")
	handshakes = desc("snap_handshakes_total",
		"Handshakes of clients, by result. Clients repeat those without an answer.", "result")
	scmpReplies = desc("snap_scmp_replies_total",
		"Replies to SCMP echo and traceroute requests to the SNAP's own address.")

	subscriptionRate = desc("snap_subscription_rate_limit_bits_per_second",
		"Rate that the subscription has bought. Missing without a limit.",
		"subscription", "direction")
	subscriptionTunnelLimit = desc("snap_subscription_tunnel_limit",
		"Number of tunnels that the subscription may have. Missing without a limit.",
		"subscription")
	subscriptionTunnels = desc("snap_subscription_tunnels",
		"Current number of tunnels of the subscription.", "subscription")
	subscriptionRefused = desc("snap_subscription_refused_handshakes_total",
		"Handshakes refused because the subscription had its number of tunnels.",
		"subscription")
	subscriptionPackets = desc("snap_subscription_packets_total",
		"Packets of the subscription within its rate.", "subscription", "direction")
	subscriptionBytes = desc("snap_subscription_bytes_total",
		"Bytes of the packets in snap_subscription_packets_total on the wire between the "+
			"client and the SNAP, with the overhead of the tunnel.",
		"subscription", "direction")
	subscriptionDroppedPackets = desc("snap_subscription_dropped_packets_total",
		"Packets of the subscription dropped because they exceeded its rate.",
		"subscription", "direction")
	subscriptionDroppedBytes = desc("snap_subscription_dropped_bytes_total",
		"Bytes of the packets in snap_subscription_dropped_packets_total.",
		"subscription", "direction")
)

func desc(name, help string, labels ...string) *prometheus.Desc {
	return prometheus.NewDesc(name, help, labels, nil)
}

// collector reads the metrics from the server's counters when Prometheus asks
// for them, so that they cost nothing otherwise.
type collector struct {
	registry *server.Registry
	gateway  *gateway.Gateway
	tunnel   *snaptun.Server
}

// metricsHandler serves the metrics at /metrics, with those of the process and
// the Go runtime.
func metricsHandler(registry *server.Registry, gw *gateway.Gateway,
	tunnel *snaptun.Server) http.Handler {

	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collector{registry: registry, gateway: gw, tunnel: tunnel},
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	return mux
}

// Describe implements prometheus.Collector.
func (c collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{
		fromClientsPackets, fromClientsBytes, fromClientsDropped, fromClientsDroppedDatagrams,
		toClientsPackets, toClientsBytes, toClientsDropped,
		tunnels, tunnelPorts, identities, handshakes, scmpReplies,
		subscriptionRate, subscriptionTunnelLimit, subscriptionTunnels, subscriptionRefused,
		subscriptionPackets, subscriptionBytes, subscriptionDroppedPackets,
		subscriptionDroppedBytes,
	} {
		ch <- d
	}
}

// Collect implements prometheus.Collector.
func (c collector) Collect(ch chan<- prometheus.Metric) {
	counter := func(d *prometheus.Desc, v uint64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.CounterValue, float64(v), labels...)
	}
	gauge := func(d *prometheus.Desc, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...)
	}
	g, t := c.gateway.Counters(), c.tunnel.Counters()

	counter(fromClientsPackets, g.FromClients.Load())
	counter(fromClientsBytes, g.BytesFromClients.Load())
	counter(fromClientsDropped, t.DroppedRate.Load(), "rate_limited")
	counter(fromClientsDropped, g.DroppedPolicy.Load(), "policy")
	counter(fromClientsDropped, g.DroppedNoRoute.Load(), "no_route")
	counter(fromClientsDropped, g.DroppedFromClients.Load(), "send_failed")
	counter(fromClientsDroppedDatagrams, t.DroppedInvalid.Load(), "wireguard_error")
	counter(fromClientsDroppedDatagrams, t.DroppedUnauthorized.Load(), "unauthorized")
	counter(toClientsPackets, g.ToClients.Load())
	counter(toClientsBytes, t.BytesToClients.Load())
	counter(toClientsDropped, g.DroppedLimit.Load(), "rate_limited")
	counter(toClientsDropped, g.DroppedToClients.Load(), "send_failed")
	counter(scmpReplies, g.SCMPReplies.Load())

	h := &t.Handshakes
	counter(handshakes, h.Accepted.Load(), "accepted")
	counter(handshakes, h.Invalid.Load(), "invalid")
	counter(handshakes, h.Unauthorized.Load(), "unauthorized")
	counter(handshakes, h.TunnelLimit.Load(), "tunnel_limit")
	counter(handshakes, h.Failed.Load(), "failed")
	counter(handshakes, h.Cookie.Load(), "cookie")

	total, perAccount := c.tunnel.TunnelCounts()
	gauge(tunnels, float64(total))
	gauge(tunnelPorts, float64(c.gateway.Ports().Size()))
	gauge(identities, float64(c.registry.Len()))

	for _, a := range c.registry.Accounts() {
		id, limits, usage := a.ID(), a.Limits(), a.Usage()
		for _, d := range []struct {
			name  string
			rate  uint64
			usage snaptun.DirectionUsage
		}{{"up", limits.UpBPS, usage.Up}, {"down", limits.DownBPS, usage.Down}} {
			if d.rate > 0 {
				gauge(subscriptionRate, float64(d.rate), id, d.name)
			}
			counter(subscriptionPackets, d.usage.Packets, id, d.name)
			counter(subscriptionBytes, d.usage.Bytes, id, d.name)
			counter(subscriptionDroppedPackets, d.usage.DroppedPackets, id, d.name)
			counter(subscriptionDroppedBytes, d.usage.DroppedBytes, id, d.name)
		}
		if limits.Tunnels > 0 {
			gauge(subscriptionTunnelLimit, float64(limits.Tunnels), id)
		}
		gauge(subscriptionTunnels, float64(perAccount[id]), id)
		counter(subscriptionRefused, usage.RefusedTunnels, id)
	}
}
