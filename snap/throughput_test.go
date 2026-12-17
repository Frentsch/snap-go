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

package snap_test

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/snet"
	snetpath "github.com/scionproto/scion/pkg/snet/path"

	"github.com/frentsch/snap-go/snap"
	"github.com/frentsch/snap-go/snap/gateway"
	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

var (
	benchWindow = flag.Int("snapbench.window", 64,
		"packets in flight per flow in BenchmarkThroughput; 0 sends without flow control")
	benchStall = flag.Duration("snapbench.stall", 50*time.Millisecond,
		"time without progress after which BenchmarkThroughput counts packets as lost")
	benchSockets = flag.Int("snapbench.sockets", runtime.GOMAXPROCS(0),
		"sockets of the data plane in BenchmarkThroughput (snap-server's default)")
	benchRate = flag.Uint64("snapbench.rate", 0,
		"rate limit of the SNAP data plane in Mbit/s per direction, for all flows together; "+
			"0 is no limit")
	benchReadBuffer = flag.Int("snapbench.readbuffer", 0,
		"receive buffer of the SNAP sockets in BenchmarkThroughput; "+
			"0 is snaptun.DefaultReadBuffer, -1 the kernel's default")
)

// scionUDPHeaderLen is the size of the SCION and UDP headers of the
// benchmark's packets: common header (12), ISD-ASes (16), IPv4 host addresses
// (8), empty path (0) and UDP header (8).
const scionUDPHeaderLen = 12 + 16 + 8 + 8

var (
	benchIA       = addr.MustParseIA("1-ff00:0:110")
	benchLoopback = netip.MustParseAddr("127.0.0.1")
)

// BenchmarkThroughput measures the SCION/UDP throughput between two snet
// sockets on loopback, within one AS (empty path):
//
//   - udp: both sockets use the UDP underlay, as hosts in the AS do. This is
//     the baseline.
//   - snap-up: the sender is behind a SNAP tunnel to an in-process SNAP data
//     plane (snaptun.Server, gateway and identity registry, wired as in
//     snap-server); the receiver is a host in the AS.
//   - snap-down: the receiver is behind the tunnel.
//
// Each flow has its own pair of sockets and, with SNAP, its own tunnel; all
// tunnels share one data plane, with -snapbench.sockets sockets and
// receive buffers of -snapbench.readbuffer, and one account, with a rate limit
// of -snapbench.rate. One benchmark iteration is one
// packet. The sender keeps at most -snapbench.window packets in flight per flow, so that
// the benchmark measures what the pipeline carries rather than how fast a
// sender overruns a receiver. Packets missing after -snapbench.stall are
// counted as lost.
//
// Run, for example:
//
//	go test ./snap -run '^$' -bench Throughput -benchtime 200000x
//
// Loopback has no link limit and all parts share the machine's CPUs, so the
// numbers compare the CPU cost of the paths; they are not what a real link
// carries.
func BenchmarkThroughput(b *testing.B) {
	type size struct {
		name    string
		linkMTU uint16
		payload int
	}
	defaultMax := int(snaptun.MTU(0)) - scionUDPHeaderLen
	jumboMax := int(snaptun.MTU(9000)) - scionUDPHeaderLen
	sizes := []size{
		{"64B", 0, 64},
		{"512B", 0, 512},
		{fmt.Sprintf("%dB", defaultMax), 0, defaultMax},
		{fmt.Sprintf("jumbo-%dB", jumboMax), 9000, jumboMax},
	}
	for _, mode := range []string{"udp", "snap-up", "snap-down"} {
		for _, flows := range []int{1, 4} {
			for _, sz := range sizes {
				name := fmt.Sprintf("%s/flows=%d/payload=%s", mode, flows, sz.name)
				b.Run(name, func(b *testing.B) {
					runThroughput(b, mode, flows, sz.linkMTU, sz.payload)
				})
			}
		}
	}
}

func runThroughput(b *testing.B, mode string, flows int, linkMTU uint16, payload int) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	plain := &snet.SCIONNetwork{Topology: benchTopology()}
	var tunneled *snet.SCIONNetwork
	if mode != "udp" {
		tunneled = &snet.SCIONNetwork{
			Topology: benchTopology(),
			Underlay: startDataPlane(b, linkMTU),
		}
	}

	type flow struct {
		send, recv *snet.Conn
		dst        *snet.UDPAddr
		stats      *flowStats
	}
	fs := make([]flow, flows)
	for i := range fs {
		var sendNet, recvNet *snet.SCIONNetwork
		switch mode {
		case "udp":
			sendNet, recvNet = plain, plain
		case "snap-up":
			sendNet, recvNet = tunneled, plain
		case "snap-down":
			sendNet, recvNet = plain, tunneled
		}
		recv := listen(ctx, b, recvNet)
		send := listen(ctx, b, sendNet)
		local := recv.LocalAddr().(*snet.UDPAddr)
		fs[i] = flow{
			send:  send,
			recv:  recv,
			dst:   &snet.UDPAddr{IA: benchIA, Host: local.Host, Path: snetpath.Empty{}},
			stats: newFlowStats(),
		}
		// The client's address must reach the receiver once before the
		// benchmark, so that a lost first packet does not count as loss.
		probe(b, send, recv, fs[i].dst)
	}

	n := b.N / flows
	if n == 0 {
		n = 1
	}
	var recvWG, sendWG sync.WaitGroup
	for _, f := range fs {
		recvWG.Go(func() { receive(f.recv, f.stats, payload) })
	}
	b.ResetTimer()
	start := time.Now()
	errs := make(chan error, flows)
	for _, f := range fs {
		sendWG.Go(func() {
			if err := send(f.send, f.dst, f.stats, n, payload); err != nil {
				errs <- err
			}
		})
	}
	sendWG.Wait()
	for _, f := range fs {
		f.stats.drain(n, *benchStall)
	}
	elapsed := time.Since(start)
	b.StopTimer()
	for _, f := range fs {
		f.stats.closed.Store(true)
		_ = f.recv.Close()
		_ = f.send.Close()
	}
	recvWG.Wait()
	close(errs)
	if err := <-errs; err != nil {
		b.Fatal(err)
	}

	var received uint64
	for _, f := range fs {
		received += f.stats.received.Load()
	}
	sent := uint64(n * flows)
	secs := elapsed.Seconds()
	b.ReportMetric(float64(received)*float64(payload)*8/secs/1e6, "Mbit/s")
	b.ReportMetric(float64(received)/secs/1e3, "kpps")
	b.ReportMetric(100*float64(sent-received)/float64(sent), "loss%")
}

func benchTopology() snet.Topology {
	return snet.Topology{
		LocalIA:   benchIA,
		PortRange: snet.TopologyPortRange{Start: 1, End: 65535},
		Interface: func(uint16) (netip.AddrPort, bool) { return netip.AddrPort{}, false },
	}
}

func listen(ctx context.Context, b *testing.B, n *snet.SCIONNetwork) *snet.Conn {
	b.Helper()
	local := &net.UDPAddr{IP: benchLoopback.AsSlice()}
	conn, err := n.Listen(ctx, "udp", local)
	if err != nil {
		b.Fatal(err)
	}
	return conn
}

// probe sends packets until one arrives.
func probe(b *testing.B, send, recv *snet.Conn, dst *snet.UDPAddr) {
	b.Helper()
	buf := make([]byte, 16)
	for range 50 {
		if _, err := send.WriteTo(buf, dst); err != nil {
			b.Fatal(err)
		}
		_ = recv.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, _, err := recv.ReadFrom(buf); err == nil {
			_ = recv.SetReadDeadline(time.Time{})
			return
		}
	}
	b.Fatal("no probe packet arrived")
}

// startDataPlane starts a SNAP data plane on loopback as snap-server wires
// it, and returns a dialer whose tunnels lead to it.
func startDataPlane(b *testing.B, linkMTU uint16) snet.UnderlayDialer {
	b.Helper()
	serverID, err := snaptun.NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	clientID, err := snaptun.NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	registry := server.NewRegistry()
	if _, err := registry.Register(time.Now(), server.Registration{
		TokenID: "bench", Identity: clientID.Public, Lifetime: time.Hour,
		Limits: snaptun.Limits{UpBPS: *benchRate * 1e6, DownBPS: *benchRate * 1e6},
	}); err != nil {
		b.Fatal(err)
	}

	gw, err := gateway.New(gateway.Config{
		IA:         benchIA,
		IP:         benchLoopback,
		Ports:      gateway.PortRange{First: 40000, Last: 40999},
		ReadBuffer: *benchReadBuffer,
	})
	if err != nil {
		b.Fatal(err)
	}
	listen := net.UDPAddrFromAddrPort(netip.AddrPortFrom(benchLoopback, 0))
	srv, err := snaptun.Listen("udp4", listen, snaptun.ServerConfig{
		Identity:   serverID,
		Authorizer: registry,
		Assign:     gw.Assign,
		OnPackets:  gw.HandlePackets,
		OnRemove:   gw.Remove,
		Sockets:    *benchSockets,
		ReadBuffer: *benchReadBuffer,
	})
	if err != nil {
		b.Fatal(err)
	}
	gw.SetWriter(srv)
	b.Cleanup(func() {
		_ = srv.Close()
		_ = gw.Close()
	})
	return tunnelDialer{cfg: snaptun.Config{
		Identity:   clientID,
		ServerKey:  serverID.Public,
		DataPlane:  srv.LocalAddr(),
		LinkMTU:    linkMTU,
		ReadBuffer: *benchReadBuffer,
	}}
}

// tunnelDialer opens tunnels as snap.Dialer does, without the control plane.
type tunnelDialer struct {
	cfg snaptun.Config
}

func (d tunnelDialer) DialUnderlay(ctx context.Context, _ *net.UDPAddr) (snet.UnderlayConn, error) {
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(benchLoopback, 0)))
	if err != nil {
		return nil, err
	}
	tun, err := snaptun.Dial(ctx, conn, d.cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return snap.NewUnderlayConn(tun), nil
}

// flowStats is the receiver's progress, which paces the sender.
type flowStats struct {
	// next is one more than the highest sequence number received.
	next     atomic.Uint64
	received atomic.Uint64
	// closed is set before the sockets are closed.
	closed atomic.Bool
	// progress is signalled after every received packet.
	progress chan struct{}
}

func newFlowStats() *flowStats {
	return &flowStats{progress: make(chan struct{}, 1)}
}

func (s *flowStats) signal() {
	select {
	case s.progress <- struct{}{}:
	default:
	}
}

// wait waits for progress for at most d and reports whether there was any.
func (s *flowStats) wait(timer *time.Timer, d time.Duration) bool {
	timer.Reset(d)
	defer timer.Stop()
	select {
	case <-s.progress:
		return true
	case <-timer.C:
		return false
	}
}

// drain waits until n packets arrived or no packet arrived for stall.
func (s *flowStats) drain(n int, stall time.Duration) {
	timer := time.NewTimer(stall)
	timer.Stop()
	for s.received.Load() < uint64(n) {
		if !s.wait(timer, stall) {
			return
		}
	}
}

func send(conn *snet.Conn, dst *snet.UDPAddr, s *flowStats, n, payload int) error {
	buf := make([]byte, payload)
	window := uint64(*benchWindow)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	// floor is the sequence number below which the sender has given up
	// waiting for packets.
	var floor uint64
	for seq := range uint64(n) {
		for window > 0 && seq >= max(s.next.Load(), floor)+window {
			if !s.wait(timer, *benchStall) {
				floor = seq - window + 1
			}
		}
		binary.BigEndian.PutUint64(buf, seq)
		if _, err := conn.WriteTo(buf, dst); err != nil {
			return fmt.Errorf("sending packet %d: %w", seq, err)
		}
	}
	return nil
}

func receive(conn *snet.Conn, s *flowStats, payload int) {
	buf := make([]byte, max(payload, 8)+1)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			// snet reports SCMP and malformed packets as errors.
			continue
		}
		if n != payload {
			continue
		}
		seq := binary.BigEndian.Uint64(buf)
		for {
			next := s.next.Load()
			if seq < next || s.next.CompareAndSwap(next, seq+1) {
				break
			}
		}
		s.received.Add(1)
		s.signal()
	}
}
