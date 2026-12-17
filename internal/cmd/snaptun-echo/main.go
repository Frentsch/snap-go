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

// Command snaptun-echo runs a SNAP tunnel server (snaptun.Server) that sends
// every packet back through the tunnel it came from. It accepts every client
// identity. It is a test peer for SNAP clients in other languages; see
// snap-interop in the project repository.
//
// It prints its address and static public key, then READY:
//
//	ADDR=127.0.0.1:41234
//	KEY=<hex>
//	READY
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/frentsch/snap-go/snap/snaptun"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "UDP address to listen on")
	flag.Parse()
	if err := run(*listen); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func run(listen string) error {
	addr, err := net.ResolveUDPAddr("udp4", listen)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return err
	}
	id, err := snaptun.NewIdentity()
	if err != nil {
		return err
	}

	var (
		mu      sync.Mutex
		seen    = map[snaptun.Peer]bool{}
		echoed  int
		failed  int
		server  *snaptun.Server
		started = make(chan struct{})
	)
	server, err = snaptun.NewServer(conn, snaptun.ServerConfig{
		Identity: id,
		Authorizer: snaptun.AuthorizerFunc(func(time.Time, snaptun.Key) bool {
			return true
		}),
		OnPacket: func(peer snaptun.Peer, pkt []byte) {
			<-started
			mu.Lock()
			if !seen[peer] {
				seen[peer] = true
				fmt.Printf("TUNNEL remote=%s assigned=%s identity=%x\n",
					peer.Remote, peer.Assigned, peer.Identity[:4])
			}
			mu.Unlock()
			err := server.WritePacket(peer.Remote, pkt)
			mu.Lock()
			if err != nil {
				failed++
				fmt.Printf("ECHO-FAILED remote=%s err=%v\n", peer.Remote, err)
			} else {
				echoed++
			}
			mu.Unlock()
		},
		OnRemove: func(peer snaptun.Peer) {
			fmt.Printf("REMOVED remote=%s\n", peer.Remote)
		},
	})
	if err != nil {
		return err
	}
	close(started)
	fmt.Printf("ADDR=%s\nKEY=%s\nREADY\n", server.LocalAddr(), hex.EncodeToString(id.Public[:]))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	mu.Lock()
	fmt.Printf("STATS tunnels=%d echoed=%d failed=%d\n", len(seen), echoed, failed)
	mu.Unlock()
	return server.Close()
}
