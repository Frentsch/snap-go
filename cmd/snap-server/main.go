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

// Command snap-server runs a SNAP in a SCION AS: the tunnel server, the
// gateway into the AS, the SNAP control plane and, optionally, an interim
// endhost API that announces the SNAP and serves path segments.
//
//	snap-server --config snap.toml
//	snap-server keygen > tunnel.key
//
// See config.go for the configuration file.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/private/topology"

	endhostserver "github.com/frentsch/snap-go/endhost/server"
	"github.com/frentsch/snap-go/snap/gateway"
	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

// registryCleanup is how often expired identity registrations are removed.
const registryCleanup = 10 * time.Second

func main() {
	if len(os.Args) > 1 && os.Args[1] == "keygen" {
		if err := keygen(); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}
		return
	}
	cfgPath := flag.String("config", "", "configuration file (TOML)")
	flag.Parse()
	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "usage: snap-server --config <file> | snap-server keygen")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *cfgPath); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

// keygen prints a new tunnel private key and, on stderr, its public key.
func keygen() error {
	id, err := snaptun.NewIdentity()
	if err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(id.Private[:]))
	fmt.Fprintln(os.Stderr, "public key:", hex.EncodeToString(id.Public[:]))
	return nil
}

func run(ctx context.Context, cfgPath string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	logger, err := setupLogging(cfg.LogLevel)
	if err != nil {
		return err
	}
	topo, err := topology.RWTopologyFromJSONFile(cfg.Topology)
	if err != nil {
		return fmt.Errorf("loading topology: %w", err)
	}
	id, err := loadKey(cfg.Tunnel.KeyFile)
	if err != nil {
		return err
	}

	// Gateway and tunnel server.
	gw, err := newGateway(cfg, topo, logger)
	if err != nil {
		return err
	}
	defer gw.Close()
	if cfg.Gateway.AnswerSCMP == nil || *cfg.Gateway.AnswerSCMP {
		if err := gw.ListenEndhost(); err != nil {
			return fmt.Errorf("answering SCMP requests at %s port %d (turn off with "+
				"gateway.answer_scmp = false if another program answers them): %w",
				cfg.Gateway.Address, gateway.EndhostPort, err)
		}
	}
	registry := server.NewRegistry(server.WithLimits(cfg.limits()))
	go registry.RemoveExpiredEvery(ctx, registryCleanup)
	// Restore the state before the first handshake.
	saver, err := openState(cfg.StateFile, registry, gw, logger)
	if err != nil {
		return err
	}
	// After restoring the state, to remove registrations with revoked keys.
	verifier, jwks, err := newVerifier(cfg, registry, logger)
	if err != nil {
		return err
	}
	if jwks != nil {
		defer jwks.Close()
	}
	addresses, err := openAddressLog(cfg.AddressLog, topo.IA, logger)
	if err != nil {
		return err
	}
	tunAddr, err := net.ResolveUDPAddr("udp", cfg.Tunnel.Listen)
	if err != nil {
		return fmt.Errorf("tunnel.listen: %w", err)
	}
	tun, err := snaptun.Listen("udp", tunAddr, snaptun.ServerConfig{
		Identity:   id,
		Authorizer: registry,
		Assign:     gw.Assign,
		OnPackets:  gw.HandlePackets,
		OnRemove: func(peer snaptun.Peer) {
			addresses.released(peer) // before the gateway reuses the port
			gw.Remove(peer)
		},
		OnAccount:  addresses.assigned,
		Sockets:    cfg.Tunnel.Sockets,
		ReadBuffer: cfg.Tunnel.ReadBuffer,
	})
	if err != nil {
		return err
	}
	defer tun.Close()
	gw.SetWriter(tun)
	// Deferred after tun.Close, so that it runs before: closing removes the
	// tunnels, and the state must have them.
	defer saver.close()

	// Control plane and endhost API.
	mux := http.NewServeMux()
	path, h, err := server.NewControlHandler(server.ControlConfig{
		Verifier: verifier,
		Registry: registry,
		DataPlane: server.StaticDataPlane{
			Address:   netip.MustParseAddrPort(cfg.Tunnel.Address),
			StaticKey: id.Public,
			// Anapaya's Rust client refuses a SNAP that leaves this out.
			TunControlAddress: cfg.Control.URL,
		},
		Logger: logger,
	})
	if err != nil {
		return err
	}
	mux.Handle(path, h)
	if cfg.EndhostAPI.Enabled {
		closeLookup, err := addEndhostAPI(mux, cfg, topo, verifier, logger)
		if err != nil {
			return err
		}
		defer closeLookup()
	}
	httpServer := &http.Server{
		Addr:              cfg.Control.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		// The Rust SNAP times out control plane requests after 30 s.
		WriteTimeout: 30 * time.Second,
	}
	errc := make(chan error, 2)
	if cfg.Metrics.Listen != "" {
		// A server of its own, because the metrics are not for clients.
		ln, err := net.Listen("tcp", cfg.Metrics.Listen)
		if err != nil {
			return fmt.Errorf("metrics.listen: %w", err)
		}
		metricsServer := &http.Server{
			Handler:           metricsHandler(registry, gw, tun),
			ReadHeaderTimeout: 10 * time.Second,
		}
		defer metricsServer.Close()
		go func() { errc <- metricsServer.Serve(ln) }()
	}
	go func() {
		if cfg.Control.TLSCert != "" {
			errc <- httpServer.ListenAndServeTLS(cfg.Control.TLSCert, cfg.Control.TLSKey)
		} else {
			errc <- httpServer.ListenAndServe()
		}
	}()

	logger.Info("SNAP running", "ia", topo.IA, "tunnel", tun.LocalAddr(),
		"tunnel_sockets", cfg.Tunnel.Sockets,
		"public_key", hex.EncodeToString(id.Public[:]), "control", cfg.Control.URL,
		"gateway", cfg.Gateway.Address, "ports", cfg.Gateway.Ports,
		"endhost_api", cfg.EndhostAPI.Enabled)
	select {
	case <-ctx.Done():
	case err := <-errc:
		return fmt.Errorf("HTTP server: %w", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	c := gw.Counters()
	logger.Info("SNAP stopped", "from_clients", c.FromClients.Load(),
		"to_clients", c.ToClients.Load(), "dropped_policy", c.DroppedPolicy.Load(),
		"dropped_no_route", c.DroppedNoRoute.Load(), "dropped_from_clients", c.DroppedFromClients.Load(),
		"dropped_to_clients", c.DroppedToClients.Load(),
		"dropped_rate_from_clients", tun.Counters().DroppedRate.Load(),
		"dropped_rate_to_clients", c.DroppedLimit.Load())
	return nil
}

func setupLogging(level string) (*slog.Logger, error) {
	if level == "" {
		level = "info"
	}
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("log_level: %w", err)
	}
	// The tunnel server logs through scionproto's log package.
	if err := log.Setup(log.Config{Console: log.ConsoleConfig{Level: level}}); err != nil {
		return nil, err
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l})), nil
}

// newVerifier creates the token verifier. It keeps the registry free of
// registrations whose token key is no longer valid.
func newVerifier(cfg *config, registry *server.Registry, logger *slog.Logger) (*server.Verifier,
	*server.JWKSStore, error) {

	vc := server.VerifierConfig{
		Audience:    cfg.Tokens.Audience,
		Issuers:     cfg.Tokens.Issuers,
		RequireRate: cfg.Tokens.RequireRate,
	}
	pemKey, source := []byte(cfg.Tokens.PublicKey), "tokens.public_key"
	if cfg.Tokens.PublicKeyFile != "" {
		var err error
		if pemKey, err = os.ReadFile(cfg.Tokens.PublicKeyFile); err != nil {
			return nil, nil, err
		}
		source = cfg.Tokens.PublicKeyFile
	}
	if cfg.Tokens.PublicKey != "" || cfg.Tokens.PublicKeyFile != "" {
		key, err := server.ParsePublicKeyPEM(pemKey)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", source, err)
		}
		vc.StaticKey = ed25519.PublicKey(key)
	}
	removeRevoked := func(keys []ed25519.PublicKey) {
		if vc.StaticKey != nil {
			keys = append(keys, vc.StaticKey)
		}
		if n := registry.RemoveRevoked(keys); n > 0 {
			logger.Info("Removed registrations whose token key is no longer valid",
				"identities", n)
		}
	}
	if cfg.Tokens.JWKSURL != "" {
		store, err := server.NewJWKSStore(cfg.Tokens.JWKSURL,
			time.Duration(cfg.Tokens.JWKSRefresh), server.WithJWKSLogger(logger),
			server.WithJWKSOnUpdate(removeRevoked))
		if err != nil {
			return nil, nil, err
		}
		vc.JWKS = store
	} else {
		// The static key may have changed since the state was saved.
		removeRevoked(nil)
	}
	v, err := server.NewVerifier(vc)
	if err != nil {
		if vc.JWKS != nil {
			_ = vc.JWKS.Close()
		}
		return nil, nil, err
	}
	return v, vc.JWKS, nil
}

func newGateway(cfg *config, topo *topology.RWTopology, logger *slog.Logger) (*gateway.Gateway,
	error) {

	ip, err := netip.ParseAddr(cfg.Gateway.Address)
	if err != nil {
		return nil, fmt.Errorf("gateway.address: %w", err)
	}
	ports, err := parsePorts(cfg.Gateway.Ports)
	if err != nil {
		return nil, err
	}
	ifs := map[uint16]netip.AddrPort{}
	for ifID, info := range topo.IFInfoMap {
		ifs[uint16(ifID)] = info.InternalAddr
	}
	return gateway.New(gateway.Config{
		IA:    topo.IA,
		IP:    ip,
		Ports: ports,
		DispatchedPorts: gateway.PortRange{
			First: topo.DispatchedPortStart, Last: topo.DispatchedPortEnd,
		},
		Interfaces: ifs,
		Logger:     logger,
		ReadBuffer: cfg.Gateway.ReadBuffer,
	})
}

func addEndhostAPI(mux *http.ServeMux, cfg *config, topo *topology.RWTopology,
	verifier *server.Verifier, logger *slog.Logger) (func(), error) {

	cs := cfg.EndhostAPI.ControlService
	if cs == "" {
		for _, a := range topo.CS {
			cs = a.SCIONAddress.String()
			break
		}
	}
	if cs == "" {
		return nil, errors.New("no control service in the topology; " +
			"set endhost_api.control_service")
	}
	lookup, err := endhostserver.NewGRPCLookup(cs)
	if err != nil {
		return nil, err
	}
	handlers, err := endhostserver.Handlers(endhostserver.Config{
		IA:             topo.IA,
		Core:           topo.IsCore,
		SnapControlURL: cfg.Control.URL,
		Lookup:         lookup,
		Logger:         logger,
	})
	if err != nil {
		_ = lookup.Close()
		return nil, err
	}
	for p, h := range handlers {
		mux.Handle(p, server.RequireToken(h, verifier, logger))
	}
	return func() { _ = lookup.Close() }, nil
}
