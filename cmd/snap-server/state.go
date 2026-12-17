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
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"github.com/frentsch/snap-go/snap/gateway"
	"github.com/frentsch/snap-go/snap/server"
	"github.com/frentsch/snap-go/snap/snaptun"
)

const (
	stateVersion = 1
	// stateInterval is how often the state is saved if it has changed. A
	// crash loses the changes since.
	stateInterval = time.Second
	// portReservation is how long after a restart clients get their ports
	// again. Clients try to renew a lost session for 10 minutes.
	portReservation = 10 * time.Minute
)

// state is the content of the state file. It has no secrets, but the clients'
// addresses.
type state struct {
	Version       int            `json:"version"`
	Registrations []registration `json:"registrations"`
	Ports         []portState    `json:"ports"`
}

type registration struct {
	TokenID      string    `json:"token_id"`
	Subscription uuid.UUID `json:"subscription"`
	Identity     []byte    `json:"identity"`
	Expiry       time.Time `json:"expiry"`
	// The limits in the subscription's latest token; zero if not given.
	IssuedAt time.Time `json:"issued_at,omitzero"`
	UpBPS    uint64    `json:"up_bps,omitempty"`
	DownBPS  uint64    `json:"down_bps,omitempty"`
	Tunnels  int       `json:"tunnels,omitempty"`
	// TokenKey is the public key that verified the token. Files of earlier
	// versions do not have it.
	TokenKey []byte `json:"token_key,omitempty"`
}

type portState struct {
	Port     uint16         `json:"port"`
	Remote   netip.AddrPort `json:"remote"`
	Identity []byte         `json:"identity"`
}

// stateSaver saves the state of the registry and the gateway in a file
// whenever it has changed.
type stateSaver struct {
	path     string
	registry *server.Registry
	gateway  *gateway.Gateway
	log      *slog.Logger

	// saved are the versions of the registry and the gateway in the file.
	saved [2]uint64
	// failing is set while saving fails, so that this is logged once.
	failing bool

	stop, done chan struct{}
}

// openState restores the state from the file at path and starts saving it.
// With an empty path, it does neither. An unreadable state does not keep the
// server from starting, because clients can register again; a file that cannot
// be written is an error.
func openState(path string, registry *server.Registry, gw *gateway.Gateway,
	logger *slog.Logger) (*stateSaver, error) {

	if path == "" {
		logger.Info("No state_file: a restart disconnects all clients")
		return nil, nil
	}
	s := &stateSaver{
		path: path, registry: registry, gateway: gw, log: logger,
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	if err := s.restore(time.Now()); err != nil {
		logger.Warn("Cannot restore the state; clients have to register again",
			"file", path, "err", err)
		// Keep the file for inspection.
		if err := os.Rename(path, path+".bad"); err != nil {
			logger.Debug("Keeping the old state file", "err", err)
		}
	}
	if err := s.save(time.Now()); err != nil {
		return nil, fmt.Errorf("state_file: %w", err)
	}
	go s.run()
	return s, nil
}

func (s *stateSaver) restore(now time.Time) error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	if st.Version != stateVersion {
		return fmt.Errorf("unknown version %d", st.Version)
	}
	registered := 0
	for _, r := range st.Registrations {
		lifetime := r.Expiry.Sub(now)
		if lifetime <= 0 {
			continue
		}
		id, err := stateKey(r.Identity)
		if err != nil {
			return err
		}
		if _, err := s.registry.Register(now, server.Registration{
			TokenID:      r.TokenID,
			Subscription: r.Subscription,
			Limits:       snaptun.Limits{UpBPS: r.UpBPS, DownBPS: r.DownBPS, Tunnels: r.Tunnels},
			IssuedAt:     r.IssuedAt,
			Identity:     id,
			Lifetime:     lifetime,
			TokenKey:     r.TokenKey,
		}); err != nil {
			return err
		}
		registered++
	}
	var ports []gateway.Assignment
	for _, p := range st.Ports {
		id, err := stateKey(p.Identity)
		if err != nil {
			return err
		}
		// Also if the registration has expired: the client may be about to
		// renew it.
		ports = append(ports, gateway.Assignment{Port: p.Port, Remote: p.Remote, Identity: id})
	}
	s.gateway.Reserve(now.Add(portReservation), ports)
	s.log.Info("Restored the state", "file", s.path, "identities", registered,
		"ports", len(ports))
	return nil
}

func stateKey(b []byte) (snaptun.Key, error) {
	var k snaptun.Key
	if len(b) != len(k) {
		return k, fmt.Errorf("identity of %d bytes", len(b))
	}
	copy(k[:], b)
	return k, nil
}

func (s *stateSaver) run() {
	defer close(s.done)
	ticker := time.NewTicker(stateInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case now := <-ticker.C:
			s.saveChanged(now)
		}
	}
}

// close saves the state for the last time. It must run before the tunnels are
// closed.
func (s *stateSaver) close() {
	if s == nil {
		return
	}
	close(s.stop)
	<-s.done
	s.saveChanged(time.Now())
}

func (s *stateSaver) saveChanged(now time.Time) {
	if s.saved == s.versions() {
		return
	}
	err := s.save(now)
	switch {
	case err != nil && !s.failing:
		s.log.Error("Cannot save the state; trying again", "file", s.path, "err", err)
	case err == nil && s.failing:
		s.log.Info("Saving the state works again", "file", s.path)
	}
	s.failing = err != nil
}

func (s *stateSaver) versions() [2]uint64 {
	return [2]uint64{s.registry.Version(), s.gateway.Version()}
}

func (s *stateSaver) save(now time.Time) error {
	// Take the versions first: a change in between is saved again.
	versions := s.versions()
	st := state{Version: stateVersion}
	for _, r := range s.registry.Registrations(now) {
		st.Registrations = append(st.Registrations, registration{
			TokenID:      r.TokenID,
			Subscription: r.Subscription,
			Identity:     r.Identity[:],
			Expiry:       now.Add(r.Lifetime),
			IssuedAt:     r.IssuedAt,
			UpBPS:        r.Limits.UpBPS,
			DownBPS:      r.Limits.DownBPS,
			Tunnels:      r.Limits.Tunnels,
			TokenKey:     r.TokenKey,
		})
	}
	for _, a := range s.gateway.Assignments(now) {
		st.Ports = append(st.Ports, portState{
			Port: a.Port, Remote: a.Remote, Identity: a.Identity[:],
		})
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(s.path, b); err != nil {
		return err
	}
	s.saved = versions
	return nil
}

// writeFileAtomic replaces the file at path, so that a crash leaves either the
// old or the new content. Only the owner can read it.
func writeFileAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*") // mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
