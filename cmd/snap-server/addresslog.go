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
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/scionproto/scion/pkg/addr"

	"github.com/frentsch/snap-go/snap/snaptun"
)

// Events in the address log.
const (
	// eventStarted: the server started. All earlier assignments have ended,
	// also those without eventReleased, which are missing after a crash.
	eventStarted = "started"
	// eventAssigned: the subscription has the address from now on.
	eventAssigned = "assigned"
	// eventReleased: the subscription had the address since Since, until now.
	eventReleased = "released"
)

// addressRecord is a line of the address log, in JSON.
type addressRecord struct {
	Time         time.Time `json:"time"`
	Event        string    `json:"event"`
	Subscription string    `json:"subscription,omitempty"`
	// Address is the SCION address, "ISD-AS,IP".
	Address string    `json:"address,omitempty"`
	Port    uint16    `json:"port,omitempty"`
	Since   time.Time `json:"since,omitzero"`
}

// addressLog records which subscription has which SCION address and port, from
// when to when, so that the operator can trace abuse. It opens the file for
// every record, so that the file can be renamed at any time to rotate it. A nil
// addressLog records nothing.
type addressLog struct {
	path string
	ia   addr.IA
	log  *slog.Logger

	mu sync.Mutex
	// open are the current assignments by the tunnel's address.
	open map[netip.AddrPort]addressRecord
	// failing is set while writing fails, so that this is logged once.
	failing bool
}

// openAddressLog starts the log in the file at path, or returns nil if path is
// empty. It fails if the file cannot be written.
func openAddressLog(path string, ia addr.IA, logger *slog.Logger) (*addressLog, error) {
	if path == "" {
		return nil, nil
	}
	l := &addressLog{path: path, ia: ia, log: logger, open: map[netip.AddrPort]addressRecord{}}
	if err := l.write(addressRecord{Time: time.Now(), Event: eventStarted}); err != nil {
		return nil, fmt.Errorf("address_log: %w", err)
	}
	return l, nil
}

// assigned records that the tunnel belongs to the account from now on. It is
// the tunnel server's OnAccount.
func (l *addressLog) assigned(peer snaptun.Peer, account *snaptun.Account) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.release(peer, now) // if it belonged to another account
	r := addressRecord{
		Time:         now,
		Event:        eventAssigned,
		Subscription: account.ID(),
		Address:      fmt.Sprintf("%s,%s", l.ia, peer.Assigned.Addr()),
		Port:         peer.Assigned.Port(),
	}
	l.open[peer.Assigned] = r
	l.record(r)
}

// released records the end of the tunnel. Call it before the port can be
// assigned again.
func (l *addressLog) released(peer snaptun.Peer) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.release(peer, time.Now())
}

// release ends the tunnel's assignment, if it has one. The caller holds mu.
func (l *addressLog) release(peer snaptun.Peer, now time.Time) {
	r, ok := l.open[peer.Assigned]
	if !ok {
		return
	}
	delete(l.open, peer.Assigned)
	r.Event, r.Since, r.Time = eventReleased, r.Time, now
	l.record(r)
}

// record writes a record. The SNAP keeps working if that fails.
func (l *addressLog) record(r addressRecord) {
	err := l.write(r)
	switch {
	case err != nil && !l.failing:
		l.log.Error("Cannot write the address log; records are lost", "file", l.path, "err", err)
	case err == nil && l.failing:
		l.log.Info("Writing the address log works again", "file", l.path)
	}
	l.failing = err != nil
}

func (l *addressLog) write(r addressRecord) error {
	r.Time, r.Since = r.Time.UTC(), r.Since.UTC()
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return errors.Join(err, f.Close())
}
