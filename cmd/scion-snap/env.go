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
	"os"
	"time"

	"github.com/spf13/pflag"

	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/private/app/flag"

	"github.com/frentsch/snap-go/endhost"
	"github.com/frentsch/snap-go/underlay"
)

const (
	endhostAPIEnv   = "SCION_ENDHOST_API"
	endhostTokenEnv = "SCION_ENDHOST_TOKEN"
	underlayEnv     = "SCION_UNDERLAY"

	// connectTimeout bounds the initial ListUnderlays call.
	connectTimeout = 5 * time.Second
)

// environment extends the scion tool's environment (--sciond, --config-dir,
// --local) with the endhost API and the underlay selection.
type environment struct {
	flag.SCIONEnvironment

	endhostAPI   string
	endhostFlag  *pflag.Flag
	endhostToken string
	underlay     string
	underlayFlag *pflag.Flag
}

// Register registers the flags of the scion tool and of scion-snap.
func (e *environment) Register(fs *pflag.FlagSet) {
	e.SCIONEnvironment.Register(fs)
	fs.StringVar(&e.endhostAPI, "endhost-api", "",
		`Get paths from the SCION endhost API at the specified URL instead of a
daemon or the local topology.json. The bearer token, for example a SNAP token,
is read from the `+endhostTokenEnv+` environment variable.
--sciond takes priority over --endhost-api, which takes priority over --config-dir.
(default $`+endhostAPIEnv+`)`)
	e.endhostFlag = fs.Lookup("endhost-api")
	fs.StringVar(&e.underlay, "underlay", "",
		`Underlay for SCION packets with --endhost-api: "auto", "udp" or "snap".
"auto" uses a SNAP if the local AS offers SNAPs but no UDP routers.
(default $`+underlayEnv+` or "auto")`)
	e.underlayFlag = fs.Lookup("underlay")
}

// LoadExternalVars loads the scion tool's environment and the endhost API
// variables. Flags take priority over environment variables.
func (e *environment) LoadExternalVars() error {
	if err := e.SCIONEnvironment.LoadExternalVars(); err != nil {
		return err
	}
	if v, ok := os.LookupEnv(endhostAPIEnv); ok && !e.endhostFlag.Changed {
		e.endhostAPI = v
	}
	if v, ok := os.LookupEnv(underlayEnv); ok && !e.underlayFlag.Changed {
		e.underlay = v
	}
	// The token is not a flag, so that it does not appear in the process list.
	e.endhostToken = os.Getenv(endhostTokenEnv)
	return nil
}

// Validate accepts an endhost API as an alternative to --sciond and
// --config-dir.
func (e *environment) Validate() error {
	if e.EndhostAPI() != "" {
		return nil
	}
	return e.SCIONEnvironment.Validate()
}

// EndhostAPI returns the URL of the endhost API, or the empty string.
func (e *environment) EndhostAPI() string {
	return e.endhostAPI
}

// TokenSource returns the bearer token for the endhost API and the SNAP.
func (e *environment) TokenSource() endhost.TokenSource {
	return endhost.StaticToken(e.endhostToken)
}

// Connect returns the connector for paths and local AS information:
//  1. the daemon, if one is configured (--sciond, SCION_DAEMON or the
//     environment file);
//  2. the endhost API, if configured;
//  3. otherwise standalone mode from --config-dir, as the scion tool does.
func (e *environment) Connect(ctx context.Context) (daemon.Connector, error) {
	if e.EndhostAPI() == "" || e.Daemon() != "" {
		return daemon.NewAutoConnector(ctx,
			daemon.WithDaemon(e.Daemon()),
			daemon.WithConfigDir(e.ConfigDir()),
		)
	}
	var opts []endhost.Option
	if e.endhostToken != "" {
		opts = append(opts, endhost.WithTokenSource(e.TokenSource()))
	}
	client, err := endhost.NewClient(e.EndhostAPI(), opts...)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	return endhost.NewConnector(ctx, client)
}

// Underlay returns the underlay dialer for the SCION sockets, or nil for the
// UDP underlay. With a SNAP, it also sets the SNAP data plane as the next hop
// of the connector's paths.
func (e *environment) Underlay(
	ctx context.Context,
	sd daemon.Connector,
) (snet.UnderlayDialer, error) {
	mode, err := underlay.ParseMode(e.underlay)
	if err != nil {
		return nil, err
	}
	return underlay.Select(ctx, sd, mode, e.TokenSource())
}
