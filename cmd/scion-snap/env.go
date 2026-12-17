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
	"fmt"
	"os"
	"time"

	"github.com/spf13/pflag"

	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/private/app/flag"

	"github.com/frentsch/snap-go/aa"
	"github.com/frentsch/snap-go/discovery"
	"github.com/frentsch/snap-go/endhost"
	"github.com/frentsch/snap-go/underlay"
)

const (
	endhostAPIEnv       = "SCION_ENDHOST_API"
	endhostDiscoveryEnv = "SCION_ENDHOST_DISCOVERY"
	endhostTokenEnv     = "SCION_ENDHOST_TOKEN"
	underlayEnv         = "SCION_UNDERLAY"
	aaURLEnv            = "SCION_AA_URL"
	apiKeyEnv           = "SCION_AA_API_KEY"

	// connectTimeout bounds the initial ListUnderlays call to one endhost
	// API, and the request to the discovery service.
	connectTimeout = 5 * time.Second
	// selectTimeout bounds the selection of a discovered endhost API.
	selectTimeout = 15 * time.Second
)

// environment extends the scion tool's environment (--sciond, --config-dir,
// --local) with the endhost API and the underlay selection.
type environment struct {
	flag.SCIONEnvironment

	endhostAPI    string
	endhostFlag   *pflag.Flag
	discoveryURL  string
	discoveryFlag *pflag.Flag
	endhostToken  string
	underlay      string
	underlayFlag  *pflag.Flag
	aaURL         string
	aaFlag        *pflag.Flag
	aaValidity    time.Duration
	linkMTU       uint16
	apiKey        string

	// tokenSource is set by Connect.
	tokenSource endhost.TokenSource
	// selectedAPI is the endhost API that Connect uses, the configured or a
	// discovered one.
	selectedAPI string
}

// Register registers the flags of the scion tool and of scion-snap.
func (e *environment) Register(fs *pflag.FlagSet) {
	e.SCIONEnvironment.Register(fs)
	fs.StringVar(&e.endhostAPI, "endhost-api", "",
		`Get paths from the SCION endhost API at the specified URL instead of a
daemon or the local topology.json. The bearer token, for example a SNAP token,
is read from the `+endhostTokenEnv+` environment variable, or obtained from the
AA with --aa.
--sciond takes priority over --endhost-api, which takes priority over --config-dir.
(default $`+endhostAPIEnv+`)`)
	e.endhostFlag = fs.Lookup("endhost-api")
	fs.StringVar(&e.discoveryURL, "endhost-discovery", "",
		`Find the endhost API through the endhost API discovery service at the
specified URL, if --endhost-api is not set. With --aa, the default is the
discovery URL that the AA sends, or else `+discovery.GlobalURL+`.
(default $`+endhostDiscoveryEnv+`)`)
	e.discoveryFlag = fs.Lookup("endhost-discovery")
	fs.StringVar(&e.underlay, "underlay", "",
		`Underlay for SCION packets with --endhost-api: "auto", "udp" or "snap".
"auto" uses a SNAP if the local AS offers SNAPs but no UDP routers.
(default $`+underlayEnv+` or "auto")`)
	e.underlayFlag = fs.Lookup("underlay")
	fs.StringVar(&e.aaURL, "aa", "",
		`Get SNAP tokens from the Anapaya AA at the specified URL in exchange for the
API key in the `+apiKeyEnv+` environment variable, instead of using a fixed
token from `+endhostTokenEnv+`. The tokens are renewed before they expire.
(default $`+aaURLEnv+`)`)
	e.aaFlag = fs.Lookup("aa")
	fs.DurationVar(&e.aaValidity, "aa-token-validity", 0,
		`Lifetime of the SNAP tokens to request from the AA, between 2m and 24h, for
example 2m to test the renewal. The AA can have a narrower range; the minimum
of Anapaya's AA is 15m. 0 requests the AA's default.`)
	fs.Uint16Var(&e.linkMTU, "snap-link-mtu", 0,
		`MTU of the link to the SNAP. The tunnel carries SCION packets of up to this
MTU minus 60 bytes, and path MTUs are capped at that. (default 1500)`)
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
	if v, ok := os.LookupEnv(endhostDiscoveryEnv); ok && !e.discoveryFlag.Changed {
		e.discoveryURL = v
	}
	if v, ok := os.LookupEnv(underlayEnv); ok && !e.underlayFlag.Changed {
		e.underlay = v
	}
	if v, ok := os.LookupEnv(aaURLEnv); ok && !e.aaFlag.Changed {
		e.aaURL = v
	}
	// The token and the API key are not flags, so that they do not appear in
	// the process list.
	e.endhostToken = os.Getenv(endhostTokenEnv)
	e.apiKey = os.Getenv(apiKeyEnv)
	return nil
}

// Validate accepts an endhost API, configured or discovered, as an
// alternative to --sciond and --config-dir.
func (e *environment) Validate() error {
	switch {
	case e.endhostToken != "" && e.apiKey != "":
		return fmt.Errorf("set either %s or %s, not both", endhostTokenEnv, apiKeyEnv)
	case e.apiKey != "" && e.aaURL == "":
		return fmt.Errorf("%s requires --aa or %s", apiKeyEnv, aaURLEnv)
	case e.aaValidity != 0 && e.apiKey == "":
		return fmt.Errorf("--aa-token-validity requires --aa")
	case e.aaValidity != 0 &&
		(e.aaValidity < aa.MinValidity || e.aaValidity > aa.MaxValidity):
		return fmt.Errorf("--aa-token-validity must be 0 or between %s and %s",
			aa.MinValidity, aa.MaxValidity)
	case e.aaURL != "" && e.apiKey == "":
		return fmt.Errorf("--aa requires the API key in %s", apiKeyEnv)
	}
	if e.useEndhostAPI() {
		return nil
	}
	return e.SCIONEnvironment.Validate()
}

// EndhostAPI returns the URL of the configured endhost API, or the empty
// string.
func (e *environment) EndhostAPI() string {
	return e.endhostAPI
}

// useEndhostAPI returns whether paths come from an endhost API: a configured
// one, or one found through discovery with --endhost-discovery or --aa.
func (e *environment) useEndhostAPI() bool {
	return e.endhostAPI != "" || e.discoveryURL != "" || e.apiKey != ""
}

// newTokenSource returns the source of the bearer token for the endhost API
// and the SNAP: the AA with the API key, a fixed token, or nil.
func (e *environment) newTokenSource(ctx context.Context) (endhost.TokenSource, error) {
	return newTokenSource(ctx, e.aaURL, e.apiKey, e.endhostToken, e.aaValidity)
}

// newTokenSource returns an AA token source if apiKey is set, a static token
// if token is set, and nil otherwise.
func newTokenSource(
	ctx context.Context,
	aaURL, apiKey, token string,
	validity time.Duration,
) (endhost.TokenSource, error) {
	switch {
	case apiKey != "":
		client, err := aa.NewClient(aaURL)
		if err != nil {
			return nil, err
		}
		ts, err := aa.NewTokenSource(ctx, client, apiKey, aa.WithValidity(validity))
		if err != nil {
			return nil, err
		}
		return ts, nil
	case token != "":
		return endhost.StaticToken(token), nil
	default:
		return nil, nil
	}
}

// Connect returns the connector for paths and local AS information:
//  1. the daemon, if one is configured (--sciond, SCION_DAEMON or the
//     environment file);
//  2. the endhost API, if configured;
//  3. an endhost API found through discovery, with --endhost-discovery or
//     --aa;
//  4. otherwise standalone mode from --config-dir, as the scion tool does.
func (e *environment) Connect(ctx context.Context) (daemon.Connector, error) {
	if !e.useEndhostAPI() || e.Daemon() != "" {
		return daemon.NewAutoConnector(ctx,
			daemon.WithDaemon(e.Daemon()),
			daemon.WithConfigDir(e.ConfigDir()),
		)
	}
	ts, err := e.newTokenSource(ctx)
	if err != nil {
		return nil, err
	}
	e.tokenSource = ts
	var opts []endhost.Option
	if ts != nil {
		opts = append(opts, endhost.WithTokenSource(ts))
	}
	connect := func(ctx context.Context, url string) (endhost.Connector, error) {
		client, err := endhost.NewClient(url, opts...)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, connectTimeout)
		defer cancel()
		return endhost.NewConnector(ctx, client)
	}
	if e.endhostAPI != "" {
		conn, err := connect(ctx, e.endhostAPI)
		if err != nil {
			return nil, err
		}
		e.selectedAPI = e.endhostAPI
		return conn, nil
	}

	discoveryURL := e.discoveryURL
	if aats, ok := ts.(*aa.TokenSource); ok && discoveryURL == "" {
		discoveryURL = aats.DiscoveryURL()
	}
	if discoveryURL == "" {
		discoveryURL = discovery.GlobalURL
	}
	dc, err := discovery.NewClient(discoveryURL)
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	groups, err := dc.EndhostAPIs(dctx)
	if err != nil {
		return nil, fmt.Errorf("discovering endhost APIs at %s: %w", discoveryURL, err)
	}
	sctx, cancel := context.WithTimeout(ctx, selectTimeout)
	defer cancel()
	url, conn, err := discovery.Select(sctx, groups, discovery.SelectConfig{}, connect)
	if err != nil {
		return nil, fmt.Errorf("endhost APIs from %s: %w", discoveryURL, err)
	}
	log.Info("Selected endhost API", "url", url, "discovery", discoveryURL)
	e.selectedAPI = url
	return conn, nil
}

// SelectedEndhostAPI returns the endhost API that Connect uses, or the empty
// string if it uses none.
func (e *environment) SelectedEndhostAPI() string {
	return e.selectedAPI
}

// Underlay returns the underlay dialer for the SCION sockets, or nil for the
// UDP underlay, and the connector to take the paths from. With a SNAP, the
// connector wraps sd: its paths have the SNAP data plane as the next hop and
// at most the tunnel's MTU.
func (e *environment) Underlay(
	ctx context.Context,
	sd daemon.Connector,
) (snet.UnderlayDialer, daemon.Connector, error) {
	mode, err := underlay.ParseMode(e.underlay)
	if err != nil {
		return nil, sd, err
	}
	return underlay.Select(ctx, sd, mode, e.tokenSource, e.linkMTU)
}
