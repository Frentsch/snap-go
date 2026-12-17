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
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"

	"github.com/frentsch/snap-go/aa"
	"github.com/frentsch/snap-go/discovery"
	"github.com/frentsch/snap-go/endhost"
	"github.com/frentsch/snap-go/snap"
)

// snapsReport is the result of the snaps command.
type snapsReport struct {
	// Discovery is the URL of the discovery service, empty with
	// --endhost-api.
	Discovery string       `json:"discovery,omitempty" yaml:"discovery,omitempty"`
	APIs      []apiReport  `json:"endhost_apis" yaml:"endhost_apis"`
	Snaps     []snapReport `json:"snaps" yaml:"snaps"`
}

// apiReport is the answer of one endhost API.
type apiReport struct {
	URL string `json:"url" yaml:"url"`
	// Group is the priority group of the API, counted from 1.
	Group int    `json:"group" yaml:"group"`
	Snaps int    `json:"snaps" yaml:"snaps"`
	Error string `json:"error,omitempty" yaml:"error,omitempty"`
}

// snapReport describes one SNAP and where it is.
type snapReport struct {
	// Address is the address of the SNAP control plane, as the endhost API
	// lists it.
	Address string    `json:"address" yaml:"address"`
	IAs     []addr.IA `json:"isd_ases" yaml:"isd_ases"`
	// ControlIPs are the IP addresses that the host of Address resolves to.
	ControlIPs   []string `json:"control_ips,omitempty" yaml:"control_ips,omitempty"`
	ResolveError string   `json:"resolve_error,omitempty" yaml:"resolve_error,omitempty"`
	// DataPlane is the UDP address of the SNAP data plane, from
	// GetSnapDataPlaneAddress.
	DataPlane      string `json:"data_plane,omitempty" yaml:"data_plane,omitempty"`
	TunControlURL  string `json:"tun_control_url,omitempty" yaml:"tun_control_url,omitempty"`
	DataPlaneError string `json:"data_plane_error,omitempty" yaml:"data_plane_error,omitempty"`
	// ListedBy are the endhost APIs that list the SNAP.
	ListedBy []string `json:"listed_by" yaml:"listed_by"`
}

func newSnaps(pather CommandPather) *cobra.Command {
	var flags struct {
		endhostAPI   string
		discoveryURL string
		aaURL        string
		timeout      time.Duration
		noDataPlane  bool
		format       string
	}

	cmd := &cobra.Command{
		Use:   "snaps [flags]",
		Short: "List the SNAPs that the endhost APIs announce, and where they are",
		Example: fmt.Sprintf(`  %[1]s snaps
  SCION_AA_API_KEY=... %[1]s snaps --aa https://auth.scion.anapaya.net
  %[1]s snaps --endhost-api https://endhost.example.org --format json`,
			pather.CommandPath()),
		Long: `'snaps' lists the SNAPs that the SCION endhost APIs announce.

Without --endhost-api, it asks the endhost API discovery service for all
endhost APIs and asks each of them for its underlays (ListUnderlays), instead
of selecting one as the other commands do. A SNAP that several APIs list
appears once.

For each SNAP, it shows the address of its control plane and the IP addresses
it resolves to, the ISD-ASes it serves, the endhost APIs that list it, and,
with a token, the address of its data plane (GetSnapDataPlaneAddress). The
data plane is where the tunnel traffic goes; it can be on another host than
the control plane.

The endhost APIs and the SNAP control planes usually require a token: the API
key in ` + apiKeyEnv + ` with --aa, or a fixed token in ` + endhostTokenEnv + `.
The discovery service needs none.
`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if v, ok := os.LookupEnv(endhostAPIEnv); ok && !cmd.Flags().Changed("endhost-api") {
				flags.endhostAPI = v
			}
			if v, ok := os.LookupEnv(endhostDiscoveryEnv); ok &&
				!cmd.Flags().Changed("endhost-discovery") {
				flags.discoveryURL = v
			}
			if v, ok := os.LookupEnv(aaURLEnv); ok && !cmd.Flags().Changed("aa") {
				flags.aaURL = v
			}
			apiKey := os.Getenv(apiKeyEnv)
			token := os.Getenv(endhostTokenEnv)
			switch {
			case apiKey != "" && token != "":
				return fmt.Errorf("set either %s or %s, not both", endhostTokenEnv, apiKeyEnv)
			case apiKey != "" && flags.aaURL == "":
				return fmt.Errorf("%s requires --aa or %s", apiKeyEnv, aaURLEnv)
			case flags.aaURL != "" && apiKey == "":
				return fmt.Errorf("--aa requires the API key in %s", apiKeyEnv)
			}
			switch flags.format {
			case "human", "json", "yaml":
			default:
				return serrors.New("output format not supported", "format", flags.format)
			}
			cmd.SilenceUsage = true

			ctx, cancel := context.WithTimeout(cmd.Context(), flags.timeout)
			defer cancel()
			ts, err := newTokenSource(ctx, flags.aaURL, apiKey, token, 0)
			if err != nil {
				return err
			}
			if c, ok := ts.(io.Closer); ok {
				defer c.Close()
			}

			report, err := listSnaps(ctx, snapsConfig{
				endhostAPI:   flags.endhostAPI,
				discoveryURL: flags.discoveryURL,
				tokenSource:  ts,
				dataPlane:    !flags.noDataPlane,
			})
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			switch flags.format {
			case "json":
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				err = enc.Encode(report)
			case "yaml":
				enc := yaml.NewEncoder(out)
				err = enc.Encode(report)
				if cerr := enc.Close(); err == nil {
					err = cerr
				}
			default:
				printSnaps(out, report, ts != nil)
			}
			if err != nil {
				return err
			}
			if !report.anyAPIAnswered() {
				if ts == nil {
					return fmt.Errorf("no endhost API answered; they usually need a token "+
						"(%s with --aa, or %s)", apiKeyEnv, endhostTokenEnv)
				}
				return fmt.Errorf("no endhost API answered")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&flags.endhostAPI, "endhost-api", "",
		`Ask only the endhost API at the specified URL, without discovery.
(default $`+endhostAPIEnv+`)`)
	cmd.Flags().StringVar(&flags.discoveryURL, "endhost-discovery", "",
		`URL of the endhost API discovery service. The default is the discovery URL
that the AA sends with --aa, or else `+discovery.GlobalURL+`.
(default $`+endhostDiscoveryEnv+`)`)
	cmd.Flags().StringVar(&flags.aaURL, "aa", "",
		`Get a SNAP token from the Anapaya AA at the specified URL in exchange for the
API key in the `+apiKeyEnv+` environment variable. (default $`+aaURLEnv+`)`)
	cmd.Flags().DurationVar(&flags.timeout, "timeout", 15*time.Second,
		"Timeout for the whole command")
	cmd.Flags().BoolVar(&flags.noDataPlane, "no-data-plane", false,
		"Do not ask the SNAP control planes for their data plane address")
	cmd.Flags().StringVar(&flags.format, "format", "human",
		"Specify the output format (human|json|yaml)")
	return cmd
}

type snapsConfig struct {
	endhostAPI   string
	discoveryURL string
	tokenSource  endhost.TokenSource
	// dataPlane asks the SNAPs for their data plane address. It is skipped
	// without a token source.
	dataPlane bool
}

func (r snapsReport) anyAPIAnswered() bool {
	for _, api := range r.APIs {
		if api.Error == "" {
			return true
		}
	}
	return false
}

func listSnaps(ctx context.Context, cfg snapsConfig) (snapsReport, error) {
	var report snapsReport
	groups := [][]string{{cfg.endhostAPI}}
	if cfg.endhostAPI == "" {
		report.Discovery = cfg.discoveryURL
		if aats, ok := cfg.tokenSource.(*aa.TokenSource); ok && report.Discovery == "" {
			report.Discovery = aats.DiscoveryURL()
		}
		if report.Discovery == "" {
			report.Discovery = discovery.GlobalURL
		}
		dc, err := discovery.NewClient(report.Discovery)
		if err != nil {
			return report, err
		}
		groups, err = dc.EndhostAPIs(ctx)
		if err != nil {
			return report, fmt.Errorf("discovering endhost APIs at %s: %w",
				report.Discovery, err)
		}
	}

	var opts []endhost.Option
	if cfg.tokenSource != nil {
		opts = append(opts, endhost.WithTokenSource(cfg.tokenSource))
	}
	for k, group := range groups {
		for _, u := range group {
			report.APIs = append(report.APIs, apiReport{URL: u, Group: k + 1})
		}
	}
	underlays := make([]endhost.Underlays, len(report.APIs))
	var wg sync.WaitGroup
	for i := range report.APIs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			api := &report.APIs[i]
			client, err := endhost.NewClient(api.URL, opts...)
			if err == nil {
				underlays[i], err = client.ListUnderlays(ctx, 0)
			}
			if err != nil {
				api.Error = err.Error()
				return
			}
			api.Snaps = len(underlays[i].Snaps)
		}()
	}
	wg.Wait()

	// Merge the SNAPs by address, in the order of the APIs.
	index := map[string]int{}
	for i, u := range underlays {
		for _, s := range u.Snaps {
			j, ok := index[s.Address]
			if !ok {
				j = len(report.Snaps)
				index[s.Address] = j
				report.Snaps = append(report.Snaps, snapReport{Address: s.Address})
			}
			r := &report.Snaps[j]
			for _, ia := range s.IAs {
				if !slices.Contains(r.IAs, ia) {
					r.IAs = append(r.IAs, ia)
				}
			}
			if !slices.Contains(r.ListedBy, report.APIs[i].URL) {
				r.ListedBy = append(r.ListedBy, report.APIs[i].URL)
			}
		}
	}

	for i := range report.Snaps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			locateSnap(ctx, &report.Snaps[i], cfg)
		}()
	}
	wg.Wait()
	return report, nil
}

// locateSnap resolves the control plane address of r and asks the control
// plane for the data plane address.
func locateSnap(ctx context.Context, r *snapReport, cfg snapsConfig) {
	host := controlHost(r.Address)
	if ip := net.ParseIP(host); ip != nil {
		r.ControlIPs = []string{ip.String()}
	} else if ips, err := net.DefaultResolver.LookupHost(ctx, host); err != nil {
		r.ResolveError = err.Error()
	} else {
		r.ControlIPs = ips
	}

	if !cfg.dataPlane || cfg.tokenSource == nil {
		return
	}
	client, err := snap.NewControlClient(r.Address, snap.WithTokenSource(cfg.tokenSource))
	if err != nil {
		r.DataPlaneError = err.Error()
		return
	}
	dp, err := client.DataPlane(ctx)
	if err != nil {
		r.DataPlaneError = err.Error()
		return
	}
	r.DataPlane = dp.Address.String()
	r.TunControlURL = dp.TunControlURL
}

// controlHost returns the host of a SNAP control plane address, which is a
// URL or host:port.
func controlHost(address string) string {
	if strings.Contains(address, "://") {
		if u, err := url.Parse(address); err == nil {
			return u.Hostname()
		}
		return address
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}

func printSnaps(w io.Writer, r snapsReport, haveToken bool) {
	if r.Discovery != "" {
		fmt.Fprintf(w, "Endhost APIs from %s:\n", r.Discovery)
	} else {
		fmt.Fprintln(w, "Endhost API:")
	}
	for _, api := range r.APIs {
		status := fmt.Sprintf("%d SNAP(s)", api.Snaps)
		if api.Error != "" {
			status = "error: " + api.Error
		}
		fmt.Fprintf(w, "  [group %d] %s: %s\n", api.Group, api.URL, status)
	}
	fmt.Fprintln(w)

	switch {
	case !r.anyAPIAnswered():
		fmt.Fprintln(w, "No endhost API answered, so the SNAPs are unknown.")
		return
	case len(r.Snaps) == 0:
		fmt.Fprintln(w, "The endhost APIs list no SNAPs.")
		return
	}
	fmt.Fprintf(w, "SNAPs (%d):\n", len(r.Snaps))
	for i, s := range r.Snaps {
		fmt.Fprintf(w, "[%d] %s\n", i+1, s.Address)
		ias := make([]string, 0, len(s.IAs))
		for _, ia := range s.IAs {
			ias = append(ias, ia.String())
		}
		fmt.Fprintf(w, "    ISD-AS:      %s\n", strings.Join(ias, ", "))
		if s.ResolveError != "" {
			fmt.Fprintf(w, "    Control IP:  error: %s\n", s.ResolveError)
		} else {
			fmt.Fprintf(w, "    Control IP:  %s\n", strings.Join(s.ControlIPs, ", "))
		}
		switch {
		case s.DataPlane != "":
			fmt.Fprintf(w, "    Data plane:  %s\n", s.DataPlane)
			if s.TunControlURL != "" && s.TunControlURL != "https://"+s.Address {
				fmt.Fprintf(w, "    Tun control: %s\n", s.TunControlURL)
			}
		case s.DataPlaneError != "":
			fmt.Fprintf(w, "    Data plane:  error: %s\n", s.DataPlaneError)
		case !haveToken:
			fmt.Fprintf(w, "    Data plane:  (needs a token)\n")
		}
		fmt.Fprintf(w, "    Listed by:   %s\n", strings.Join(s.ListedBy, ", "))
	}
}
