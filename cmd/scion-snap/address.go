// Copyright 2021 Thorben Krüger <thorben.krueger@ovgu.de>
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
	"time"

	"github.com/spf13/cobra"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/snet/addrutil"
	"github.com/scionproto/scion/private/app"
	"github.com/scionproto/scion/private/tracing"

	"github.com/frentsch/snap-go/endhost"
)

type addrInfo struct {
	IA      addr.IA `json:"isd_as"`
	IP      net.IP  `json:"ip"`
	Address string  `json:"address"`
}

func newAddress(pather CommandPather) *cobra.Command {
	var envFlags environment
	var flags struct {
		json bool
	}

	var cmd = &cobra.Command{
		Use:     "address [flags]",
		Short:   "Show (one of) this host's SCION address(es)",
		Example: fmt.Sprintf(`  %[1]s address`, pather.CommandPath()),
		Long: `'address' show address information about this SCION host.

This command returns the relevant SCION address information for this host.

Currently, this returns a sensible but arbitrary local address. In the general
case, the host could have multiple SCION addresses.

With --endhost-api, the address comes from the underlay: through a SNAP, it is
the address that the SNAP assigns to this host's tunnel, which needs a tunnel
to be opened; with the UDP underlay, it is this host's IP towards a router of
the local AS.
`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := envFlags.LoadExternalVars(); err != nil {
				return err
			}
			if err := envFlags.Validate(); err != nil {
				return err
			}
			cmd.SilenceUsage = true

			span, traceCtx := tracing.CtxWith(context.Background(), "run")
			defer span.Finish()

			sd, err := envFlags.Connect(traceCtx)
			if err != nil {
				return serrors.Wrap("connecting to the daemon or the endhost API", err)
			}

			defer func(sd daemon.Connector) {
				err := sd.Close()
				if err != nil {
					log.Error("Closing SCION Daemon connection", "err", err)
				}
			}(sd)

			ctx, cancelF := context.WithTimeout(cmd.Context(), time.Second)
			defer cancelF()

			info, err := app.QueryASInfo(ctx, sd)
			if err != nil {
				return err
			}

			localIP, err := hostIP(cmd.Context(), &envFlags, sd, info.IA)
			if err != nil {
				return err
			}
			address := fmt.Sprintf("%s,%s", info.IA, localIP)
			if !flags.json {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), address)
				return err
			}

			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(map[string][]addrInfo{
				"addresses": {{
					IA:      info.IA,
					IP:      localIP,
					Address: address,
				}},
			})
		},
	}
	envFlags.Register(cmd.Flags())
	cmd.Flags().BoolVar(&flags.json, "json", false,
		"Write the output as machine readable json")

	return cmd
}

// tunnelTimeout bounds opening a SNAP tunnel to learn the assigned address:
// the identity registration and the handshake.
const tunnelTimeout = 10 * time.Second

// hostIP returns this host's IP in the local AS ia.
//
// With a daemon or a topology file, it is the local IP towards the control
// service, as in the scion tool. The endhost API lists no services, so there
// it comes from the underlay instead: through a SNAP, the address that the
// SNAP assigns to a tunnel; with the UDP underlay, the local IP towards a
// router of the local AS.
func hostIP(
	ctx context.Context,
	env *environment,
	sd daemon.Connector,
	ia addr.IA,
) (net.IP, error) {
	ec, ok := sd.(endhost.Connector)
	if !ok {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		return addrutil.DefaultLocalIP(ctx, daemon.TopoQuerier{Connector: sd})
	}
	ctx, cancel := context.WithTimeout(ctx, tunnelTimeout)
	defer cancel()
	dialer, _, err := env.Underlay(ctx, sd)
	if err != nil {
		return nil, serrors.Wrap("setting up the underlay", err)
	}
	if dialer != nil {
		if c, ok := dialer.(io.Closer); ok {
			defer c.Close()
		}
		conn, err := dialer.DialUnderlay(ctx, nil)
		if err != nil {
			return nil, serrors.Wrap("opening a SNAP tunnel", err)
		}
		defer conn.Close()
		local, ok := conn.LocalAddr().(*net.UDPAddr)
		if !ok {
			return nil, serrors.New("unexpected local address of the SNAP tunnel",
				"addr", conn.LocalAddr())
		}
		return local.IP, nil
	}
	for _, r := range ec.Underlays().Routers {
		if r.IA == ia {
			return addrutil.ResolveLocal(r.Address.Addr().AsSlice())
		}
	}
	return nil, serrors.New("the endhost API reports no router for the local AS",
		"isd_as", ia)
}
