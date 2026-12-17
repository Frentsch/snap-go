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

//! A PocketSCION network with SNAPs: Anapaya's servers, for our client.
//!
//! build-sdk.sh compiles it as an example of scion-sdk's scion-stack crate;
//! go-client.sh runs it. It runs until it is stopped.
//!
//! The network has two core ASes, 1-ff00:0:132 and 2-ff00:0:212, with one
//! link. Each has an endhost API and a SNAP. There is one endhost API
//! discovery service, and the PocketSCION AA, which gives SNAP tokens without
//! an API key. An SCMP echo responder answers pings to 10.0.0.1 in every AS.
//!
//! It writes the private key that the SNAPs trust for tokens to the file in
//! TOKEN_KEY_FILE, and prints the addresses as KEY=VALUE lines, then READY.

use anyhow::Context;
use chrono::Utc;
use pocketscion::{
    comp::aa::AaConfig,
    network::scion::topology::{ScionAs, ScionLink, ScionLinkType, ScionTopologyBuilder},
    runtime::builder::PocketScionRuntimeBuilder,
    state::PocketScionState,
    util::topologies::{IA132, IA212},
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    scion_sdk_utils::rustls::select_ring_crypto_provider();

    let mut topo = ScionTopologyBuilder::new();
    topo.add_as(ScionAs::new_core(IA212))?
        .add_as(ScionAs::new_core(IA132))?
        .add_link(ScionLink::new(IA132, 1, ScionLinkType::Core, IA212, 3)?)?;

    let mut pstate = PocketScionState::new(Utc::now());
    pstate.set_topology(topo.build()?);
    let endhost_api = pstate.add_endhost_api(vec![IA132]);
    pstate.add_endhost_api(vec![IA212]);
    let discovery = pstate.add_anapaya_ead_api();
    let aa = AaConfig::default();
    let key_file = std::env::var("TOKEN_KEY_FILE").context("TOKEN_KEY_FILE is not set")?;
    std::fs::write(key_file, aa.signing_key.to_string())?;
    pstate.set_aa(aa)?;
    pstate.add_snap(IA132)?;
    pstate.add_snap(IA212)?;
    pstate.enable_global_scmp_echo_responder("10.0.0.1/32".parse()?);

    let rt = PocketScionRuntimeBuilder::new()
        .with_system_state(pstate)
        .start()
        .await?;

    let addr = rt.endhost_api_addr(endhost_api).context("no endhost API")?;
    println!("SNAP_INTEROP_ENDHOST_API=http://{addr}");
    let addr = rt
        .endhost_api_discovery_addr(discovery)
        .context("no discovery service")?;
    println!("SNAP_INTEROP_DISCOVERY=http://{addr}");
    let addr = rt.aa_addr().context("no AA")?;
    println!("SNAP_INTEROP_AA=http://{addr}");
    println!("READY");

    tokio::signal::ctrl_c().await?;
    rt.stop_and_join().await;
    Ok(())
}
