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

//! The stock Rust client (scion-stack) against our SNAP server.
//!
//! build-sdk.sh compiles it as an example of scion-sdk's scion-stack crate;
//! go-server.sh runs it with two of our SNAPs, A and B, in different ASes.
//!
//! It sets nothing but the endhost API and the token, as an application
//! does, so the stack makes all calls itself: ListUnderlays, ListSegments,
//! GetSnapDataPlaneAddress, RegisterSnapTunIdentity and the tunnel handshake.
//!
//! Environment: ENDHOST_API_A, ENDHOST_API_B; TOKEN_A_SHORT and TOKEN_A, two
//! tokens of one subscription for A, the first of which expires after
//! TOKEN_A_SHORT_SECONDS; TOKEN_B; TOKEN_INVALID, which the SNAPs must refuse.

use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use reqwest_connect_rpc::token_source::mock::MockTokenSource;
use scion_stack::stack::{ScionStack, ScionStackBuilder, UdpScionSocket};
use tokio::time::{sleep, timeout};

fn env(name: &str) -> anyhow::Result<String> {
    std::env::var(name).with_context(|| format!("{name} is not set"))
}

async fn build_stack(api: &str, tokens: MockTokenSource) -> anyhow::Result<ScionStack> {
    timeout(
        Duration::from_secs(20),
        ScionStackBuilder::new()
            .with_endhost_api(api.parse()?)
            .with_auth_token_source(tokens)
            .build(),
    )
    .await
    .context("timeout")?
    .map_err(Into::into)
}

async fn bind(stack: &ScionStack) -> anyhow::Result<UdpScionSocket> {
    timeout(Duration::from_secs(20), stack.bind(None))
        .await
        .context("timeout")?
        .map_err(Into::into)
}

/// Sends `payload` from one socket to the other, and checks what arrives. A
/// packet that gets lost is sent again, up to four times.
async fn transfer(
    from: &UdpScionSocket,
    to: &UdpScionSocket,
    payload: &[u8],
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; 2048];
    for _ in 0..5 {
        timeout(
            Duration::from_secs(10),
            from.send_to(payload, to.local_addr()),
        )
        .await
        .context("sending timed out")??;
        let Ok(received) = timeout(Duration::from_secs(1), to.recv_from(&mut buf)).await else {
            continue;
        };
        let (len, source) = received?;
        ensure!(&buf[..len] == payload, "the payload changed on the way");
        ensure!(
            source == from.local_addr(),
            "the source is {source}, not {}",
            from.local_addr()
        );
        return Ok(());
    }
    bail!("no packet arrived in 5 attempts")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    scion_sdk_utils::rustls::select_ring_crypto_provider();
    let (api_a, api_b) = (env("ENDHOST_API_A")?, env("ENDHOST_API_B")?);

    let started = Instant::now();
    let tokens_a = MockTokenSource::new(env("TOKEN_A_SHORT")?);
    let stack_a = build_stack(&api_a, tokens_a.clone())
        .await
        .context("building the stack at A")?;
    let stack_b = build_stack(&api_b, MockTokenSource::new(env("TOKEN_B")?))
        .await
        .context("building the stack at B")?;
    ensure!(!stack_a.local_ases().is_empty(), "A reports no local AS");
    println!("PASS endhost API: A is in {:?}", stack_a.local_ases());

    let a = bind(&stack_a).await.context("binding a socket at A")?;
    let b = bind(&stack_b).await.context("binding a socket at B")?;
    println!("PASS tunnels: {} and {}", a.local_addr(), b.local_addr());

    for len in [1, 100, 1000] {
        let payload = vec![len as u8; len];
        transfer(&a, &b, &payload)
            .await
            .with_context(|| format!("{len} bytes from A to B"))?;
        transfer(&b, &a, &payload)
            .await
            .with_context(|| format!("{len} bytes from B to A"))?;
    }
    println!("PASS packets in both directions");

    // With a renewed token, the client registers its identity again, and the
    // tunnel must outlive the first token.
    tokens_a.update_token(env("TOKEN_A")?);
    let short: u64 = env("TOKEN_A_SHORT_SECONDS")?.parse()?;
    let expired = started + Duration::from_secs(short + 2);
    ensure!(Instant::now() < expired, "the first token expired too early");
    sleep(expired - Instant::now()).await;
    transfer(&a, &b, b"renewed").await.context("after the renewal, A to B")?;
    transfer(&b, &a, b"renewed").await.context("after the renewal, B to A")?;
    println!("PASS tunnel after the token renewal");

    // The stack reports the refusal when it is built or when it binds.
    let refused = match build_stack(&api_a, MockTokenSource::new(env("TOKEN_INVALID")?)).await {
        Ok(stack) => bind(&stack).await.err(),
        Err(err) => Some(err),
    };
    let err = refused.context("our server accepted a token with a wrong signature")?;
    ensure!(
        format!("{err:?}").contains("401"),
        "not refused with HTTP 401, but: {err:?}"
    );
    println!("PASS invalid token refused");
    println!("OK");
    Ok(())
}
