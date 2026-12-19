//! Device and credential locks: independent devices don't block each other.
//! Waiting for a security key: a request right after a wait for the same one
//! ran out doesn't wait again.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use skagent::agent::SkAgent;
use skagent::device::DeviceIdentity;
use skagent::pin_cache::CredentialKey;
use skagent::routing::KeyedLocks;
use skagent::signer::Signer;
use ssh_agent_lib::agent::Session as _;
use ssh_agent_lib::proto::SignRequest;
use support::{RunningAgent, add_sk, sk_key_data};

fn work() -> CredentialKey {
    CredentialKey::new("ssh:work", &[1; 32])
}

fn device(inode: u64) -> DeviceIdentity {
    DeviceIdentity::new("/dev/hidraw1", 1, inode, (100, 0))
}

#[tokio::test]
async fn different_devices_do_not_block_each_other() -> Result<()> {
    let locks = KeyedLocks::default();
    let first = locks.lock(device(1)).await;
    let second = tokio::time::timeout(Duration::from_secs(1), locks.lock(device(2))).await?;
    // The same device queues, while independent devices hold their locks.
    ensure!(
        tokio::time::timeout(Duration::from_millis(20), locks.lock(device(1)))
            .await
            .is_err()
    );
    drop(first);
    let third = tokio::time::timeout(Duration::from_secs(1), locks.lock(device(1))).await?;
    drop((second, third));
    Ok(())
}

#[tokio::test]
async fn a_cancelled_waiter_does_not_bypass_a_live_device_lock() -> Result<()> {
    let locks = KeyedLocks::default();
    let owner = locks.lock(work()).await;
    for _ in 0..2 {
        ensure!(
            tokio::time::timeout(Duration::from_millis(20), locks.lock(work()))
                .await
                .is_err()
        );
    }
    drop(owner);
    drop(tokio::time::timeout(Duration::from_secs(1), locks.lock(work())).await?);
    Ok(())
}

#[tokio::test]
async fn waiting_for_a_busy_key_gives_up() -> Result<()> {
    let locks = KeyedLocks::default();
    let holder = locks.lock(device(1)).await;
    // The outer timeout only keeps a broken implementation from hanging the test.
    let waited = tokio::time::timeout(
        Duration::from_secs(1),
        locks.lock_within(device(1), Duration::from_millis(50)),
    )
    .await
    .context("lock_within ignored its timeout")?;
    let error = match waited {
        Ok(_) => anyhow::bail!("got a lock that is held"),
        Err(error) => error.to_string(),
    };
    ensure!(error.contains("busy"), "{error}");
    drop(holder);
    drop(
        locks
            .lock_within(device(1), Duration::from_millis(50))
            .await?,
    );
    Ok(())
}

/// ssh tries its next key right after the agent refused one. Where the wait
/// for the security key both would come from ran out, the next one is
/// refused at once: no second wait behind the popup that says it was too
/// late, none for each key of the same security key.
#[tokio::test]
async fn a_request_right_after_a_wait_ran_out_doesnt_wait_again() -> Result<()> {
    let timeout = Duration::from_millis(400);
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let signer = Signer::default()
        .without_security_keys()
        .with_plug_in_timeout(timeout);
    let agent =
        RunningAgent::start_with(&dir.path().join("agent.sock"), SkAgent::new(signer)).await?;
    let mut client = agent.client().await?;
    // Neither is bound: both wait for any security key, of which none is
    // plugged in.
    client.add_identity(add_sk(7, "first")?).await?;
    client.add_identity(add_sk(8, "second")?).await?;
    let sign = |seed: u8| SignRequest {
        credential: sk_key_data(seed).into(),
        data: b"session".to_vec(),
        flags: 0,
    };
    let first = Instant::now();
    ensure!(client.sign(sign(7)).await.is_err(), "signed without a key");
    ensure!(
        first.elapsed() >= timeout,
        "didn't wait: {:?}",
        first.elapsed()
    );
    let next = Instant::now();
    ensure!(client.sign(sign(8)).await.is_err(), "signed without a key");
    ensure!(
        next.elapsed() < Duration::from_millis(200),
        "waited again: {:?}",
        next.elapsed()
    );
    agent.stop().await
}

/// Two requests for one key at once: the second waits in line for the
/// first, and once the first's wait ran out it doesn't start its own.
#[tokio::test]
async fn a_request_in_line_behind_a_wait_that_ran_out_doesnt_wait_again() -> Result<()> {
    let timeout = Duration::from_millis(400);
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let signer = Signer::default()
        .without_security_keys()
        .with_plug_in_timeout(timeout);
    let agent =
        RunningAgent::start_with(&dir.path().join("agent.sock"), SkAgent::new(signer)).await?;
    agent
        .client()
        .await?
        .add_identity(add_sk(7, "one")?)
        .await?;
    let sign = || SignRequest {
        credential: sk_key_data(7).into(),
        data: b"session".to_vec(),
        flags: 0,
    };
    let (mut first, mut second) = (agent.client().await?, agent.client().await?);
    let started = Instant::now();
    let (one, two) = tokio::join!(
        async {
            let outcome = first.sign(sign()).await;
            (outcome.is_err(), started.elapsed())
        },
        async {
            // After the first took the key's turn.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let outcome = second.sign(sign()).await;
            (outcome.is_err(), started.elapsed())
        },
    );
    ensure!(one.0 && two.0, "signed without a key");
    ensure!(one.1 >= timeout, "the first didn't wait: {:?}", one.1);
    ensure!(
        two.1 < Duration::from_millis(600),
        "the second waited again: {:?}",
        two.1
    );
    agent.stop().await
}
