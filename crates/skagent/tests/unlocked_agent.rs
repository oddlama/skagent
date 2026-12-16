//! Unlocked derived keys in the signer and the agent: what may keep a seed,
//! and that whatever revokes ends every unlock, whatever else fails.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use anyhow::{Result, ensure};
use skagent::age::AgeIdentities;
use skagent::agent::SkAgent;
use skagent::derived::{
    DerivationId, DerivedKey, DerivedKeys, Descriptor, Ed25519Seed, Mode, Policy,
};
use skagent::device::DeviceIdentity;
use skagent::identities::IdentityStore;
use skagent::signer::{Signer, SigningTicket};
use skagent::touchless::Scope;
use skagent::unlocked::Signed;
use skagent_fido::SshCredential;
use skagent_secret::SecretBuffer;
use ssh_agent_lib::agent::Session as _;
use ssh_agent_lib::proto::RemoveIdentity;
use support::RunningAgent;

const LOGIN: Scope = Scope {
    logins: true,
    data: false,
    forwarded: false,
};

fn seed(byte: u8) -> Result<Ed25519Seed> {
    Ed25519Seed::from_device_output(&SecretBuffer::from_slice(&[byte; 32])?)
}

/// The derived key of `seed(byte)`, of `policy`, on one credential.
fn key(byte: u8, policy: Policy) -> Result<DerivedKey> {
    DerivedKey::new(
        (SshCredential::new(vec![9; 32])?, [8; 32]),
        Descriptor {
            mode: Mode::Portable,
            policy,
            id: DerivationId::from([byte; 16]),
        },
        seed(byte)?.public_key()?,
        None,
    )
}

/// A plug-in that is there: `/dev/null` stands in for the security key.
fn plugged_in() -> Result<DeviceIdentity> {
    DeviceIdentity::of("/dev/null")
}

/// The same node, as it was before a replug: another plug-in.
fn unplugged() -> DeviceIdentity {
    DeviceIdentity::new("/dev/null", 0, 0, (0, 0))
}

async fn signer() -> Signer {
    let signer = Signer::default().without_security_keys();
    signer.set_caching_available(true).await;
    signer
}

/// Unlocks `key(byte)`, as the request `ticket` would that the user
/// confirmed, on `device`.
async fn unlock(
    signer: &Signer,
    key: &DerivedKey,
    byte: u8,
    device: DeviceIdentity,
    ticket: &SigningTicket,
) -> Result<bool> {
    Ok(signer
        .keep_unlocked(key, (&seed(byte)?, device), (LOGIN, true), ticket)
        .await?
        .is_some())
}

async fn signs(signer: &Signer, key: &DerivedKey) -> Result<bool> {
    Ok(matches!(
        signer.sign_unlocked(key, LOGIN, b"data").await?,
        Signed::Signature(_)
    ))
}

#[tokio::test]
async fn whatever_evicts_pins_ends_every_unlock() -> Result<()> {
    let one = key(1, Policy::Unlocked)?;
    let two = key(2, Policy::UnlockedDetached)?;
    for eviction in 0..3 {
        let signer = signer().await;
        ensure!(unlock(&signer, &one, 1, plugged_in()?, &signer.ticket()).await?);
        ensure!(unlock(&signer, &two, 2, plugged_in()?, &signer.ticket()).await?);
        ensure!(signs(&signer, &one).await? && signs(&signer, &two).await?);
        match eviction {
            // skagent forget, a lock, sleep.
            0 => drop(signer.forget_all().await),
            // ssh-add -D.
            1 => drop(signer.remove_all(&[]).await),
            // Losing logind.
            _ => signer.set_caching_available(false).await,
        }
        ensure!(signer.unlocked_keys().await == 0, "eviction {eviction}");
        signer.set_caching_available(true).await;
        ensure!(!signs(&signer, &one).await? && !signs(&signer, &two).await?);
    }
    Ok(())
}

#[tokio::test]
async fn nothing_is_kept_without_consent_caching_or_its_security_key() -> Result<()> {
    let unlocked = key(1, Policy::Unlocked)?;
    let signer = signer().await;
    // The user didn't see that the touch unlocks the key.
    ensure!(
        signer
            .keep_unlocked(
                &unlocked,
                (&seed(1)?, plugged_in()?),
                (LOGIN, false),
                &signer.ticket()
            )
            .await?
            .is_none()
    );
    // A key of the touch policy is never held.
    let touch = key(1, Policy::Touch)?;
    ensure!(!unlock(&signer, &touch, 1, plugged_in()?, &signer.ticket()).await?);
    // Unplugged meanwhile.
    ensure!(!unlock(&signer, &unlocked, 1, unplugged(), &signer.ticket()).await?);
    // Authorized before an eviction: revoked.
    let before = signer.ticket();
    signer.forget_all().await;
    ensure!(
        unlock(&signer, &unlocked, 1, plugged_in()?, &before)
            .await
            .is_err()
    );
    // While PINs can't be cached.
    let pending = Signer::default().without_security_keys();
    ensure!(!unlock(&pending, &unlocked, 1, plugged_in()?, &pending.ticket()).await?);
    ensure!(signer.unlocked_keys().await == 0 && pending.unlocked_keys().await == 0);
    Ok(())
}

#[tokio::test]
async fn removing_a_key_ends_its_unlock_alone() -> Result<()> {
    let (one, two) = (key(1, Policy::Unlocked)?, key(2, Policy::Unlocked)?);
    ensure!(one.key() == two.key(), "one credential");
    let signer = signer().await;
    ensure!(unlock(&signer, &one, 1, plugged_in()?, &signer.ticket()).await?);
    ensure!(unlock(&signer, &two, 2, plugged_in()?, &signer.ticket()).await?);
    let limit = signer.derived_limit([&two]);
    signer.forget_derived(&one, limit).await;
    ensure!(!signs(&signer, &one).await? && signs(&signer, &two).await?);
    Ok(())
}

/// Revocation doesn't wait for `ssh.toml`: a removal that can't be written
/// down is refused, but what the keys held is gone all the same.
#[tokio::test]
async fn a_removal_that_cant_be_written_still_ends_the_unlocks() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let mut derived = DerivedKeys::remembered_in(file.clone());
    let (one, two) = (key(1, Policy::Unlocked)?, key(2, Policy::Unlocked)?);
    derived.add(one.clone())?;
    derived.add(two.clone())?;
    let agent = SkAgent::with_stores(
        signer().await,
        IdentityStore::default(),
        (AgeIdentities::default(), derived),
        None,
    );
    let running =
        RunningAgent::start_with(&directory.path().join("agent.sock"), agent.clone()).await?;
    // Serving starts with nothing cached, until logind is watched.
    let signer = agent.signer();
    signer.set_caching_available(true).await;
    ensure!(unlock(signer, &one, 1, plugged_in()?, &signer.ticket()).await?);
    ensure!(unlock(signer, &two, 2, plugged_in()?, &signer.ticket()).await?);
    // Changed under the agent: it writes nothing over it.
    let edited = format!("{}# edited\n", std::fs::read_to_string(&file)?);
    std::fs::write(&file, &edited)?;
    let mut client = running.client().await?;
    ensure!(
        client
            .remove_identity(RemoveIdentity {
                credential: one.key_data().into(),
            })
            .await
            .is_err(),
        "removed without writing it down"
    );
    ensure!(!signs(signer, &one).await?, "the removed key still signs");
    ensure!(signs(signer, &two).await?, "the other key's unlock ended");
    ensure!(client.remove_all_identities().await.is_err());
    ensure!(
        signer.unlocked_keys().await == 0,
        "a seed outlived ssh-add -D"
    );
    // Both keys are still known: the file says so.
    ensure!(client.request_identities().await?.len() == 2);
    ensure!(std::fs::read_to_string(&file)? == edited);
    running.stop().await
}
