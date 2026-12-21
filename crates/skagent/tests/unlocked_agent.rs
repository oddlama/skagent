//! Unlocked derived keys in the signer and the agent: what may keep a seed,
//! and that whatever revokes ends every unlock, whatever else fails.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use anyhow::{Result, bail, ensure};
use skagent::age::AgeIdentities;
use skagent::agent::SkAgent;
use skagent::config::Config;
use skagent::derived::descriptor::{DerivationId, Descriptor, Mode, Policy};
use skagent::derived::store::{DerivedKey, DerivedKeys};
use skagent::destination::SESSION_BIND_EXTENSION;
use skagent::identities::IdentityStore;
use skagent::signer::{Signer, SigningTicket};
use skagent_core::device::DeviceIdentity;
use skagent_core::seed::{DerivedSeed, KeyType};
use skagent_core::touchless::Scope;
use skagent_core::unlocked::Signed;
use skagent_fido::SshCredential;
use skagent_secret::SecretBuffer;
use ssh_agent_lib::agent::Session as _;
use ssh_agent_lib::proto::extension::SessionBind;
use ssh_agent_lib::proto::{Extension, PublicCredential, RemoveIdentity, SignRequest, Unparsed};
use ssh_agent_lib::ssh_encoding::Encode as _;
use ssh_agent_lib::ssh_key::Algorithm;
use ssh_agent_lib::ssh_key::public::KeyData;
use support::RunningAgent;

const LOGIN: Scope = Scope {
    logins: true,
    data: false,
    forwarded: false,
};

fn seed(byte: u8) -> Result<DerivedSeed> {
    DerivedSeed::from_device_output(KeyType::Ed25519, &SecretBuffer::from_slice(&[byte; 32])?)
}

/// The derived key of `seed(byte)`, of `policy`, on one credential.
fn key(byte: u8, policy: Policy) -> Result<DerivedKey> {
    DerivedKey::new(
        SshCredential::new(vec![9; 32])?,
        [8; 32],
        Descriptor {
            mode: Mode::Portable,
            key_type: KeyType::Ed25519,
            policy,
            id: DerivationId::from([byte; 16]),
        },
        seed(byte)?.public_key()?,
        None,
    )
}

/// A plug-in that is there: `/dev/null` stands in for the security key.
fn plugged_in() -> Result<DeviceIdentity> {
    skagent::device::identity_of("/dev/null")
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
        .keep_unlocked(key, &seed(byte)?, device, LOGIN, true, ticket)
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
                &seed(1)?,
                plugged_in()?,
                LOGIN,
                false,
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
        IdentityStore::in_memory(),
        AgeIdentities::in_memory(),
        derived,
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

/// Unlocking ahead of the first use is refused before a security key is
/// asked anything, wherever it can't be done as the user would agree to it.
#[tokio::test]
async fn an_unlock_is_refused_where_it_cant_be_shown_or_kept() -> Result<()> {
    use skagent::prompt::{Askpass, PinPrompt};
    use skagent_core::pin_cache::CachePolicy;

    let unlocking = key(1, Policy::Unlocked)?;
    let askpass = || PinPrompt::Askpass(Askpass::new("/nonexistent/askpass".into()));
    let with_prompt =
        || Signer::new(Some(askpass()), CachePolicy::default()).without_security_keys();
    let refused = |result: Result<_>| -> Result<String> {
        match result {
            Ok(_) => anyhow::bail!("unlocked"),
            Err(error) => Ok(format!("{error:#}")),
        }
    };

    let signer = with_prompt();
    signer.set_caching_available(true).await;
    let why = refused(
        signer
            .unlock_derived(&key(1, Policy::Touch)?, signer.ticket(), true, None)
            .await,
    )?;
    ensure!(why.contains("of the policy touch"), "{why}");
    let why = refused(
        signer
            .unlock_derived(&unlocking, signer.ticket(), false, None)
            .await,
    )?;
    ensure!(why.contains("doesn't keep the derived keys' file"), "{why}");

    // No prompt that could say it.
    let silent = Signer::default().without_security_keys();
    silent.set_caching_available(true).await;
    let why = refused(
        silent
            .unlock_derived(&unlocking, silent.ticket(), true, None)
            .await,
    )?;
    ensure!(why.contains("takes a prompt"), "{why}");

    // The popup says what an unlock grants (design v7.2): it isn't refused,
    // it gets as far as starting the popup.
    let popup = with_prompt().with_popup(std::sync::Arc::new(skagent::popup::Popup::new(
        "/nonexistent/popup".into(),
        skagent_popup::style::Style::default(),
    )));
    popup.set_caching_available(true).await;
    let why = refused(
        popup
            .unlock_derived(&unlocking, popup.ticket(), true, None)
            .await,
    )?;
    ensure!(why.contains("starting the popup"), "{why}");

    // PINs can't be cached: nothing can be kept.
    let pending = with_prompt();
    let why = refused(
        pending
            .unlock_derived(&unlocking, pending.ticket(), true, None)
            .await,
    )?;
    ensure!(why.contains("can't be cached"), "{why}");

    // Unlocked already: nothing is asked, and it says until when.
    ensure!(unlock(&signer, &unlocking, 1, plugged_in()?, &signer.ticket()).await?);
    let (ends, unlocked) = signer
        .unlock_derived(&unlocking, signer.ticket(), true, None)
        .await?;
    ensure!(unlocked.is_none() && ends > std::time::Instant::now());
    Ok(())
}

/// Its watcher ends an unlock when its time is up, not at the next sweep:
/// a key unlocked for a second signs nothing after it, though nothing
/// asked in between.
#[tokio::test]
async fn an_unlock_ends_at_its_time_without_a_sweep() -> Result<()> {
    use skagent_core::pin_cache::CachePolicy;
    use std::time::Duration;

    let signer = std::sync::Arc::new(
        Signer::new(
            None,
            CachePolicy {
                lifetime: Duration::from_secs(1),
                idle_timeout: None,
            },
        )
        .without_security_keys(),
    );
    signer.set_caching_available(true).await;
    let unlocking = key(1, Policy::Unlocked)?;
    let unlocked = signer
        .keep_unlocked(
            &unlocking,
            &seed(1)?,
            plugged_in()?,
            LOGIN,
            true,
            &signer.ticket(),
        )
        .await?
        .ok_or_else(|| anyhow::anyhow!("not unlocked"))?;
    let watching = {
        let signer = std::sync::Arc::clone(&signer);
        let key = unlocking.clone();
        tokio::spawn(async move { signer.watch_unlock(unlocked, key).await })
    };
    ensure!(signer.unlocked_keys().await == 1);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    ensure!(signer.unlocked_keys().await == 0, "held past its time");
    // The watcher is done with it.
    tokio::time::timeout(Duration::from_secs(1), watching).await??;
    Ok(())
}

/// A host key of `seed`, and what ssh-agent's `session-bind` says for the
/// session `id` with it.
fn bound_to(seed: u8, id: &[u8]) -> Result<(KeyData, Extension)> {
    bound(seed, id, false)
}

/// [`bound_to`], for a hop that forwards the agent (`forwarding`).
fn bound(seed: u8, id: &[u8], forwarding: bool) -> Result<(KeyData, Extension)> {
    use signature::Signer as _;
    let keypair = ssh_agent_lib::ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]);
    let host_key = KeyData::Ed25519(keypair.public);
    let mut details = Vec::new();
    SessionBind {
        host_key: host_key.clone(),
        session_id: id.to_vec(),
        signature: keypair.try_sign(id)?,
        is_forwarding: forwarding,
    }
    .encode(&mut details)?;
    Ok((
        host_key,
        Extension {
            name: SESSION_BIND_EXTENSION.to_owned(),
            details: Unparsed::from(details),
        },
    ))
}

/// [`bound_to`], with OpenSSH 10's post-quantum host key of `seed`.
fn bound_post_quantum(seed: u8, id: &[u8]) -> Result<(KeyData, Extension)> {
    use signature::Signer as _;
    let keypair = ssh_agent_lib::ssh_key::private::MlDsa44Ed25519Keypair::from_seed(&[seed; 64])?;
    let host_key = KeyData::MlDsa44Ed25519(keypair.public.clone());
    let mut details = Vec::new();
    SessionBind {
        host_key: host_key.clone(),
        session_id: id.to_vec(),
        signature: keypair.try_sign(id)?,
        is_forwarding: false,
    }
    .encode(&mut details)?;
    Ok((
        host_key,
        Extension {
            name: SESSION_BIND_EXTENSION.to_owned(),
            details: Unparsed::from(details),
        },
    ))
}

/// What ssh asks to sign to log in as alice with `key` in the session `id`
/// with `host_key`.
fn login(id: &[u8], key: &KeyData, host_key: &KeyData) -> Result<SignRequest> {
    let mut data = Vec::new();
    id.to_vec().encode(&mut data)?;
    50_u8.encode(&mut data)?;
    "alice".encode(&mut data)?;
    "ssh-connection".encode(&mut data)?;
    "publickey-hostbound-v00@openssh.com".encode(&mut data)?;
    1_u8.encode(&mut data)?;
    key.algorithm().as_str().encode(&mut data)?;
    key.encode_prefixed(&mut data)?;
    host_key.encode_prefixed(&mut data)?;
    Ok(SignRequest {
        credential: key.clone().into(),
        data,
        flags: 0,
    })
}

/// A derived key keeps to the destinations its configuration names: it is
/// listed, signs and is removed only where they allow, with the host keys
/// of the `known_hosts` files the agent is told, and nowhere before it is
/// told. A key without destinations goes anywhere. The constrained key is
/// unlocked, so nothing but its destinations keeps it from signing.
#[tokio::test]
async fn a_derived_key_keeps_to_the_destinations_its_configuration_names() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let constrained = key(1, Policy::Unlocked)?;
    let anywhere = key(2, Policy::Touch)?;
    let config = Config::parse(&format!(
        "[keys.\"{}\"]\nderived = \"{}\"\ndestinations = [\"jump\"]\n",
        constrained.fingerprint(),
        constrained.line()?
    ))?;
    let mut derived = DerivedKeys::in_memory_for_tests();
    derived.add(constrained.clone())?;
    derived.add(anywhere.clone())?;
    let agent = SkAgent::with_stores(
        Signer::default()
            .without_security_keys()
            .with_config(std::sync::Arc::new(config)),
        IdentityStore::in_memory(),
        AgeIdentities::in_memory(),
        derived,
        None,
    );
    let running = RunningAgent::start_with(&dir.path().join("agent.sock"), agent.clone()).await?;
    // Serving starts with caching pending, which evicts.
    agent.signer().set_caching_available(true).await;
    let signer = agent.signer();
    ensure!(unlock(signer, &constrained, 1, plugged_in()?, &signer.ticket()).await?);
    let listed = |keys: Vec<ssh_agent_lib::proto::Identity>| -> Vec<PublicCredential> {
        keys.into_iter()
            .map(|identity| identity.credential)
            .collect()
    };
    let only_anywhere = [PublicCredential::Key(anywhere.key_data())];

    // This machine, unbound: both, and the constrained one signs.
    let mut local = running.client().await?;
    ensure!(listed(local.request_identities().await?).len() == 2);
    let (jump_key, on_jump) = bound_to(1, b"s1")?;

    // Before the agent is told its known_hosts files: no host key for
    // jump, so not even there.
    let mut early = running.client().await?;
    early.extension(on_jump.clone()).await?;
    ensure!(listed(early.request_identities().await?) == only_anywhere);
    ensure!(
        early
            .sign(login(b"s1", &constrained.key_data(), &jump_key)?)
            .await
            .is_err(),
        "signed before its destination had a host key"
    );

    // Told: jump is jump.
    let known_hosts = dir.path().join("known_hosts");
    std::fs::write(
        &known_hosts,
        format!(
            "jump {}\n",
            ssh_agent_lib::ssh_key::PublicKey::from(jump_key.clone()).to_openssh()?
        ),
    )?;
    agent.name_hosts_from(vec![known_hosts]).await;
    let mut jump = running.client().await?;
    jump.extension(on_jump).await?;
    ensure!(listed(jump.request_identities().await?).len() == 2);
    jump.sign(login(b"s1", &constrained.key_data(), &jump_key)?)
        .await?;

    // Elsewhere: only the key without destinations.
    let (elsewhere_key, on_elsewhere) = bound_to(2, b"s2")?;
    let mut elsewhere = running.client().await?;
    elsewhere.extension(on_elsewhere).await?;
    ensure!(listed(elsewhere.request_identities().await?) == only_anywhere);
    ensure!(
        elsewhere
            .sign(login(b"s2", &constrained.key_data(), &elsewhere_key)?)
            .await
            .is_err(),
        "signed for a host its destinations don't name"
    );
    ensure!(
        elsewhere
            .remove_identity(RemoveIdentity {
                credential: PublicCredential::Key(constrained.key_data()),
            })
            .await
            .is_err(),
        "removed a key it can't see"
    );
    ensure!(listed(local.request_identities().await?).len() == 2);
    running.stop().await
}

/// An unlock is kept only where its credential's PIN would be: under the
/// strictest policy of the keys on it, as a batch is. A sibling whose
/// policy keeps no PIN keeps the key from being unlocked, though its own
/// policy would keep one.
#[tokio::test]
async fn an_unlock_is_kept_only_where_its_credentials_pin_would_be() -> Result<()> {
    use skagent_core::pin_cache::{KeyPinPolicy, KeySelector};
    let unlocking = key(1, Policy::Unlocked)?;
    let sibling = key(2, Policy::Touch)?;
    let mut derived = DerivedKeys::in_memory_for_tests();
    derived.add(unlocking.clone())?;
    derived.add(sibling.clone())?;
    let no_pin = KeyPinPolicy {
        selector: KeySelector::Fingerprint(sibling.fingerprint()),
        lifetime: Some(std::time::Duration::ZERO),
        idle: None,
    };
    for (rules, kept) in [(Vec::new(), true), (vec![no_pin], false)] {
        let signer = Signer::default()
            .without_security_keys()
            .with_pin_policies(rules)
            .with_derived(&derived);
        signer.set_caching_available(true).await;
        ensure!(
            unlock(&signer, &unlocking, 1, plugged_in()?, &signer.ticket()).await? == kept,
            "kept: {kept}"
        );
        ensure!(signer.unlocked_keys().await == usize::from(kept));
    }
    Ok(())
}

/// A key that keeps no PIN joining the credential of an unlocked key ends
/// that unlock as the credential's new limit is set, and the held seed signs
/// nothing more: what lives with a PIN goes where the PIN can't be cached,
/// whatever kept it before.
#[tokio::test]
async fn an_unlock_ends_when_a_key_that_keeps_no_pin_joins_its_credential() -> Result<()> {
    use skagent_core::pin_cache::{KeyPinPolicy, KeySelector};
    let unlocking = key(1, Policy::Unlocked)?;
    let joining = key(2, Policy::Touch)?;
    let mut derived = DerivedKeys::in_memory_for_tests();
    derived.add(unlocking.clone())?;
    let no_pin = KeyPinPolicy {
        selector: KeySelector::Fingerprint(joining.fingerprint()),
        lifetime: Some(std::time::Duration::ZERO),
        idle: None,
    };
    let signer = Signer::default()
        .without_security_keys()
        .with_pin_policies(vec![no_pin])
        .with_derived(&derived);
    signer.set_caching_available(true).await;
    ensure!(unlock(&signer, &unlocking, 1, plugged_in()?, &signer.ticket()).await?);
    ensure!(signs(&signer, &unlocking).await?);
    // It joins: the credential's PIN is kept under the strictest rule of
    // both keys, which keeps none.
    let limit = signer
        .policy_for_derived(&joining)
        .stricter(signer.policy_for_derived(&unlocking));
    signer.limit_derived(&unlocking.key(), Some(limit)).await;
    ensure!(
        signer.unlocked_keys().await == 0,
        "the unlock outlived its credential's PIN"
    );
    ensure!(!signs(&signer, &unlocking).await?);
    ensure!(!unlock(&signer, &unlocking, 1, plugged_in()?, &signer.ticket()).await?);
    Ok(())
}

/// Where the credential keeps no PIN, no prompt offers an unlock: `skagent
/// ssh unlock` says why before anything is asked of a security key.
#[tokio::test]
async fn no_unlock_is_offered_where_its_credential_keeps_no_pin() -> Result<()> {
    use skagent::prompt::{Askpass, PinPrompt};
    use skagent_core::pin_cache::{CachePolicy, KeyPinPolicy, KeySelector};
    let unlocking = key(1, Policy::Unlocked)?;
    let sibling = key(2, Policy::Touch)?;
    let mut derived = DerivedKeys::in_memory_for_tests();
    derived.add(unlocking.clone())?;
    derived.add(sibling.clone())?;
    let no_pin = KeyPinPolicy {
        selector: KeySelector::Fingerprint(sibling.fingerprint()),
        lifetime: Some(std::time::Duration::ZERO),
        idle: None,
    };
    let signer = Signer::new(
        Some(PinPrompt::Askpass(Askpass::new(
            "/nonexistent/askpass".into(),
        ))),
        CachePolicy::default(),
    )
    .without_security_keys()
    .with_pin_policies(vec![no_pin])
    .with_derived(&derived);
    signer.set_caching_available(true).await;
    let refused = signer
        .unlock_derived(&unlocking, signer.ticket(), true, None)
        .await
        .err()
        .map(|error| format!("{error:#}"))
        .unwrap_or_default();
    ensure!(
        refused.contains("the --pin-policy of a key on its credential keeps none"),
        "{refused}"
    );
    Ok(())
}

/// An unlocked key is listed first where its unlock would sign a login:
/// from this machine, not through a forwarded agent its unlock doesn't
/// cover. There ssh would try it first only to be warned and touched for.
#[tokio::test]
async fn an_unlocked_key_is_listed_first_only_where_its_unlock_signs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let touched = key(2, Policy::Touch)?;
    let unlocking = key(1, Policy::Unlocked)?;
    let mut derived = DerivedKeys::in_memory_for_tests();
    derived.add(touched.clone())?;
    derived.add(unlocking.clone())?;
    let agent = SkAgent::with_stores(
        Signer::default().without_security_keys(),
        IdentityStore::in_memory(),
        AgeIdentities::in_memory(),
        derived,
        None,
    );
    let running = RunningAgent::start_with(&dir.path().join("agent.sock"), agent.clone()).await?;
    agent.signer().set_caching_available(true).await;
    let signer = agent.signer();
    ensure!(unlock(signer, &unlocking, 1, plugged_in()?, &signer.ticket()).await?);
    let order = |keys: Vec<ssh_agent_lib::proto::Identity>| -> Vec<PublicCredential> {
        keys.into_iter()
            .map(|identity| identity.credential)
            .collect()
    };
    let unlocked_first = [
        PublicCredential::Key(unlocking.key_data()),
        PublicCredential::Key(touched.key_data()),
    ];
    let mut local = running.client().await?;
    ensure!(order(local.request_identities().await?) == unlocked_first);
    let (_, forwarding) = bound(1, b"s1", true)?;
    let mut forwarded = running.client().await?;
    forwarded.extension(forwarding).await?;
    let listed = order(forwarded.request_identities().await?);
    ensure!(
        listed
            == [
                PublicCredential::Key(touched.key_data()),
                PublicCredential::Key(unlocking.key_data())
            ],
        "{listed:?}"
    );
    running.stop().await
}

/// A derived composite key, unlocked for logins.
async fn post_quantum_agent(
    socket: &std::path::Path,
    key_type: KeyType,
) -> Result<(RunningAgent, DerivedKey)> {
    let seed = DerivedSeed::from_device_output(key_type, &SecretBuffer::from_slice(&[7; 32])?)?;
    let post_quantum = DerivedKey::new(
        SshCredential::new(vec![9; 32])?,
        [8; 32],
        Descriptor {
            mode: Mode::Portable,
            key_type,
            policy: Policy::Unlocked,
            id: DerivationId::from([7; 16]),
        },
        seed.public_key()?,
        Some("post-quantum".to_owned()),
    )?;
    let mut derived = DerivedKeys::in_memory_for_tests();
    derived.add(post_quantum.clone())?;
    let agent = SkAgent::with_stores(
        Signer::default().without_security_keys(),
        IdentityStore::in_memory(),
        AgeIdentities::in_memory(),
        derived,
        None,
    );
    let running = RunningAgent::start_with(socket, agent.clone()).await?;
    agent.signer().set_caching_available(true).await;
    let signer = agent.signer();
    ensure!(
        signer
            .keep_unlocked(
                &post_quantum,
                &seed,
                plugged_in()?,
                LOGIN,
                true,
                &signer.ticket()
            )
            .await?
            .is_some()
    );
    Ok((running, post_quantum))
}

/// Both composite keys through the protocol: listed as such, with
/// its descriptor, and once unlocked it signs a login into a session bound
/// to a post-quantum host key, hedged, verifiable with its public key.
#[tokio::test]
async fn a_post_quantum_key_signs_logins_through_the_protocol() -> Result<()> {
    for kind in [KeyType::MlDsa44Ed25519, KeyType::MlDsa87P384] {
        composite_login(kind).await?;
    }
    Ok(())
}

async fn composite_login(kind: KeyType) -> Result<()> {
    use signature::Verifier as _;
    let dir = tempfile::tempdir()?;
    let (running, post_quantum) = post_quantum_agent(&dir.path().join("agent.sock"), kind).await?;
    let mut client = running.client().await?;
    let identities = client.request_identities().await?;
    let [identity] = identities.as_slice() else {
        bail!("{} keys listed", identities.len());
    };
    ensure!(identity.credential == PublicCredential::Key(post_quantum.key_data()));
    ensure!(
        identity.comment == post_quantum.comment()
            && identity
                .comment
                .starts_with(&format!("skagent:v1:portable:unlocked:{kind}:")),
        "{}",
        identity.comment
    );

    let (host_key, on_host) = bound_post_quantum(3, b"s1")?;
    client.extension(on_host).await?;
    let request = login(b"s1", &post_quantum.key_data(), &host_key)?;
    let signature = client.sign(request.clone()).await?;
    ensure!(signature.algorithm() == Algorithm::new(kind.ssh_name())?);
    ensure!(
        post_quantum
            .key_data()
            .verify(&request.data, &signature)
            .is_ok()
    );
    let again = client.sign(request.clone()).await?;
    ensure!(again != signature, "signed without randomness");
    ensure!(
        post_quantum
            .key_data()
            .verify(&request.data, &again)
            .is_ok()
    );
    running.stop().await
}

/// A `SIGN_REQUEST` (13) on a raw connection for the key blob `blob`, of a
/// login with `key` into the session `id` with `host_key`.
fn raw_sign_request(
    blob: &[u8],
    (id, key, host_key): (&[u8], &KeyData, &KeyData),
) -> Result<Vec<u8>> {
    let mut payload = vec![13_u8];
    blob.to_vec().encode(&mut payload)?;
    login(id, key, host_key)?.data.encode(&mut payload)?;
    0_u32.encode(&mut payload)?;
    let mut message = u32::try_from(payload.len())?.to_be_bytes().to_vec();
    message.extend(payload);
    Ok(message)
}

/// What the agent answers on `raw`: a message's body, or nothing if it
/// hung up.
async fn raw_answer(raw: &mut tokio::net::UnixStream) -> Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt as _;
    let read = async {
        let mut length = [0_u8; 4];
        if raw.read_exact(&mut length).await.is_err() {
            return Ok(None);
        }
        let mut body = vec![0_u8; usize::try_from(u32::from_be_bytes(length))?];
        raw.read_exact(&mut body).await?;
        Ok::<_, anyhow::Error>(Some(body))
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), read).await?
}

/// A raw connection to `socket`, bound to the session `id` with the
/// post-quantum host key of seed 3: that host key.
async fn raw_bound(
    socket: &std::path::Path,
    id: &[u8],
) -> Result<(tokio::net::UnixStream, KeyData)> {
    use tokio::io::AsyncWriteExt as _;
    let mut raw = tokio::net::UnixStream::connect(socket).await?;
    let (host_key, on_host) = bound_post_quantum(3, id)?;
    let mut bind = vec![27_u8];
    SESSION_BIND_EXTENSION.encode(&mut bind)?;
    bind.extend(on_host.details.as_ref());
    let mut message = u32::try_from(bind.len())?.to_be_bytes().to_vec();
    message.extend(bind);
    raw.write_all(&message).await?;
    ensure!(
        raw_answer(&mut raw).await? == Some(vec![6]),
        "the bind wasn't taken"
    );
    Ok((raw, host_key))
}

/// Malformed encodings of a post-quantum key sign nothing: its blob a byte
/// short, or under another type's name, where the well-formed request on
/// the same kind of connection signs. The agent answers `FAILURE` or hangs
/// up, and serves the next connection. A byte after the key in its string
/// ssh-agent-lib drops, for every type (AGENTS.md, known ssh-agent-lib
/// behavior): that request signs what the well-formed one does, with the
/// same key, and this says when that changes.
#[tokio::test]
async fn malformed_post_quantum_keys_on_the_wire_sign_nothing() -> Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("agent.sock");
    let (running, post_quantum) = post_quantum_agent(&socket, KeyType::MlDsa44Ed25519).await?;
    let key = post_quantum.key_data();
    let mut blob = Vec::new();
    key.encode(&mut blob)?;
    let short = blob
        .get(..blob.len().saturating_sub(1))
        .unwrap_or_default()
        .to_vec();
    let long = [blob.as_slice(), &[0]].concat();
    let mut renamed = Vec::new();
    "ssh-ed25519".encode(&mut renamed)?;
    renamed.extend(blob.get(4 + 19..).unwrap_or_default());
    for (what, malformed) in [("a byte short", short), ("renamed", renamed)] {
        let (mut raw, host_key) = raw_bound(&socket, what.as_bytes()).await?;
        raw.write_all(&raw_sign_request(
            &malformed,
            (what.as_bytes(), &key, &host_key),
        )?)
        .await?;
        let answer = raw_answer(&mut raw).await?;
        ensure!(
            answer.as_deref().is_none_or(|body| body == [5]),
            "{what}: answered {:?}",
            answer.as_deref().and_then(|body| body.first())
        );
    }
    // The same request, well formed, signs (SIGN_RESPONSE, 14); so does
    // the one with a byte after the key.
    for (what, request) in [("well formed", blob), ("a byte long", long)] {
        let (mut raw, host_key) = raw_bound(&socket, what.as_bytes()).await?;
        raw.write_all(&raw_sign_request(
            &request,
            (what.as_bytes(), &key, &host_key),
        )?)
        .await?;
        let answer = raw_answer(&mut raw).await?;
        ensure!(
            answer.as_deref().and_then(|body| body.first()) == Some(&14),
            "{what}: {:?}",
            answer.as_deref().and_then(|body| body.first())
        );
    }
    running.stop().await
}
