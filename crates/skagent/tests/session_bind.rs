//! Session binding and destination constraints over the real protocol.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use anyhow::{Context as _, Result, ensure};
use signature::Signer as _;
const FORGET_PINS_EXTENSION: &str = "forget-pins@skagent";
const LOAD_KEYS_EXTENSION: &str = "load-resident-keys@skagent";
const KEY_AT_HAND_EXTENSION: &str = "key-at-hand@skagent";
use skagent::at_hand::KeyAtHandRequest;
use skagent::destination::{RESTRICT_DESTINATION_CONSTRAINT, SESSION_BIND_EXTENSION};
use ssh_agent_lib::agent::Session as _;
use ssh_agent_lib::client::Client;
use ssh_agent_lib::proto::extension::{
    DestinationConstraint, HostTuple, KeySpec, QueryResponse, RestrictDestination, SessionBind,
};
use ssh_agent_lib::proto::{
    AddIdentityConstrained, Extension, KeyConstraint, RemoveIdentity, Unparsed,
};
use ssh_agent_lib::ssh_encoding::Encode as _;
use ssh_agent_lib::ssh_key::private::Ed25519Keypair;
use ssh_agent_lib::ssh_key::public::KeyData;
use support::{RunningAgent, add_sk, sk_key_data};
use tokio::net::UnixStream;

fn host_key(seed: u8) -> (Ed25519Keypair, KeyData) {
    let keypair = Ed25519Keypair::from_seed(&[seed; 32]);
    let key = KeyData::Ed25519(keypair.public);
    (keypair, key)
}

fn bind_request(seed: u8, session_id: &[u8], forwarding: bool) -> Result<Extension> {
    let (keypair, key) = host_key(seed);
    let bind = SessionBind {
        host_key: key,
        session_id: session_id.to_vec(),
        signature: keypair.try_sign(session_id)?,
        is_forwarding: forwarding,
    };
    let mut details = Vec::new();
    bind.encode(&mut details).context("encoding session-bind")?;
    Ok(Extension {
        name: SESSION_BIND_EXTENSION.to_owned(),
        details: Unparsed::from(details),
    })
}

/// `ssh-add -h jump`, where jump has the host key of `seed`.
fn only_to(seed: u8) -> Result<KeyConstraint> {
    let (_, key) = host_key(seed);
    let constraint = RestrictDestination {
        constraints: vec![DestinationConstraint {
            from: HostTuple {
                username: String::new(),
                hostname: String::new(),
                keys: Vec::new(),
            },
            to: HostTuple {
                username: String::new(),
                hostname: "jump".to_owned(),
                keys: vec![KeySpec {
                    keyblob: key,
                    is_ca: false,
                }],
            },
        }],
    };
    let mut details = Vec::new();
    constraint
        .encode(&mut details)
        .context("encoding the constraint")?;
    Ok(KeyConstraint::Extension(Extension {
        name: RESTRICT_DESTINATION_CONSTRAINT.to_owned(),
        details: Unparsed::from(details),
    }))
}

async fn listed(client: &mut Client<UnixStream>) -> Result<usize> {
    Ok(client.request_identities().await.context("listing")?.len())
}

#[tokio::test]
async fn bindings_are_verified_and_query_lists_the_extensions() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let agent = RunningAgent::start(&dir.path().join("agent.sock")).await?;
    let mut client = agent.client().await?;

    ensure!(
        client
            .extension(bind_request(1, b"session", false)?)
            .await?
            .is_none()
    );
    let mut other = agent.client().await?;
    other.extension(bind_request(1, b"s", true)?).await?;
    ensure!(
        other.extension(bind_request(2, b"s", true)?).await.is_err(),
        "a session ID bound to two host keys"
    );

    let reply = client
        .extension(Extension {
            name: "query".to_owned(),
            details: Unparsed::from(Vec::new()),
        })
        .await?
        .context("query answered nothing")?;
    let supported = reply.details.parse::<QueryResponse>()?.extensions;
    for name in ["query", SESSION_BIND_EXTENSION] {
        ensure!(
            supported.iter().any(|extension| extension == name),
            "{name} missing: {supported:?}"
        );
    }
    agent.stop().await
}

#[tokio::test]
async fn constrained_keys_exist_only_where_their_destinations_allow() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let agent = RunningAgent::start(&dir.path().join("agent.sock")).await?;
    let mut local = agent.client().await?;
    local
        .add_identity_constrained(AddIdentityConstrained {
            identity: add_sk(5, "jump only")?,
            constraints: vec![only_to(1)?],
        })
        .await?;
    local.add_identity(add_sk(6, "anywhere")?).await?;
    ensure!(
        listed(&mut local).await? == 2,
        "a local connection sees every key"
    );

    // A connection bound to jump sees both.
    let mut on_jump = agent.client().await?;
    on_jump.extension(bind_request(1, b"s1", false)?).await?;
    ensure!(listed(&mut on_jump).await? == 2);

    // One bound to another host only sees the unconstrained key, and can
    // neither remove nor replace the constrained one.
    let mut elsewhere = agent.client().await?;
    elsewhere.extension(bind_request(2, b"s2", false)?).await?;
    ensure!(listed(&mut elsewhere).await? == 1);
    let removed = elsewhere
        .remove_identity(RemoveIdentity {
            credential: ssh_agent_lib::proto::PublicCredential::Key(sk_key_data(5)),
        })
        .await;
    ensure!(removed.is_err(), "removed a key it can't see");
    let replaced = elsewhere
        .add_identity(add_sk(5, "unconstrained now")?)
        .await;
    ensure!(
        replaced.is_err(),
        "dropped the constraints of a key it can't see"
    );

    // A failed bind hides constrained keys for good.
    let mut failed = agent.client().await?;
    let mut garbage = bind_request(1, b"s3", false)?;
    garbage.details = Unparsed::from(vec![1, 2, 3]);
    ensure!(failed.extension(garbage).await.is_err());
    ensure!(listed(&mut failed).await? == 1);

    ensure!(
        listed(&mut local).await? == 2,
        "the refused changes changed something"
    );
    local
        .remove_identity(RemoveIdentity {
            credential: ssh_agent_lib::proto::PublicCredential::Key(sk_key_data(5)),
        })
        .await?;
    agent.stop().await
}

/// `skagent forget` and `skagent load` act on this machine's agent only:
/// through a forwarded agent, another machine could time PIN prompts.
#[tokio::test]
async fn forget_and_load_are_refused_through_ssh_connections() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let agent = RunningAgent::start(&dir.path().join("agent.sock")).await?;
    let request = |name: &str| Extension {
        name: name.to_owned(),
        details: Unparsed::from(Vec::new()),
    };

    let mut forwarded = agent.client().await?;
    forwarded
        .extension(bind_request(1, b"session", true)?)
        .await?;
    for name in [FORGET_PINS_EXTENSION, LOAD_KEYS_EXTENSION] {
        ensure!(
            forwarded.extension(request(name)).await.is_err(),
            "{name} was accepted through a forwarded agent"
        );
    }
    // A failed bind counts as remote too.
    let mut failed_bind = agent.client().await?;
    let mut garbled = bind_request(1, b"session", true)?;
    garbled.details = Unparsed::from(vec![0; 8]);
    ensure!(failed_bind.extension(garbled).await.is_err());
    ensure!(
        failed_bind
            .extension(request(FORGET_PINS_EXTENSION))
            .await
            .is_err()
    );

    // Even locally, these are control operations only.
    let mut local = agent.client().await?;
    ensure!(
        local
            .extension(request(FORGET_PINS_EXTENSION))
            .await
            .is_err()
    );
    agent.stop().await
}

/// Which key is at hand is answered on request from this machine only:
/// through a forwarded agent, another machine could make a prompt to plug
/// in a security key appear here. Locally the same request is taken on:
/// with no security key anywhere, the agent waits for one.
#[tokio::test]
async fn the_key_at_hand_is_refused_through_ssh_connections() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let signer = skagent::signer::Signer::default()
        .without_security_keys()
        .with_plug_in_timeout(std::time::Duration::from_secs(10));
    let agent = RunningAgent::start_with(
        &dir.path().join("agent.sock"),
        skagent::agent::SkAgent::in_memory_for_tests(signer),
    )
    .await?;
    let mut local = agent.client().await?;
    local.add_identity(add_sk(7, "signing")?).await?;
    let request = || -> Result<Extension> {
        Ok(Extension {
            name: KEY_AT_HAND_EXTENSION.to_owned(),
            details: Unparsed::from(
                KeyAtHandRequest {
                    keys: vec![
                        sk_key_data(7)
                            .fingerprint(ssh_key::HashAlg::Sha256)
                            .to_string(),
                    ],
                }
                .encode()?,
            ),
        })
    };

    let mut forwarded = agent.client().await?;
    forwarded
        .extension(bind_request(1, b"session", true)?)
        .await?;
    let refused = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        forwarded.extension(request()?),
    )
    .await
    .context("a forwarded request waited instead of being refused")?;
    ensure!(refused.is_err(), "answered through a forwarded agent");

    let mut waiting = agent.client().await?;
    let taken = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        waiting.extension(request()?),
    )
    .await;
    ensure!(
        taken.is_ok_and(|value| value.is_err()),
        "the local SSH socket answered a control operation"
    );
    drop(waiting);
    agent.stop().await
}
