//! Shared helpers for the integration tests. Every test file is its own
//! crate and uses only part of this module.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use skagent::agent::SkAgent;
use skagent::serve::{Listening, serve_until};
use skagent::signer::Signer;
use ssh_agent_lib::client::Client;
use ssh_agent_lib::proto::{AddIdentity, PrivateCredential};
use ssh_agent_lib::ssh_key::private::{
    Ed25519Keypair, Ed25519PrivateKey, KeypairData, SkEd25519 as SkEd25519Keypair,
};
use ssh_agent_lib::ssh_key::public::{Ed25519PublicKey, KeyData, SkEd25519};
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Upper bound for the agent to start and to stop.
pub const TIMEOUT: Duration = Duration::from_secs(5);

/// OpenSSH sk flags: user presence required (0x01) | user verification required (0x04).
pub const SK_FLAGS_UP_UV: u8 = 0x05;

/// An agent served from a background task, stopped explicitly.
pub struct RunningAgent {
    socket: PathBuf,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<Result<()>>,
}

/// An agent with the default settings that finds no security key: a test
/// never reaches one plugged into the machine running it.
#[must_use]
pub fn agent() -> SkAgent {
    SkAgent::in_memory_for_tests(Signer::default().without_security_keys())
}

impl RunningAgent {
    pub async fn start(socket: &Path) -> Result<Self> {
        Self::start_with(socket, agent()).await
    }

    /// `agent`, served at `socket`. Without watching logind: a test says
    /// itself whether PINs may be cached, and the machine's logind (or its
    /// absence) would end what it keeps whenever it answers.
    pub async fn start_with(socket: &Path, agent: SkAgent) -> Result<Self> {
        agent.without_logind();
        let (shutdown, shutdown_received) = oneshot::channel::<()>();
        let path = socket.to_owned();
        let task = tokio::spawn(async move {
            serve_until(Listening::Bind(path), agent, async move {
                shutdown_received
                    .await
                    .context("shutdown sender dropped before signalling")
            })
            .await
        });
        tokio::time::timeout(TIMEOUT, async {
            while !socket.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .with_context(|| format!("agent socket {} did not appear", socket.display()))?;
        Ok(Self {
            socket: socket.to_owned(),
            shutdown,
            task,
        })
    }

    pub async fn client(&self) -> Result<Client<UnixStream>> {
        let stream = UnixStream::connect(&self.socket)
            .await
            .with_context(|| format!("connecting to {}", self.socket.display()))?;
        Ok(Client::new(stream))
    }

    pub async fn stop(self) -> Result<()> {
        self.shutdown
            .send(())
            .map_err(|()| anyhow!("agent task ended before shutdown"))?;
        tokio::time::timeout(TIMEOUT, self.task)
            .await
            .context("agent did not stop in time")?
            .context("agent task panicked or was cancelled")?
    }
}

/// Public half of a fake sk key. `seed` makes keys distinct.
pub fn sk_public(seed: u8) -> SkEd25519 {
    SkEd25519::new(Ed25519PublicKey([seed; 32]), "ssh:example")
}

/// Wire form of [`sk_public`].
pub fn sk_key_data(seed: u8) -> KeyData {
    KeyData::SkEd25519(sk_public(seed))
}

/// What `ssh-add` sends for an sk key: public key, flags, key handle, comment.
pub fn sk_credential(seed: u8, comment: &str) -> Result<PrivateCredential> {
    sk_credential_with(sk_public(seed), seed, comment)
}

/// [`sk_credential`] with an explicit public key and key handle seed.
pub fn sk_credential_with(
    public: SkEd25519,
    handle_seed: u8,
    comment: &str,
) -> Result<PrivateCredential> {
    let keypair = SkEd25519Keypair::new(public, SK_FLAGS_UP_UV, vec![handle_seed; 64])
        .context("building fake sk keypair")?;
    Ok(PrivateCredential::Key {
        privkey: KeypairData::SkEd25519(keypair),
        comment: comment.to_owned(),
    })
}

/// [`sk_credential`] wrapped as an `ADD_IDENTITY` request.
pub fn add_sk(seed: u8, comment: &str) -> Result<AddIdentity> {
    Ok(AddIdentity {
        credential: sk_credential(seed, comment)?,
    })
}

/// RFC 8032 section 7.1, test 1: a consistent ed25519 keypair. A mismatched
/// one fails to decode, and ssh-agent-lib drops the connection instead of
/// answering, which would test the library instead of skagent.
const RFC8032_SECRET: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
const RFC8032_PUBLIC: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

/// The RFC 8032 test keypair, for signing like a security key would.
pub fn rfc8032_keypair() -> Ed25519Keypair {
    Ed25519Keypair {
        public: Ed25519PublicKey(RFC8032_PUBLIC),
        private: Ed25519PrivateKey::from_bytes(&RFC8032_SECRET),
    }
}

/// The sk public key of [`rfc8032_keypair`] for `ssh:example`.
pub fn rfc8032_sk_public() -> SkEd25519 {
    SkEd25519::new(Ed25519PublicKey(RFC8032_PUBLIC), "ssh:example")
}

/// A plain ed25519 key, which skagent must refuse.
pub fn ed25519_credential() -> PrivateCredential {
    PrivateCredential::Key {
        privkey: KeypairData::Ed25519(rfc8032_keypair()),
        comment: "plain ed25519".to_owned(),
    }
}

/// Writes an executable script at `dir/name`.
///
/// The script must never be open for writing in this process: tests run in
/// parallel threads, a child forked by another thread inherits open file
/// descriptors until it execs, and executing a file that is open for writing
/// fails with ETXTBSY. So the content goes to a plain file first, and the
/// external `install` command creates the executable.
pub fn executable_script(dir: &Path, name: &str, body: &str) -> Result<PathBuf> {
    let source = dir.join(format!("{name}.source"));
    std::fs::write(&source, format!("#!/bin/sh\n{body}\n"))
        .with_context(|| format!("writing {}", source.display()))?;
    let path = dir.join(name);
    let status = std::process::Command::new("install")
        .arg("-m")
        .arg("0700")
        .arg(&source)
        .arg(&path)
        .status()
        .context("running install")?;
    anyhow::ensure!(status.success(), "install exited with {status}");
    Ok(path)
}
