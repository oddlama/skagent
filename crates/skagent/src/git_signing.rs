//! `skagent git-signing-key`: the key git signs a commit with, whichever of
//! the user's keys is on a plugged-in security key.
//!
//! git runs it as `gpg.ssh.defaultKeyCommand` when `user.signingKey` isn't
//! set, takes the first line it prints (`key::<public key>`) and has
//! `ssh-keygen -Y sign` ask the agent with that key. The keys to choose from
//! are the values of `skagent.signingKey` in git's configuration, so they
//! can differ per repository (`.git/config`, `includeIf`), in the order the
//! user prefers them. git waits for the command, and shows what it writes
//! to stderr only when it fails: a request to plug a security key in comes
//! from the agent (the popup, else a notification).

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, bail, ensure};
use ssh_agent_lib::agent::Session as _;
use ssh_agent_lib::client::Client;
use ssh_agent_lib::proto::{Extension, PublicCredential, Unparsed};
use ssh_agent_lib::ssh_key::public::KeyData;
use ssh_agent_lib::ssh_key::{HashAlg, PublicKey};
use tokio::net::UnixStream;

use crate::at_hand::{KEY_AT_HAND_EXTENSION, KeyAtHandReply, KeyAtHandRequest};

/// The git configuration key that lists the keys to choose from.
pub const CONFIG_KEY: &str = "skagent.signingKey";

/// What one value of [`CONFIG_KEY`] (or one argument) names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wanted {
    /// A public key: `key::<key>` as `user.signingKey` takes it, the key
    /// line itself, or a `.pub` file holding it.
    Key(KeyData),
    /// A key by its fingerprint, `SHA256:…`, as `ssh-add -l` shows it: one
    /// of the agent's.
    Fingerprint(String),
}

/// What `value` names. A path may start with `~/`, for `home`.
///
/// # Errors
///
/// Returns an error if `value` is neither a key, a fingerprint nor a
/// readable file with a public key.
pub fn wanted(value: &str, home: Option<&Path>) -> Result<Wanted> {
    let value = value.trim();
    if value.starts_with("SHA256:") {
        return Ok(Wanted::Fingerprint(value.to_owned()));
    }
    if let Some(key) = value.strip_prefix("key::") {
        return public_key(key).map(Wanted::Key);
    }
    if looks_like_a_key(value) {
        return public_key(value).map(Wanted::Key);
    }
    let path = match (value.strip_prefix("~/"), home) {
        (Some(inside), Some(home)) => home.join(inside),
        _ => PathBuf::from(value),
    };
    let content = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "reading {} ({CONFIG_KEY} names a key, `key::…`, a fingerprint or a .pub file)",
            path.display()
        )
    })?;
    let line = content
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .with_context(|| format!("{} holds no public key", path.display()))?;
    public_key(line)
        .with_context(|| format!("reading the public key in {}", path.display()))
        .map(Wanted::Key)
}

fn looks_like_a_key(value: &str) -> bool {
    ["ssh-", "sk-", "ecdsa-"]
        .iter()
        .any(|prefix| value.starts_with(prefix))
}

fn public_key(line: &str) -> Result<KeyData> {
    let key = PublicKey::from_openssh(line.trim())
        .map_err(|error| anyhow::anyhow!("not an OpenSSH public key: {error}"))?;
    Ok(key.key_data().clone())
}

/// The values of [`CONFIG_KEY`] in git's configuration as seen from the
/// current directory: the system's, the user's, then the repository's, as
/// git lists them ([`listed`]).
///
/// # Errors
///
/// Returns an error if git can't be run, or fails otherwise than finding
/// no value.
pub fn configured() -> Result<Vec<String>> {
    let output = Command::new("git")
        .args(["config", "--get-all", CONFIG_KEY])
        .output()
        .context("running `git config` to read skagent.signingKey")?;
    // git says 1 for a key that isn't set.
    if output.status.code() == Some(1) && output.stdout.is_empty() {
        return Ok(Vec::new());
    }
    ensure!(
        output.status.success(),
        "`git config --get-all {CONFIG_KEY}` failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(listed(&String::from_utf8_lossy(&output.stdout)))
}

/// The keys `git config --get-all` printed, one per line. An empty value
/// clears those before it, as for git's `credential.helper`: a repository
/// that wants other keys than the user's says `""` first.
#[must_use]
pub fn listed(values: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for value in values.lines().map(str::trim) {
        if value.is_empty() {
            keys.clear();
        } else {
            keys.push(value.to_owned());
        }
    }
    keys
}

/// The keys `wanted` names among those the agent `listed`, in order:
/// fingerprints are looked up there, keys taken as they are.
///
/// # Errors
///
/// Returns an error if a fingerprint isn't one of the agent's keys.
pub fn resolved(wanted: &[Wanted], listed: &[KeyData]) -> Result<Vec<KeyData>> {
    wanted
        .iter()
        .map(|wanted| match wanted {
            Wanted::Key(key) => Ok(key.clone()),
            Wanted::Fingerprint(fingerprint) => listed
                .iter()
                .find(|key| key.fingerprint(HashAlg::Sha256).to_string() == *fingerprint)
                .cloned()
                .with_context(|| format!("the agent holds no key {fingerprint}")),
        })
        .collect()
}

/// What git takes from [`gpg.ssh.defaultKeyCommand`]: `key::` and the key.
#[must_use]
pub fn for_git(key: &KeyData) -> String {
    let line = PublicKey::from(key.clone())
        .to_openssh()
        .unwrap_or_default();
    format!("key::{line}")
}

/// Asks the agent at `socket` which of the keys `values` name is at hand,
/// waiting for one to be plugged in if none is. Without `values`, the keys
/// of [`CONFIG_KEY`].
///
/// # Errors
///
/// Returns an error if there is nothing to choose from, a value names no
/// key, the agent can't be reached, holds none of the keys, or none is
/// plugged in in time.
pub async fn key_at_hand(socket: &Path, values: &[String]) -> Result<KeyData> {
    let values = if values.is_empty() {
        configured()?
    } else {
        values.to_vec()
    };
    if values.is_empty() {
        bail!(
            "no keys to choose from: list them with `git config --add {CONFIG_KEY} <key>` \
             (`key::<public key>`, a fingerprint as `ssh-add -l` shows it, or a .pub file)"
        );
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let wanted: Vec<Wanted> = values
        .iter()
        .map(|value| wanted(value, home.as_deref()).with_context(|| format!("in {value:?}")))
        .collect::<Result<_>>()?;
    let stream = UnixStream::connect(socket)
        .await
        .with_context(|| format!("connecting to the agent at {}", socket.display()))?;
    let mut client = Client::new(stream);
    let listed: Vec<KeyData> = if wanted
        .iter()
        .any(|wanted| matches!(wanted, Wanted::Fingerprint(_)))
    {
        client
            .request_identities()
            .await
            .map_err(|error| anyhow::anyhow!("listing the agent's keys: {error}"))?
            .into_iter()
            .filter_map(|identity| match identity.credential {
                PublicCredential::Key(key) => Some(key),
                PublicCredential::Cert(_) => None,
            })
            .collect()
    } else {
        Vec::new()
    };
    let request = KeyAtHandRequest {
        keys: resolved(&wanted, &listed)?,
    };
    let reply = client
        .extension(Extension {
            name: KEY_AT_HAND_EXTENSION.to_owned(),
            details: Unparsed::from(request.encode()?),
        })
        .await
        .map_err(|error| anyhow::anyhow!("{error}"))
        .with_context(|| {
            format!(
                "asking {} for the key at hand; its log says why it refused",
                socket.display()
            )
        })?
        .context("the agent answered without a key")?;
    ensure!(
        reply.name == KEY_AT_HAND_EXTENSION,
        "the agent answered something else"
    );
    let key = KeyAtHandReply::decode(reply.details.as_ref())?.key;
    ensure!(
        request.keys.contains(&key),
        "the agent answered with a key that wasn't asked about"
    );
    Ok(key)
}
