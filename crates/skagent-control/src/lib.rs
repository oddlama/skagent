//! Local control transport, shared with clients which cannot depend on the daemon.
//! Each record starts with a big-endian u32 byte count, then `SK`, one version
//! byte and an operation. Replies echo the operation and add a result code.
//! Payloads have operation-specific codecs. This is not the SSH agent protocol.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod batch;

use anyhow::{Context as _, Result, bail, ensure};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// The same name selects both sockets and the state directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance(String);

impl FromStr for Instance {
    type Err = anyhow::Error;
    fn from_str(name: &str) -> Result<Self> {
        ensure!(
            (1..=32).contains(&name.len())
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                && !name.starts_with('-'),
            "instance must be 1–32 ASCII letters, digits, underscores or hyphens, with no leading hyphen"
        );
        Ok(Self(name.to_owned()))
    }
}

impl Default for Instance {
    fn default() -> Self {
        Self("default".into())
    }
}

impl Instance {
    /// A single validated directory component.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0
    }

    /// Local endpoints in the runtime directory.
    ///
    /// # Errors
    /// Requires an absolute XDG runtime directory.
    pub fn sockets(&self, runtime: Option<&OsStr>) -> Result<Sockets> {
        let root = runtime
            .map(Path::new)
            .filter(|p| p.is_absolute())
            .context("set XDG_RUNTIME_DIR to an absolute directory for skagent's sockets")?;
        let directory = root.join("skagent").join(self.name());
        Ok(Sockets {
            ssh: directory.join("ssh.sock"),
            control: directory.join("control.sock"),
        })
    }

    /// Where this instance alone writes its inventory.
    ///
    /// # Errors
    /// Requires an absolute XDG state directory or home.
    pub fn state(&self, xdg: Option<&OsStr>, home: Option<&OsStr>) -> Result<PathBuf> {
        let base = xdg
            .map(Path::new)
            .filter(|p| p.is_absolute())
            .map(Path::to_owned)
            .or_else(|| {
                home.map(Path::new)
                    .filter(|p| p.is_absolute())
                    .map(|p| p.join(".local/state"))
            })
            .context("neither XDG_STATE_HOME nor HOME is an absolute path")?;
        Ok(base.join("skagent").join(self.name()))
    }
}

/// The two listeners of a running instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sockets {
    /// For OpenSSH and agent forwarding.
    pub ssh: PathBuf,
    /// Local requests only.
    pub control: PathBuf,
}

/// Local operations. Only the plugin asks for `Unwrap`; all others are CLI operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Operation {
    /// Agent inventory and live status.
    Status = 1,
    /// Load resident credentials.
    Load,
    /// Evict all cached PINs.
    Forget,
    /// Select a signing key for git.
    GitKey,
    /// Start a batch tied to this connection.
    Batch,
    /// Make a derived key.
    SshNew,
    /// Restore a derived key.
    SshRecover,
    /// Pre-unlock a derived key.
    SshUnlock,
    /// Make or finish an age identity.
    AgeNew,
    /// List recipients.
    AgeList,
    /// Unwrap one file key.
    Unwrap,
    /// Public capabilities of attached authenticators, CLI only.
    Devices,
}

/// Administrative outcomes carry no diagnostics from the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Outcome {
    /// The operation-specific reply follows.
    Answer = 0,
    /// Check the local agent's log.
    Refused,
    /// Age is not enabled for this instance.
    AgeDisabled,
    /// A recovery file was replaced but syncing the directory failed.
    Uncertain,
}

const MAGIC: &[u8; 3] = b"SK\x01";
/// Bound before allocating a request.
pub const MAX_REQUEST: usize = 256 * 1024;
/// Status includes all public keys, removed ones, and age recipients.
pub const MAX_REPLY: usize = 8 * 1024 * 1024;

/// Checks a frame length before allocating a body.
///
/// # Errors
/// Refuses frames shorter than the prefix or larger than `maximum`.
pub fn length(header: [u8; 4], maximum: usize) -> Result<usize> {
    let n = usize::try_from(u32::from_be_bytes(header))?;
    ensure!(
        (4..=maximum).contains(&n),
        "invalid control frame length {n}"
    );
    Ok(n)
}

impl Operation {
    /// The complete set of operations of this protocol version.
    pub const ALL: [Self; 12] = [
        Self::Status,
        Self::Load,
        Self::Forget,
        Self::GitKey,
        Self::Batch,
        Self::SshNew,
        Self::SshRecover,
        Self::SshUnlock,
        Self::AgeNew,
        Self::AgeList,
        Self::Unwrap,
        Self::Devices,
    ];

    /// Builds a request, or a reply if an outcome is present.
    ///
    /// # Errors
    /// Refuses oversized frames or data on a refusal.
    pub fn frame(self, outcome: Option<Outcome>, payload: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            payload.is_empty() || outcome.is_none_or(|o| o == Outcome::Answer),
            "unexpected refusal payload"
        );
        let len = payload
            .len()
            .saturating_add(if outcome.is_some() { 5 } else { 4 });
        let header = u32::try_from(len)?.to_be_bytes();
        length(
            header,
            if outcome.is_some() {
                MAX_REPLY
            } else {
                MAX_REQUEST
            },
        )?;
        let mut frame = header.to_vec();
        frame.extend_from_slice(MAGIC);
        frame.push(self as u8);
        if let Some(result) = outcome {
            frame.push(result as u8);
        }
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    /// Decodes a request body after the length header.
    ///
    /// # Errors
    /// Requires the exact version and a known operation.
    pub fn decode(body: &[u8]) -> Result<(Self, &[u8])> {
        let (tag, payload) = body
            .strip_prefix(MAGIC)
            .and_then(|b| b.split_first())
            .context("wrong skagent control protocol version; restart the agent after updating")?;
        let op = Self::ALL
            .into_iter()
            .find(|op| *op as u8 == *tag)
            .context("unknown control operation")?;
        Ok((op, payload))
    }

    /// Checks the response to this operation, returning its borrowed payload.
    ///
    /// # Errors
    /// Refuses mismatched, malformed or negative replies.
    pub fn reply(self, body: &[u8]) -> Result<&[u8]> {
        let (op, result) = Self::decode(body)?;
        ensure!(op == self, "agent answered another control request");
        match result {
            [0, data @ ..] => Ok(data),
            [1] => bail!("the agent refused; its log says why"),
            [2] => bail!("age is disabled for this instance"),
            [3] => bail!(
                "ssh.toml was replaced but durability is uncertain; inspect it before restarting the agent"
            ),
            _ => bail!("invalid control outcome"),
        }
    }
}
