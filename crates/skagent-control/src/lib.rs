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
    Load = 2,
    /// Evict all cached PINs.
    Forget = 3,
    /// Select a signing key for git.
    GitKey = 4,
    /// Start a batch tied to this connection.
    Batch = 5,
    /// Make a derived key.
    SshNew = 6,
    /// Restore a derived key.
    SshRecover = 7,
    /// Pre-unlock a derived key.
    SshUnlock = 8,
    /// Make or finish an age identity.
    AgeNew = 9,
    /// List recipients.
    AgeList = 10,
    /// Unwrap one file key.
    Unwrap = 11,
    /// Public capabilities of attached authenticators, CLI only.
    Devices = 12,
    /// Enroll a resident Ed25519 SSH key on the security key. Request: UTF-8
    /// SSH application. Reply: 32 public bytes, or empty if already occupied.
    SshEnroll = 13,
}

/// Administrative outcomes carry no diagnostics from the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Outcome {
    /// The operation-specific reply follows.
    Answer = 0,
    /// Check the local agent's log.
    Refused = 1,
    /// Age is not enabled for this instance.
    AgeDisabled = 2,
    /// A recovery file was replaced but syncing the directory failed.
    Uncertain = 3,
}

/// The version-only payload used by the inventory request.
pub const STATUS_REQUEST: &[u8] = &[1];

/// Counts reported after committing an authenticated device enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loaded {
    /// Resident SSH keys, already loaded ones included.
    pub keys: u32,
    /// Age identities discovered, including previously known ones.
    pub age_identities: u32,
    /// Newly added configured derived keys.
    pub derived_keys: u32,
}

impl Loaded {
    /// Three network-order counts, without framing.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        [self.keys, self.age_identities, self.derived_keys]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect()
    }

    /// Reads the exact three counts from a successful load reply.
    ///
    /// # Errors
    /// Refuses a truncated or extended reply.
    pub fn decode(details: &[u8]) -> Result<Self> {
        let ([keys, age, derived], []) = details.as_chunks::<4>() else {
            bail!("resident-loading reply must contain three u32 counts");
        };
        Ok(Self {
            keys: u32::from_be_bytes(*keys),
            age_identities: u32::from_be_bytes(*age),
            derived_keys: u32::from_be_bytes(*derived),
        })
    }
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
    pub const ALL: [Self; 13] = [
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
        Self::SshEnroll,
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
            [tag, data @ ..] if *tag == Outcome::Answer as u8 => Ok(data),
            [tag] if *tag == Outcome::Refused as u8 => bail!("the agent refused; its log says why"),
            [tag] if *tag == Outcome::AgeDisabled as u8 => {
                bail!("age is disabled for this instance")
            }
            [tag] if *tag == Outcome::Uncertain as u8 => bail!(
                "ssh.toml was replaced but durability is uncertain; inspect it before restarting the agent"
            ),
            _ => bail!("invalid control outcome"),
        }
    }
}
