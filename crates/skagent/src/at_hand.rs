//! Which of several SSH keys is at hand: `skagent git-signing-key` asks the
//! agent, for git to sign a commit with whichever of the user's keys is on
//! a plugged-in security key (`gpg.ssh.defaultKeyCommand`).
//!
//! The request names public keys in the order the user listed them; the
//! agent answers with the first one it holds whose security key is plugged
//! in, or, if none is, waits for one to be plugged in and says so (the
//! popup's `any-key`). Only on request from this machine: through a
//! forwarded agent, another machine could make a prompt appear here.

use anyhow::{Context as _, Result, ensure};
use ssh_agent_lib::ssh_encoding::{Decode as _, Decoder, Encode as _};
use ssh_agent_lib::ssh_key::public::KeyData;

use crate::bindings::Presence;

/// The extension that asks it: a [`KeyAtHandRequest`], answered with a
/// [`KeyAtHandReply`].
pub const KEY_AT_HAND_EXTENSION: &str = "key-at-hand@skagent";

/// The version every message starts with.
const VERSION: u8 = 1;

/// Most keys one request names.
pub const MAX_KEYS: usize = 32;

/// Longest public key accepted, encoded: far more than any key the agent
/// holds.
const MAX_KEY_BYTES: usize = 4096;

/// Asks which of `keys` is at hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyAtHandRequest {
    /// Canonical SHA256 fingerprints in preference order.
    pub keys: Vec<String>,
}

impl KeyAtHandRequest {
    /// The request's details.
    ///
    /// # Errors
    ///
    /// Returns an error for no keys or more than [`MAX_KEYS`], or a key
    /// that can't be encoded.
    pub fn encode(&self) -> Result<Vec<u8>> {
        ensure!(
            !self.keys.is_empty() && self.keys.len() <= MAX_KEYS,
            "{} keys; between 1 and {MAX_KEYS} can be asked about",
            self.keys.len()
        );
        let mut out = vec![VERSION];
        out.extend_from_slice(&u32::try_from(self.keys.len())?.to_be_bytes());
        for key in &self.keys {
            crate::config::check_fingerprint(key)?;
            out.extend_from_slice(key.as_bytes());
        }
        Ok(out)
    }

    /// A request from its details.
    ///
    /// # Errors
    ///
    /// Returns an error for anything but one well-formed request.
    pub fn decode(details: &[u8]) -> Result<Self> {
        let mut rest = version(details)?;
        let count = usize::try_from(u32::from_be_bytes(take(&mut rest)?))?;
        ensure!(
            (1..=MAX_KEYS).contains(&count),
            "{count} keys; between 1 and {MAX_KEYS} can be asked about"
        );
        let mut keys = Vec::with_capacity(count);
        for _ in 0..count {
            let (bytes, after) = rest
                .split_first_chunk::<50>()
                .context("truncated SHA256 fingerprint")?;
            let fingerprint = std::str::from_utf8(bytes)?;
            crate::config::check_fingerprint(fingerprint)?;
            keys.push(fingerprint.to_owned());
            rest = after;
        }
        ensure!(rest.is_empty(), "{} bytes after the request", rest.len());
        Ok(Self { keys })
    }
}

/// The key at hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyAtHandReply {
    /// One of the keys asked about.
    pub key: KeyData,
}

impl KeyAtHandReply {
    /// The reply's details.
    ///
    /// # Errors
    ///
    /// Returns an error if the key can't be encoded.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = vec![VERSION];
        put(&mut out, &encoded(&self.key)?)?;
        Ok(out)
    }

    /// A reply from its details.
    ///
    /// # Errors
    ///
    /// Returns an error for anything but one well-formed reply.
    pub fn decode(details: &[u8]) -> Result<Self> {
        let mut rest = version(details)?;
        let key = key(&mut rest)?;
        ensure!(rest.is_empty(), "{} bytes after the reply", rest.len());
        Ok(Self { key })
    }
}

/// Which of keys with `presence` to answer with: the first whose security
/// key is plugged in, else the first skagent can't place if a security key
/// is plugged in at all (`connected`; signing with it then finds it, as
/// for any such key). `None`: wait for one to be plugged in.
#[must_use]
pub fn choose(presence: &[Presence], connected: bool) -> Option<usize> {
    presence
        .iter()
        .position(|presence| *presence == Presence::Present)
        .or_else(|| {
            presence
                .iter()
                .position(|presence| *presence == Presence::Unknown)
                .filter(|_| connected)
        })
}

/// The names of the security keys holding the keys asked for, as far as
/// `known` knows them (in the order the keys are asked for), each once,
/// named by `name`. None unless every one is known: the names of some
/// would read as if only those would do.
pub fn names_of_all<T, N: PartialEq>(known: &[Option<T>], name: impl Fn(&T) -> N) -> Vec<N> {
    let mut names: Vec<N> = Vec::new();
    for known in known {
        let Some(known) = known else {
            return Vec::new();
        };
        let this = name(known);
        if !names.contains(&this) {
            names.push(this);
        }
    }
    names
}

fn encoded(key: &KeyData) -> Result<Vec<u8>> {
    let mut blob = Vec::new();
    key.encode(&mut blob)
        .map_err(|error| anyhow::anyhow!("encoding a public key: {error}"))?;
    ensure!(
        blob.len() <= MAX_KEY_BYTES,
        "public key too long for a selection reply"
    );
    Ok(blob)
}

fn put(out: &mut Vec<u8>, blob: &[u8]) -> Result<()> {
    out.extend_from_slice(&u32::try_from(blob.len())?.to_be_bytes());
    out.extend_from_slice(blob);
    Ok(())
}

fn version(details: &[u8]) -> Result<&[u8]> {
    let (version, rest) = details.split_first().context("an empty message")?;
    ensure!(
        *version == VERSION,
        "message version {version}, this skagent speaks version {VERSION}"
    );
    Ok(rest)
}

fn take(rest: &mut &[u8]) -> Result<[u8; 4]> {
    let (taken, after) = rest
        .split_first_chunk::<4>()
        .context("the message ends early")?;
    *rest = after;
    Ok(*taken)
}

fn key(rest: &mut &[u8]) -> Result<KeyData> {
    let length = usize::try_from(u32::from_be_bytes(take(rest)?))?;
    ensure!(length <= MAX_KEY_BYTES, "a public key of {length} bytes");
    let (blob, after) = rest
        .split_at_checked(length)
        .context("the message ends in the middle of a key")?;
    *rest = after;
    let mut blob = Decoder::from_bytes(blob)
        .map_err(|error| anyhow::anyhow!("decoding a public key: {error}"))?;
    let key = KeyData::decode(&mut blob)
        .map_err(|error| anyhow::anyhow!("decoding a public key: {error}"))?;
    ensure!(blob.is_finished(), "bytes after a public key");
    Ok(key)
}
