//! The identity string of skagent's plugin: `AGE-PLUGIN-SKAGENT-1…`. It
//! holds no secret. It says which key to ask the agent for: the one at
//! hand, one named by its public half (which is all that encrypting to it
//! needs, neither the agent nor the security key), or any of several, named
//! in full or by a short hash.

use std::str::FromStr;

use anyhow::{Context as _, Result, bail, ensure};
use sha2::{Digest as _, Sha256};

use crate::encoding;
use crate::recipient::{RECIPIENT_BYTES, Recipient};

/// The plugin's name: age runs `age-plugin-skagent` for these identities.
pub const PLUGIN_NAME: &str = "skagent";

/// What an identity string starts with, before Bech32's separator.
const PREFIX: &str = "AGE-PLUGIN-SKAGENT-";

/// The first byte of an identity that names its recipient. Read by
/// initrds that are rebuilt rarely: kept, as it is.
const VERSION_NAMED: u8 = 1;

/// The first byte of an identity that names several keys, any of which
/// will do.
const VERSION_ANY_OF: u8 = 2;

/// An entry of a [`VERSION_ANY_OF`] identity: a recipient in full.
const ENTRY_FULL: u8 = 1;

/// An entry of a [`VERSION_ANY_OF`] identity: a recipient's hash.
const ENTRY_HASHED: u8 = 2;

/// Bytes of a recipient's hash in an identity.
pub const RECIPIENT_HASH_BYTES: usize = 16;

/// What the hash of a recipient starts with. It decides every hashed
/// identity: never change it.
pub const RECIPIENT_HASH_LABEL: &[u8] = b"skagent/age/v2/recipient-hash";

/// Most keys one identity names: more than fit into the 64 KiB line age
/// reads an identity from.
pub const MAX_ENTRIES: usize = 4096;

/// A short name of a recipient: the first [`RECIPIENT_HASH_BYTES`] bytes of
/// SHA-256 over [`RECIPIENT_HASH_LABEL`] and the recipient. Only who knows
/// the recipient can tell which one it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecipientHash([u8; RECIPIENT_HASH_BYTES]);

impl RecipientHash {
    /// The hash of `recipient`.
    #[must_use]
    pub fn of(recipient: &Recipient) -> Self {
        let digest = Sha256::new()
            .chain_update(RECIPIENT_HASH_LABEL)
            .chain_update(recipient.as_bytes())
            .finalize();
        // The digest's first bytes.
        let mut hash = [0_u8; RECIPIENT_HASH_BYTES];
        for (byte, digested) in hash.iter_mut().zip(digest.iter()) {
            *byte = *digested;
        }
        Self(hash)
    }

    /// The hash's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; RECIPIENT_HASH_BYTES] {
        &self.0
    }
}

/// One of the keys an identity of several names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// The recipient in full: encrypting to it needs nothing else.
    Full(Recipient),
    /// The recipient's hash: short, but nothing to encrypt to.
    Hashed(RecipientHash),
}

impl Entry {
    /// Whether this entry names `recipient`.
    #[must_use]
    pub fn names(&self, recipient: &Recipient) -> bool {
        match self {
            Self::Full(full) => full == recipient,
            Self::Hashed(hash) => *hash == RecipientHash::of(recipient),
        }
    }
}

/// Which of skagent's age identities a file is to be decrypted with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// The identity on the security key at hand: what `age -j skagent`
    /// stands for. Only the agent can tell which that is.
    AtHand,
    /// The identity with this recipient.
    Named(Recipient),
    /// Any of these, preferably in this order: whichever key is plugged
    /// in. Never empty.
    AnyOf(Vec<Entry>),
}

impl Identity {
    /// An identity from the data of its string, as age hands it to a plugin.
    ///
    /// # Errors
    ///
    /// Returns an error if `data` is neither empty nor a version this code
    /// knows, followed by what that version holds.
    pub fn from_data(data: &[u8]) -> Result<Self> {
        match data.split_first() {
            None => Ok(Self::AtHand),
            Some((&VERSION_NAMED, key)) => Recipient::from_bytes(key)
                .map(Self::Named)
                .context("the identity's recipient"),
            Some((&VERSION_ANY_OF, entries)) => entries_from(entries).map(Self::AnyOf),
            Some((version, _)) => bail!(
                "identity version {version} is newer than this skagent; versions \
                 {VERSION_NAMED} and {VERSION_ANY_OF} are known"
            ),
        }
    }

    /// The data of the identity's string.
    ///
    /// # Errors
    ///
    /// Returns an error for an identity of no keys, or more than
    /// [`MAX_ENTRIES`].
    pub fn to_data(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::AtHand => Vec::new(),
            Self::Named(recipient) => {
                let mut data = Vec::with_capacity(RECIPIENT_BYTES.saturating_add(1));
                data.push(VERSION_NAMED);
                data.extend_from_slice(recipient.as_bytes());
                data
            }
            Self::AnyOf(entries) => {
                ensure!(
                    (1..=MAX_ENTRIES).contains(&entries.len()),
                    "an identity of {} keys; it names 1 to {MAX_ENTRIES}",
                    entries.len()
                );
                let mut data = vec![VERSION_ANY_OF];
                for entry in entries {
                    match entry {
                        Entry::Full(recipient) => {
                            data.push(ENTRY_FULL);
                            data.extend_from_slice(recipient.as_bytes());
                        }
                        Entry::Hashed(hash) => {
                            data.push(ENTRY_HASHED);
                            data.extend_from_slice(hash.as_bytes());
                        }
                    }
                }
                data
            }
        })
    }

    /// The recipient this identity names, if it names exactly one in full
    /// (version 1).
    #[must_use]
    pub fn recipient(&self) -> Option<&Recipient> {
        match self {
            Self::Named(recipient) => Some(recipient),
            Self::AtHand | Self::AnyOf(_) => None,
        }
    }

    /// Whether this identity names keys, so that one that isn't the
    /// agent's may be someone else's: everything but [`Identity::AtHand`].
    #[must_use]
    pub fn names_keys(&self) -> bool {
        !matches!(self, Self::AtHand)
    }

    /// Whether a key with `recipient` is one this identity asks for: any key
    /// for [`Identity::AtHand`].
    #[must_use]
    pub fn accepts(&self, recipient: &Recipient) -> bool {
        match self {
            Self::AtHand => true,
            Self::Named(named) => named == recipient,
            Self::AnyOf(entries) => entries.iter().any(|entry| entry.names(recipient)),
        }
    }

    /// Where `recipient` stands among the keys this identity names, in its
    /// order of preference. `None` if it doesn't name it.
    #[must_use]
    pub fn position(&self, recipient: &Recipient) -> Option<usize> {
        match self {
            Self::AtHand => None,
            Self::Named(named) => (named == recipient).then_some(0),
            Self::AnyOf(entries) => entries.iter().position(|entry| entry.names(recipient)),
        }
    }

    /// What encrypting to this identity encrypts to: its recipients, if it
    /// names them all in full.
    ///
    /// # Errors
    ///
    /// Returns an error for the identity at hand, which names none, and for
    /// one that names a key by its hash: encrypting to fewer keys than it
    /// names would leave a file without the recipients it is thought to
    /// have.
    pub fn recipients(&self) -> Result<Vec<Recipient>> {
        match self {
            Self::AtHand => bail!(
                "this identity names no recipient to encrypt to; use the identity file \
                 `skagent age identity` writes, or encrypt to the recipient with -r"
            ),
            Self::Named(recipient) => Ok(vec![recipient.clone()]),
            Self::AnyOf(entries) => entries
                .iter()
                .map(|entry| match entry {
                    Entry::Full(recipient) => Ok(recipient.clone()),
                    Entry::Hashed(_) => bail!(
                        "this identity names keys by their hashes, which are nothing to \
                         encrypt to; encrypt to their recipients with -r (`skagent age list`)"
                    ),
                })
                .collect(),
        }
    }
}

/// The entries of a [`VERSION_ANY_OF`] identity: one or more, each its kind
/// and what that kind holds, and nothing after them.
fn entries_from(mut data: &[u8]) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    while let Some((&kind, rest)) = data.split_first() {
        ensure!(
            entries.len() < MAX_ENTRIES,
            "an identity of more than {MAX_ENTRIES} keys"
        );
        let (entry, after) = match kind {
            ENTRY_FULL => {
                let (key, after) = rest
                    .split_at_checked(RECIPIENT_BYTES)
                    .context("the identity ends in the middle of a recipient")?;
                let recipient = Recipient::from_bytes(key)
                    .with_context(|| format!("the identity's recipient {}", entries.len()))?;
                (Entry::Full(recipient), after)
            }
            ENTRY_HASHED => {
                let (hash, after) = rest
                    .split_first_chunk::<RECIPIENT_HASH_BYTES>()
                    .context("the identity ends in the middle of a recipient's hash")?;
                (Entry::Hashed(RecipientHash(*hash)), after)
            }
            kind => bail!("an identity entry of kind {kind}, which this skagent doesn't know"),
        };
        entries.push(entry);
        data = after;
    }
    ensure!(
        !entries.is_empty(),
        "an identity of several keys that names none"
    );
    Ok(entries)
}

/// Maximum length of a line shared by age and the plugin, including its newline.
pub const MAX_LINE_BYTES: usize = 64 * 1024;

impl Identity {
    /// Encodes the identity for an identity file and the plugin's `add-identity` line.
    ///
    /// # Errors
    /// Refuses an invalid identity or one that cannot cross both interfaces intact.
    pub fn encode(&self) -> Result<String> {
        let data = self.to_data()?;
        let count = match self {
            Self::AtHand => 0,
            Self::Named(_) => 1,
            Self::AnyOf(entries) => entries.len(),
        };
        let framing = "-> add-identity \n"
            .len()
            .saturating_add(PREFIX.len())
            .saturating_add(7);
        let length = data
            .len()
            .saturating_mul(8)
            .div_ceil(5)
            .saturating_add(framing);
        ensure!(
            length <= MAX_LINE_BYTES,
            "{count} entries need a {length}-byte add-identity line; age takes at most {MAX_LINE_BYTES} bytes. Name fewer recipients, or use --short for decryption only (not age -e -i)"
        );
        encoding::encode(PREFIX, &data)
    }
}

impl FromStr for Identity {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let data = encoding::decode(PREFIX, text)
            .with_context(|| format!("not an identity of skagent's age plugin ({PREFIX}1…)"))?;
        Self::from_data(&data)
    }
}
