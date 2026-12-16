//! SSH keys derived from a security key (`docs/ssh-derived.md`): each from
//! the answer of the security key's `skagent:ssh` credential for a salt of
//! its own, with the PIN and a touch. The agent makes these keys and never
//! takes or gives one: nothing here reads or writes a private key.
//!
//! ```text
//! id   = 16 random bytes, drawn when the key is made
//! salt = SHA-256("skagent/ssh/v1/<policy>/" ‖ hex(id))
//! out  = hmac-secret(salt)                  the PIN and a touch
//! seed = HKDF-SHA-256(ikm = out, salt = "", info = "skagent/ssh/v1/ed25519")
//! ```
//!
//! The labels decide every public key: once a key exists on a real
//! security key they never change.
//!
//! Known keys are remembered in `$XDG_STATE_HOME/skagent/ssh.toml`: the
//! credential's id and public key, the key's recovery descriptor, its public
//! key and comment. Nothing secret.

use std::ffi::OsStr;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use hkdf::Hkdf;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use signature::Signer as _;
use skagent_fido::{AGE_PUBLIC_KEY_BYTES, DERIVED_SECRET_BYTES, SSH_DERIVED_RP_ID, SshCredential};
use skagent_secret::SecretBuffer;
use ssh_agent_lib::proto::{Identity, PublicCredential};
use ssh_agent_lib::ssh_key::private::Ed25519Keypair;
use ssh_agent_lib::ssh_key::public::{Ed25519PublicKey, KeyData};
use ssh_agent_lib::ssh_key::{HashAlg, PublicKey, Signature};
use zeroize::Zeroizing;

use crate::pin_cache::{CredentialKey, KeyId};
use crate::state_files::{self, hex, parse_hex, toml_string};

/// The file's name in `$XDG_STATE_HOME/skagent`.
pub const DEFAULT_SSH_NAME: &str = "ssh.toml";

/// Most derived keys kept.
pub const MAX_KEYS: usize = 256;

/// Longest comment of a derived key, in bytes.
pub const MAX_COMMENT_BYTES: usize = 256;

/// Bytes of a derivation id.
pub const DERIVATION_ID_BYTES: usize = 16;

/// HKDF's `info` from the security key's answer to an Ed25519 key.
const ED25519_INFO: &[u8] = b"skagent/ssh/v1/ed25519";

/// What every salt label starts with.
const SALT_PREFIX: &str = "skagent/ssh/v1/";

/// What a recovery descriptor starts with, and its version.
const DESCRIPTOR_PREFIX: &str = "skagent:v1:";

const HEADER: &str = "\
# skagent: the SSH keys it derived from security keys. Nothing here is
# secret; signing with a key takes its security key, the PIN and a touch.
# The descriptor in each key's comment recovers it. Written by skagent,
# don't edit.
";

/// What a derived key may do, which is part of the key: another policy is
/// another salt, and so another key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Policy {
    /// Every signature derives the key anew, with a touch, and keeps
    /// nothing.
    Touch,
}

impl Policy {
    /// Its name in salts and descriptors.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Touch => "touch",
        }
    }
}

impl FromStr for Policy {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        match text {
            "touch" => Ok(Self::Touch),
            other => bail!("{other:?} is no policy of a derived key"),
        }
    }
}

/// Whether a derived key comes from the security key alone, or with a
/// machine's TPM too (not built).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// The security key alone: the same key on every machine.
    Portable,
}

impl Mode {
    /// Its name in descriptors.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Portable => "portable",
        }
    }
}

impl FromStr for Mode {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        match text {
            "portable" => Ok(Self::Portable),
            other => bail!("{other:?} is no mode of a derived key"),
        }
    }
}

/// What tells one derived key apart from the others of its credential:
/// random, so a key made anew is never one made before.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DerivationId([u8; DERIVATION_ID_BYTES]);

impl DerivationId {
    /// A fresh id.
    ///
    /// # Errors
    ///
    /// Returns an error if the system has no randomness to give.
    pub fn random() -> Result<Self> {
        let mut id = [0_u8; DERIVATION_ID_BYTES];
        let drawn = rustix::rand::getrandom(&mut id, rustix::rand::GetRandomFlags::empty())
            .context("drawing a derivation id")?;
        ensure!(drawn == id.len(), "drew {drawn} random bytes, not 16");
        Ok(Self(id))
    }

    /// The id's bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8; DERIVATION_ID_BYTES] {
        &self.0
    }
}

impl From<[u8; DERIVATION_ID_BYTES]> for DerivationId {
    fn from(bytes: [u8; DERIVATION_ID_BYTES]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for DerivationId {
    /// 32 lowercase hex digits.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex(&self.0))
    }
}

impl fmt::Debug for DerivationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "DerivationId({self})")
    }
}

impl FromStr for DerivationId {
    type Err = anyhow::Error;

    /// Exactly 32 lowercase hex digits, as [`fmt::Display`] writes them.
    fn from_str(text: &str) -> Result<Self> {
        ensure!(
            text.len() == DERIVATION_ID_BYTES.saturating_mul(2)
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "a derivation id is 32 lowercase hex digits"
        );
        let bytes = parse_hex(text, DERIVATION_ID_BYTES)?;
        Ok(Self(bytes.try_into().map_err(|_short: Vec<u8>| {
            anyhow!("a derivation id has {DERIVATION_ID_BYTES} bytes")
        })?))
    }
}

/// The salt the security key is asked for to derive the key with `policy`
/// and `id`: `SHA-256("skagent/ssh/v1/<policy>/" ‖ hex(id))`.
#[must_use]
pub fn salt(policy: Policy, id: &DerivationId) -> [u8; 32] {
    Sha256::new()
        .chain_update(SALT_PREFIX)
        .chain_update(policy.label())
        .chain_update("/")
        .chain_update(id.to_string())
        .finalize()
        .into()
}

/// What recovers a derived key, in the comment of its public key:
/// `skagent:v1:<mode>:<policy>:<id>`. The algorithm is the key line's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Descriptor {
    /// Whether a machine's TPM goes into it.
    pub mode: Mode,
    /// What the key may do.
    pub policy: Policy,
    /// Which of its credential's keys it is.
    pub id: DerivationId,
}

impl Descriptor {
    /// A key's comment: the descriptor, then the user's comment after a
    /// space, if any.
    #[must_use]
    pub fn comment(&self, user: Option<&str>) -> String {
        match user {
            Some(user) if !user.is_empty() => format!("{self} {user}"),
            _ => self.to_string(),
        }
    }

    /// The descriptor at the start of `comment`, and the user's comment
    /// after it.
    ///
    /// # Errors
    ///
    /// Returns an error if the comment doesn't start with a descriptor.
    pub fn from_comment(comment: &str) -> Result<(Self, Option<&str>)> {
        let (descriptor, user) = match comment.split_once(' ') {
            Some((descriptor, user)) => (descriptor, Some(user)),
            None => (comment, None),
        };
        Ok((descriptor.parse()?, user.filter(|user| !user.is_empty())))
    }
}

impl Descriptor {
    /// A digest of everything that makes the key: what tells two keys of
    /// one credential apart ([`KeyId`]).
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"skagent derived key\0")
            .chain_update(self.to_string().as_bytes())
            .finalize()
            .into()
    }
}

impl fmt::Display for Descriptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{DESCRIPTOR_PREFIX}{}:{}:{}",
            self.mode.label(),
            self.policy.label(),
            self.id
        )
    }
}

impl FromStr for Descriptor {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let rest = text
            .strip_prefix(DESCRIPTOR_PREFIX)
            .context("a recovery descriptor starts with skagent:v1:")?;
        let mut parts = rest.split(':');
        let (Some(mode), Some(policy), Some(id), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            bail!("a recovery descriptor is skagent:v1:<mode>:<policy>:<id>");
        };
        Ok(Self {
            mode: mode.parse()?,
            policy: policy.parse()?,
            id: id.parse()?,
        })
    }
}

/// The private key of a derived Ed25519 key, in locked memory, for as long
/// as one signature takes.
///
/// Locked memory holds the seed only. Deriving it and signing with it make
/// short-lived copies in ordinary memory: the HKDF output, and the key pair
/// `ssh-key` builds for one signature, with the signing key `ed25519-dalek`
/// expands from it. Each is wiped when it is dropped (`Zeroizing`, their
/// own `Drop`), but isn't locked: it may be swapped out while it lives. No
/// core dump has it: the agent turns them off
/// (`skagent_secret::harden_process`).
pub struct Ed25519Seed(SecretBuffer);

impl Ed25519Seed {
    /// The seed derived from a security key's answer `output`:
    /// `HKDF-SHA-256(ikm = output, salt = "", info = "skagent/ssh/v1/ed25519")`.
    ///
    /// # Errors
    ///
    /// Returns an error if `output` isn't 32 bytes, or locked memory can't
    /// be had.
    pub fn from_device_output(output: &SecretBuffer) -> Result<Self> {
        ensure!(
            output.len() == DERIVED_SECRET_BYTES,
            "a security key's answer has {DERIVED_SECRET_BYTES} bytes, not {}",
            output.len()
        );
        let mut seed = Zeroizing::new([0_u8; 32]);
        Hkdf::<Sha256>::new(None, output.expose())
            .expand(ED25519_INFO, &mut *seed)
            .map_err(|error| anyhow!("deriving the key: {error}"))?;
        Ok(Self(
            SecretBuffer::from_slice(&*seed).context("keeping the key in locked memory")?,
        ))
    }

    /// The key pair, for as long as it is used. Its private half is wiped
    /// when it is dropped.
    fn keypair(&self) -> Result<Ed25519Keypair> {
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            self.0
                .expose()
                .try_into()
                .map_err(|_short| anyhow!("an Ed25519 seed has 32 bytes"))?,
        );
        Ok(Ed25519Keypair::from_seed(&seed))
    }

    /// The public key.
    ///
    /// # Errors
    ///
    /// Returns an error if the seed isn't 32 bytes.
    pub fn public_key(&self) -> Result<Ed25519PublicKey> {
        Ok(self.keypair()?.public)
    }

    /// Signs `data`, as an SSH agent does with an `ssh-ed25519` key.
    ///
    /// # Errors
    ///
    /// Returns an error if signing fails.
    pub fn sign(&self, data: &[u8]) -> Result<Signature> {
        self.keypair()?
            .try_sign(data)
            .map_err(|error| anyhow!("signing with a derived key: {error}"))
    }
}

impl fmt::Debug for Ed25519Seed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Ed25519Seed(<redacted>)")
    }
}

/// An SSH key derived from a security key, as the agent knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedKey {
    credential: SshCredential,
    /// The credential's public key, which checks the security key's answers.
    credential_key: [u8; AGE_PUBLIC_KEY_BYTES],
    descriptor: Descriptor,
    public: Ed25519PublicKey,
    /// The user's comment, after the descriptor.
    comment: Option<String>,
}

impl DerivedKey {
    /// A key derived from `credential` (whose public key is
    /// `credential_key`), described by `descriptor`, whose public key is
    /// `public`.
    ///
    /// # Errors
    ///
    /// Returns an error for a comment longer than [`MAX_COMMENT_BYTES`] or
    /// with control characters.
    pub fn new(
        (credential, credential_key): (SshCredential, [u8; AGE_PUBLIC_KEY_BYTES]),
        descriptor: Descriptor,
        public: Ed25519PublicKey,
        comment: Option<String>,
    ) -> Result<Self> {
        if let Some(comment) = &comment {
            check_comment(comment)?;
        }
        Ok(Self {
            credential,
            credential_key,
            descriptor,
            public,
            comment: comment.filter(|comment| !comment.is_empty()),
        })
    }

    /// The credential it is derived from.
    #[must_use]
    pub fn credential(&self) -> &SshCredential {
        &self.credential
    }

    /// The credential's public key.
    #[must_use]
    pub fn credential_key(&self) -> &[u8; AGE_PUBLIC_KEY_BYTES] {
        &self.credential_key
    }

    /// What recovers it.
    #[must_use]
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    /// The salt its security key is asked for.
    #[must_use]
    pub fn salt(&self) -> [u8; 32] {
        salt(self.descriptor.policy, &self.descriptor.id)
    }

    /// Its public key.
    #[must_use]
    pub fn public(&self) -> &Ed25519PublicKey {
        &self.public
    }

    /// The public key as it appears on the wire.
    #[must_use]
    pub fn key_data(&self) -> KeyData {
        KeyData::Ed25519(self.public)
    }

    /// Whether `key` is this key.
    #[must_use]
    pub fn matches(&self, key: &KeyData) -> bool {
        matches!(key, KeyData::Ed25519(public) if *public == self.public)
    }

    /// `SHA256:...`, as `ssh-add -l` shows it.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.key_data().fingerprint(HashAlg::Sha256).to_string()
    }

    /// The comment: the descriptor, then the user's.
    #[must_use]
    pub fn comment(&self) -> String {
        self.descriptor.comment(self.comment.as_deref())
    }

    /// The user's comment alone, if any.
    #[must_use]
    pub fn user_comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }

    /// The `REQUEST_IDENTITIES` entry for this key.
    #[must_use]
    pub fn identity(&self) -> Identity {
        Identity {
            credential: PublicCredential::Key(self.key_data()),
            comment: self.comment(),
        }
    }

    /// The public key line: `ssh-ed25519 AAAA… skagent:v1:…`.
    ///
    /// # Errors
    ///
    /// Returns an error if the key can't be encoded.
    pub fn line(&self) -> Result<String> {
        PublicKey::new(self.key_data(), self.comment())
            .to_openssh()
            .context("encoding a derived key's public key")
    }

    /// The credential as routing, the PIN cache and the bindings know it.
    #[must_use]
    pub fn key(&self) -> CredentialKey {
        CredentialKey::new(SSH_DERIVED_RP_ID, self.credential.id())
    }

    /// The key as tickets know it: one of its credential's.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        KeyId::derived(self.key(), self.descriptor.digest())
    }
}

/// Checks a comment a user gave a derived key.
///
/// # Errors
///
/// Returns an error if it is too long or has control characters.
pub fn check_comment(comment: &str) -> Result<()> {
    ensure!(
        comment.len() <= MAX_COMMENT_BYTES,
        "a comment has at most {MAX_COMMENT_BYTES} bytes"
    );
    ensure!(
        !comment.chars().any(char::is_control),
        "a comment has no control characters"
    );
    Ok(())
}

/// The derived keys the agent knows.
#[derive(Debug, Default)]
pub struct DerivedKeys {
    known: Vec<DerivedKey>,
    /// Where they are remembered, if anywhere.
    file: Option<PathBuf>,
}

impl DerivedKeys {
    /// The keys remembered in `file`, and remembered there from now on. A
    /// file that can't be read is ignored, with a warning, and replaced by
    /// the next change.
    #[must_use]
    pub fn remembered_in(file: PathBuf) -> Self {
        let known = read_remembered(&file).unwrap_or_else(|error| {
            tracing::warn!(
                file = %file.display(),
                error = %format!("{error:#}"),
                "ignoring the remembered derived SSH keys"
            );
            Vec::new()
        });
        Self {
            known,
            file: Some(file),
        }
    }

    /// The known keys, in the order they were made.
    #[must_use]
    pub fn all(&self) -> &[DerivedKey] {
        &self.known
    }

    /// The key whose public key is `key`.
    #[must_use]
    pub fn find(&self, key: &KeyData) -> Option<&DerivedKey> {
        self.known.iter().find(|known| known.matches(key))
    }

    /// The keys derived from the credential `key`.
    pub fn of_credential<'a>(
        &'a self,
        key: &'a CredentialKey,
    ) -> impl Iterator<Item = &'a DerivedKey> {
        self.known.iter().filter(move |known| known.key() == *key)
    }

    /// Adds `key`, and remembers it.
    ///
    /// # Errors
    ///
    /// Returns an error if a key with its public key or its descriptor is
    /// known, or there are too many.
    pub fn add(&mut self, key: DerivedKey) -> Result<()> {
        ensure!(
            !self.known.iter().any(|known| known.public == key.public
                || (known.credential == key.credential && known.descriptor == key.descriptor)),
            "a derived key with this public key or descriptor is known"
        );
        ensure!(
            self.known.len() < MAX_KEYS,
            "skagent knows {MAX_KEYS} derived keys already"
        );
        self.known.push(key);
        self.save();
        Ok(())
    }

    /// Writes the keys down, if there is a file. A failure only costs the
    /// memory across restarts, with a warning.
    fn save(&self) {
        let Some(file) = &self.file else {
            return;
        };
        if let Err(error) = write_remembered(file, &self.known) {
            tracing::warn!(
                file = %file.display(),
                error = %format!("{error:#}"),
                "can't remember the derived SSH keys"
            );
        }
    }
}

/// Where derived keys are remembered: `$XDG_STATE_HOME/skagent/ssh.toml`,
/// else `$HOME/.local/state/…`.
///
/// # Errors
///
/// Returns an error if neither variable gives an absolute path.
pub fn default_ssh_path(xdg_state_home: Option<&OsStr>, home: Option<&OsStr>) -> Result<PathBuf> {
    state_files::state_path(DEFAULT_SSH_NAME, xdg_state_home, home)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RememberedFile {
    #[serde(default)]
    key: Vec<Remembered>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Remembered {
    credential: String,
    credential_key: String,
    public_key: String,
    comment: String,
}

fn read_remembered(file: &Path) -> Result<Vec<DerivedKey>> {
    let Some(text) = state_files::read(file)? else {
        return Ok(Vec::new());
    };
    let parsed: RememberedFile =
        toml::from_str(&text).with_context(|| format!("parsing {}", file.display()))?;
    ensure!(
        parsed.key.len() <= MAX_KEYS,
        "{} holds more than {MAX_KEYS} keys",
        file.display()
    );
    let mut known = DerivedKeys::default();
    for remembered in parsed.key {
        let credential =
            SshCredential::new(parse_hex(&remembered.credential, 1024).context("credential id")?)?;
        let credential_key: [u8; AGE_PUBLIC_KEY_BYTES] =
            parse_hex(&remembered.credential_key, AGE_PUBLIC_KEY_BYTES)
                .context("credential key")?
                .try_into()
                .map_err(|_short: Vec<u8>| anyhow!("a credential key has 32 bytes"))?;
        let public = PublicKey::from_openssh(&remembered.public_key).context("public key")?;
        let KeyData::Ed25519(public) = public.key_data() else {
            bail!("{} holds a derived key that isn't Ed25519", file.display());
        };
        let (descriptor, user) = Descriptor::from_comment(&remembered.comment)?;
        known.add(DerivedKey::new(
            (credential, credential_key),
            descriptor,
            *public,
            user.map(str::to_owned),
        )?)?;
    }
    Ok(known.known)
}

/// Replaces `file` with `known`.
fn write_remembered(file: &Path, known: &[DerivedKey]) -> Result<()> {
    let mut text = HEADER.to_owned();
    for key in known {
        let public = PublicKey::new(key.key_data(), "")
            .to_openssh()
            .context("encoding a derived key's public key")?;
        write!(
            text,
            "\n[[key]]\ncredential = \"{}\"\ncredential-key = \"{}\"\npublic-key = {}\ncomment = {}\n",
            hex(key.credential.id()),
            hex(&key.credential_key),
            toml_string(&public),
            toml_string(&key.comment())
        )
        .context("formatting the remembered derived keys")?;
    }
    state_files::write(file, &text)
}

/// The extension `skagent ssh new` asks the agent with, on the socket for
/// skagent's own programs.
pub const NEW_EXTENSION: &str = "ssh-new@skagent";

/// The version of [`NEW_EXTENSION`]'s request and reply.
const NEW_VERSION: u8 = 1;

/// A request for a new derived key: the user's comment, if any.
///
/// # Errors
///
/// Returns an error for a comment [`check_comment`] refuses.
pub fn new_request(comment: Option<&str>) -> Result<Vec<u8>> {
    let comment = comment.unwrap_or_default();
    check_comment(comment)?;
    encode_string(comment)
}

/// The comment a request for a new derived key carries.
///
/// # Errors
///
/// Returns an error for anything but a request [`new_request`] makes.
pub fn decode_new_request(details: &[u8]) -> Result<Option<String>> {
    let comment = decode_string(details)?;
    check_comment(&comment)?;
    Ok(Some(comment).filter(|comment| !comment.is_empty()))
}

/// The reply to a request for a new derived key: its public key line.
///
/// # Errors
///
/// Returns an error if the line is too long to send.
pub fn new_reply(line: &str) -> Result<Vec<u8>> {
    encode_string(line)
}

/// The public key line a reply to a request for a new derived key carries.
///
/// # Errors
///
/// Returns an error for anything but a reply [`new_reply`] makes.
pub fn decode_new_reply(details: &[u8]) -> Result<String> {
    decode_string(details)
}

/// A version byte and one string with its length, as a big-endian u32.
fn encode_string(text: &str) -> Result<Vec<u8>> {
    let length = u32::try_from(text.len()).context("a string too long to send")?;
    let mut bytes = vec![NEW_VERSION];
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(text.as_bytes());
    Ok(bytes)
}

/// The string [`encode_string`] encoded, and nothing after it.
fn decode_string(bytes: &[u8]) -> Result<String> {
    let (&version, rest) = bytes.split_first().context("an empty message")?;
    ensure!(version == NEW_VERSION, "version {version} isn't known");
    let (length, text) = rest
        .split_first_chunk::<4>()
        .context("a message cut short")?;
    let length = usize::try_from(u32::from_be_bytes(*length)).context("a length out of range")?;
    ensure!(text.len() == length, "a message of the wrong length");
    String::from_utf8(text.to_vec()).context("a message that isn't UTF-8")
}
