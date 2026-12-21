//! Recovery descriptors and validation of public lines. No device or store access.
use crate::state_files::{hex, parse_hex};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use sha2::{Digest as _, Sha256};
use skagent_core::seed::KeyType;
use ssh_agent_lib::ssh_key::PublicKey;
use ssh_agent_lib::ssh_key::public::KeyData;
use std::fmt;
use std::str::FromStr;

/// Longest comment of a derived key, in bytes.
pub const MAX_COMMENT_BYTES: usize = 256;
/// The longest recovery descriptor:
/// `skagent:v1:host-any-boot:unlocked-detached:mldsa44-ed25519:` and 32 hex
/// digits. A mode, policy or type with a longer name changes it, and what
/// room a key is given in a listing.
pub const MAX_DESCRIPTOR_BYTES: usize = 91;
/// Bytes of a derivation id.
pub const DERIVATION_ID_BYTES: usize = 16;

/// What a recovery descriptor starts with, and its version.
const DESCRIPTOR_PREFIX: &str = "skagent:v1:";

/// What a derived key may do, which is part of the key: another policy is
/// another salt, and so another key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Policy {
    /// Every signature derives the key anew, with a touch, and keeps
    /// nothing.
    Touch,
    /// The first use from this machine (or `skagent ssh unlock`) derives
    /// the key and holds it, on a prompt that says so; then it signs what
    /// the prompt named without a touch until the unlock ends
    /// ([`skagent_core::unlocked`]), unplugging its security key included.
    Unlocked,
    /// [`Policy::Unlocked`], but unplugging the security key doesn't end
    /// the unlock. Never a default.
    UnlockedDetached,
}

impl Policy {
    /// Every policy, in the order they are offered.
    pub const ALL: [Self; 3] = [Self::Touch, Self::Unlocked, Self::UnlockedDetached];

    /// Its name in salts and descriptors.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Touch => "touch",
            Self::Unlocked => "unlocked",
            Self::UnlockedDetached => "unlocked-detached",
        }
    }

    /// Whether a key of this policy is held once unlocked.
    #[must_use]
    pub fn unlocks(self) -> bool {
        matches!(self, Self::Unlocked | Self::UnlockedDetached)
    }

    /// Whether its unlock outlasts unplugging the security key.
    #[must_use]
    pub fn detached(self) -> bool {
        self == Self::UnlockedDetached
    }
}

impl fmt::Display for Policy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

impl FromStr for Policy {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|policy| policy.label() == text)
            .with_context(|| format!("{text:?} is no policy of a derived key"))
    }
}

impl Descriptor {
    /// What kind of key it describes, as the popup shows it: its type,
    /// whether it is post-quantum, bound to this machine, and its policy.
    #[must_use]
    pub fn shown_kind(&self) -> skagent_popup::KeyKind {
        skagent_popup::KeyKind {
            algorithm: self.key_type.ssh_name().to_owned(),
            post_quantum: self.key_type.post_quantum(),
            this_machine: self.mode.per_host(),
            any_boot: self.mode == Mode::HostAnyBoot,
            touch: Some(match self.policy {
                Policy::Touch => skagent_popup::TouchPolicy::EverySignature,
                Policy::Unlocked => skagent_popup::TouchPolicy::Unlocked,
                Policy::UnlockedDetached => skagent_popup::TouchPolicy::UnlockedDetached,
            }),
        }
    }
}

/// Whether a derived key comes from the security key alone, or with a
/// machine's TPM too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// The security key alone: the same key on every machine.
    Portable,
    /// The security key and this machine's TPM, in the Secure Boot state
    /// the key was made in (PCR 7: Secure Boot's keys and databases, and
    /// the measured authorities). Made only with Secure Boot on. Another
    /// system can produce the same measurements; this isn't an OS identity.
    Host,
    /// The same in any boot of the machine: whoever boots it otherwise
    /// (from any USB stick) derives the key with the security key and its
    /// PIN. Only ever made when asked for by name.
    HostAnyBoot,
}

impl Mode {
    /// Every mode.
    pub const ALL: [Self; 3] = [Self::Portable, Self::Host, Self::HostAnyBoot];

    /// Its name in descriptors.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Portable => "portable",
            Self::Host => "host",
            Self::HostAnyBoot => "host-any-boot",
        }
    }

    /// Whether this machine's TPM goes into the key.
    #[must_use]
    pub fn per_host(self) -> bool {
        self != Self::Portable
    }

    /// Both interfaces show the same tradeoff before a per-host creation.
    #[must_use]
    pub fn creation_warning(self) -> Option<&'static str> {
        match self {
            Self::Portable => None,
            Self::Host => Some(SECURE_BOOT_WARNING),
            Self::HostAnyBoot => Some(ANY_BOOT_WARNING),
        }
    }

    /// A second security key alone doesn't cover the loss of this TPM.
    #[must_use]
    pub fn backup_advice(self) -> &'static str {
        match self {
            Self::Portable => {
                "Test an equally protected backup login on a separate security key before retiring an old key."
            }
            Self::Host | Self::HostAnyBoot => {
                "Keep a tested way in that doesn't depend on this TPM or this security key. \
                Use an equally protected key on a second authorized machine with its own security key, or a separate portable backup if policy allows."
            }
        }
    }
}

impl FromStr for Mode {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        match text {
            "portable" => Ok(Self::Portable),
            "host" => Ok(Self::Host),
            "host-any-boot" => Ok(Self::HostAnyBoot),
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

/// What recovers a derived key, in the comment of its public key:
/// `skagent:v1:<mode>:<policy>:<id>` for an `ssh-ed25519` key, as before
/// there were other types, and `skagent:v1:<mode>:<policy>:<type>:<id>` for
/// another type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Descriptor {
    /// Whether a machine's TPM goes into it.
    pub mode: Mode,
    /// What the key is on the wire.
    pub key_type: KeyType,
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
    /// A key of the security key alone, of `key_type` and `policy`, with the
    /// id `id`.
    #[must_use]
    pub fn portable(key_type: KeyType, policy: Policy, id: DerivationId) -> Self {
        Self {
            mode: Mode::Portable,
            key_type,
            policy,
            id,
        }
    }

    /// A digest of everything that makes the key: what tells two keys of
    /// one credential apart ([`skagent_core::pin_cache::KeyId`]).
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
            "{DESCRIPTOR_PREFIX}{}:{}:",
            self.mode.label(),
            self.policy.label()
        )?;
        if self.key_type != KeyType::Ed25519 {
            write!(formatter, "{}:", self.key_type.label())?;
        }
        write!(formatter, "{}", self.id)
    }
}

impl FromStr for Descriptor {
    type Err = anyhow::Error;

    /// Exactly as [`fmt::Display`] writes one: an `ssh-ed25519` key's never
    /// names its type, so that a key has one descriptor.
    fn from_str(text: &str) -> Result<Self> {
        let rest = text
            .strip_prefix(DESCRIPTOR_PREFIX)
            .context("a recovery descriptor starts with skagent:v1:")?;
        let mut parts = rest.split(':');
        let (mode, policy, key_type, id) = match (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) {
            (Some(mode), Some(policy), Some(id), None, None) => {
                (mode, policy, KeyType::Ed25519, id)
            }
            (Some(mode), Some(policy), Some(key_type), Some(id), None) => {
                let key_type: KeyType = key_type.parse()?;
                ensure!(
                    key_type != KeyType::Ed25519,
                    "an ssh-ed25519 key's recovery descriptor doesn't name its type"
                );
                (mode, policy, key_type, id)
            }
            _ => bail!(
                "a recovery descriptor is skagent:v1:<mode>:<policy>:<id>, or \
                 skagent:v1:<mode>:<policy>:<type>:<id> for a key that isn't ssh-ed25519"
            ),
        };
        Ok(Self {
            mode: mode.parse()?,
            key_type,
            policy: policy.parse()?,
            id: id.parse()?,
        })
    }
}

/// Checks that `public` is of the type `descriptor` names.
pub(super) fn check_type(public: &KeyData, descriptor: &Descriptor) -> Result<()> {
    ensure!(
        KeyType::of(public) == Some(descriptor.key_type),
        "the descriptor {descriptor} is of an {} key, and the key is an {}",
        descriptor.key_type.ssh_name(),
        public.algorithm()
    );
    Ok(())
}

/// Checks a comment a user gave a derived key: it is shown as it is, so
/// nothing in it may be hidden or change the layout around it
/// ([`skagent_core::display::is_hidden`]), and it is read back from the key's line,
/// so it has no whitespace at either end.
///
/// # Errors
///
/// Returns an error if it is too long or has such characters.
pub fn check_comment(comment: &str) -> Result<()> {
    ensure!(
        comment.len() <= MAX_COMMENT_BYTES,
        "a comment has at most {MAX_COMMENT_BYTES} bytes"
    );
    ensure!(
        !comment.chars().any(skagent_core::display::is_hidden),
        "a comment has no control, format or separator characters"
    );
    // A public key line's reader drops it at the end, and the line would
    // read back as another one.
    ensure!(
        comment.trim() == comment,
        "a comment doesn't start or end with a space"
    );
    Ok(())
}

/// Risks to availability of a key made with `--host-secure-boot`.
const SECURE_BOOT_WARNING: &str = "This key needs this TPM and today's Secure Boot measurements \
    (PCR 7). Another system can have the same measurements. A Secure Boot update or clearing \
    the TPM can permanently cost you access. Keep another way in.";

/// Risks of unrestricted boot policy, shown on every `--host-any-boot` creation.
const ANY_BOOT_WARNING: &str = "This key isn't bound to this machine's Secure Boot state. \
    Anyone who boots it from a USB stick and has your security key and PIN can derive the same \
    key. It survives Secure Boot changes, but not a TPM clear.";

/// Checks that `line` is one derived key's public key line as the agent
/// writes it: a key of a derived key's type whose comment is a descriptor
/// of that type and a comment [`check_comment`] takes. What is printed as a
/// key line, to be pasted somewhere, is this and nothing else.
///
/// # Errors
///
/// Returns an error for anything else.
pub fn check_line(line: &str) -> Result<()> {
    let public = PublicKey::from_openssh(line).context("not a public key line")?;
    let comment = public
        .comment()
        .as_str()
        .map_err(|error| anyhow::anyhow!("a comment that isn't UTF-8: {error}"))?;
    let (descriptor, user) = Descriptor::from_comment(comment)?;
    check_type(public.key_data(), &descriptor)?;
    if let Some(user) = user {
        check_comment(user)?;
    }
    ensure!(
        public.to_openssh().context("encoding the key again")? == line,
        "not one public key line as skagent writes it"
    );
    Ok(())
}

/// What `skagent ssh recover` is given: a descriptor, or a public key line
/// with one, whose key is then checked too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// The key's descriptor.
    pub descriptor: Descriptor,
    /// Its public key, of the descriptor's type, if a line was given.
    pub public: Option<KeyData>,
    /// The user's comment after the descriptor, if a line with one was
    /// given.
    pub comment: Option<String>,
}

impl FromStr for Recovery {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let text = text.trim();
        if let Ok(descriptor) = text.parse() {
            return Ok(Self {
                descriptor,
                public: None,
                comment: None,
            });
        }
        let public = PublicKey::from_openssh(text)
            .context("neither a descriptor (skagent:v1:…) nor a public key line with one")?;
        let whole = public
            .comment()
            .as_str()
            .map_err(|error| anyhow::anyhow!("a comment that isn't UTF-8: {error}"))?;
        let (descriptor, comment) = Descriptor::from_comment(whole)?;
        check_type(public.key_data(), &descriptor)?;
        if let Some(comment) = comment {
            check_comment(comment)?;
        }
        Ok(Self {
            descriptor,
            public: Some(public.key_data().clone()),
            comment: comment.map(str::to_owned),
        })
    }
}
