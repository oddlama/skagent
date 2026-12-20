//! SSH keys derived from a security key (`docs/ssh-derived.md`): each from
//! the answer of the security key's `skagent:ssh` credential for a salt of
//! its own, with the PIN and a touch. The agent makes these keys and never
//! takes or gives one: nothing here reads or writes a private key.
//!
//! ```text
//! id   = 16 random bytes, drawn when the key is made
//! salt = SHA-256("skagent/ssh/v1/<policy>/" ‖ hex(id))                   ssh-ed25519
//! salt = SHA-256("skagent/ssh/v1/<policy>/mldsa44-ed25519/" ‖ hex(id))   ssh-mldsa44-ed25519
//! out  = hmac-secret(salt)                  the PIN and a touch
//! seed = HKDF-SHA-256(ikm = out, salt = "", info = "skagent/ssh/v1/<type>")
//! ```
//!
//! A per-host key chains this machine's TPM into the salt and mixes it into
//! the seed ([`MachineKey`]), the type in both labels as above, `<mode>`
//! `host` or `host-any-boot`:
//!
//! ```text
//! s    = HMAC_TPM("skagent/ssh/v1/<mode>/salt/<policy>/" ‖ hex(id))   to the security key
//! m    = HMAC_TPM("skagent/ssh/v1/<mode>/mix/<policy>/" ‖ hex(id))    never crosses USB
//! out  = hmac-secret(s)
//! seed = HKDF-SHA-256(ikm = out, salt = m, info = "skagent/ssh/v1/<type>")
//! ```
//!
//! A key of the mode `host` takes the TPM's key bound to this machine's
//! Secure Boot state (PCR 7), whose value when the key was made is kept
//! with it; one of `host-any-boot` the TPM's key for any boot.
//!
//! The seed is the private key as OpenSSH keeps it: an Ed25519 seed (32
//! bytes), or ML-DSA-44's key generation seed and an Ed25519 seed (64 bytes,
//! one expansion). The labels decide every public key: once a key exists on
//! a real security key they never change (`docs/briefs/mldsa-derivation.md`).
//!
//! Known keys are remembered in `$XDG_STATE_HOME/skagent/ssh.toml`: the
//! credential's id and public key, the key's recovery descriptor, its public
//! key and comment. Nothing secret.

pub mod host_check;

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use signature::RandomizedSigner as _;
use signature::Signer as _;
use skagent_fido::{AGE_PUBLIC_KEY_BYTES, DERIVED_SECRET_BYTES, SSH_DERIVED_RP_ID, SshCredential};
use skagent_secret::SecretBuffer;
use skagent_tpm::{Binding, NoSecureBoot};
use ssh_agent_lib::proto::{Identity, PublicCredential};
use ssh_agent_lib::ssh_key::private::{Ed25519Keypair, MlDsa44Ed25519Keypair};
use ssh_agent_lib::ssh_key::public::KeyData;
use ssh_agent_lib::ssh_key::{HashAlg, PublicKey, Signature};
use zeroize::Zeroizing;

use crate::pin_cache::{CredentialKey, KeyId};
use crate::state_files::{self, hex, parse_hex};

/// The file's name in `$XDG_STATE_HOME/skagent`.
pub const DEFAULT_SSH_NAME: &str = "ssh.toml";

/// Most derived keys kept.
pub const MAX_KEYS: usize = 256;

/// Longest comment of a derived key, in bytes.
pub const MAX_COMMENT_BYTES: usize = 256;

/// The most the known derived keys take of a listing (the answer to
/// `REQUEST_IDENTITIES`), which ssh reads up to 256 KiB and not at all
/// beyond ([`crate::frames::fitting`]): the rest is for sk keys. A key that
/// would take more isn't made, recovered or added.
pub const MAX_LISTED_BYTES: usize = 224 * 1024;

/// The longest recovery descriptor:
/// `skagent:v1:host-any-boot:unlocked-detached:mldsa44-ed25519:` and 32 hex
/// digits. A mode, policy or type with a longer name changes it, and what
/// room a key is given in a listing.
pub const MAX_DESCRIPTOR_BYTES: usize = 91;

/// The most one derived key takes of a listing: an `ssh-mldsa44-ed25519`
/// key (its blob, 1371 bytes, as a string) with the longest descriptor
/// ([`MAX_DESCRIPTOR_BYTES`]) and comment, after a space, as a string.
pub const MAX_IDENTITY_BYTES: usize = 4 + 1371 + 4 + MAX_DESCRIPTOR_BYTES + 1 + MAX_COMMENT_BYTES;

/// Bytes of a derivation id.
pub const DERIVATION_ID_BYTES: usize = 16;

/// HKDF's `info` from the security key's answer to an `ssh-ed25519` key's
/// 32-byte seed.
const ED25519_INFO: &[u8] = b"skagent/ssh/v1/ed25519";

/// HKDF's `info` from the security key's answer to an `ssh-mldsa44-ed25519`
/// key's 64 bytes: ML-DSA-44's key generation seed, then an Ed25519 seed.
const MLDSA44_ED25519_INFO: &[u8] = b"skagent/ssh/v1/mldsa44-ed25519";

/// The most bytes a seed has: an `ssh-mldsa44-ed25519` key's.
const MAX_SEED_BYTES: usize = 64;

/// What every salt label starts with.
const SALT_PREFIX: &str = "skagent/ssh/v1/";

/// What the labels of a per-host key's salt and mix start with, which the
/// TPM answers: a key bound to the Secure Boot state.
const HOST_PREFIXES: (&str, &str) = ("skagent/ssh/v1/host/salt/", "skagent/ssh/v1/host/mix/");

/// The same for a per-host key of any boot.
const HOST_ANY_BOOT_PREFIXES: (&str, &str) = (
    "skagent/ssh/v1/host-any-boot/salt/",
    "skagent/ssh/v1/host-any-boot/mix/",
);

/// The bytes of a salt, and of a per-host key's mix.
const SALT_BYTES: usize = 32;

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
    /// The first use from this machine (or `skagent ssh unlock`) derives
    /// the key and holds it, on a prompt that says so; then it signs what
    /// the prompt named without a touch until the unlock ends
    /// ([`crate::unlocked`]), unplugging its security key included.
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

/// What a derived key is on the wire, which is part of the key: another type
/// is another salt, and so another key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyType {
    /// `ssh-ed25519`, which every server takes.
    Ed25519,
    /// `ssh-mldsa44-ed25519`, OpenSSH's post-quantum composite of ML-DSA-44
    /// and Ed25519.
    MlDsa44Ed25519,
}

impl Descriptor {
    /// What kind of key it describes, as the popup shows it: its type,
    /// whether it is post-quantum, bound to this machine, and its policy.
    #[must_use]
    pub fn shown_kind(&self) -> skagent_popup::KeyKind {
        skagent_popup::KeyKind {
            algorithm: self.key_type.ssh_name().to_owned(),
            post_quantum: self.key_type == KeyType::MlDsa44Ed25519,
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

impl KeyType {
    /// Every type, in the order they are offered.
    pub const ALL: [Self; 2] = [Self::Ed25519, Self::MlDsa44Ed25519];

    /// Its name in `--type`, salts and descriptors.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa44Ed25519 => "mldsa44-ed25519",
        }
    }

    /// Its name on the wire and in public key lines.
    #[must_use]
    pub fn ssh_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::MlDsa44Ed25519 => "ssh-mldsa44-ed25519",
        }
    }

    /// The type of `key`, if a derived key can be of it.
    #[must_use]
    pub fn of(key: &KeyData) -> Option<Self> {
        match key {
            KeyData::Ed25519(_) => Some(Self::Ed25519),
            KeyData::MlDsa44Ed25519(_) => Some(Self::MlDsa44Ed25519),
            _ => None,
        }
    }

    /// HKDF's `info` for its seed.
    fn info(self) -> &'static [u8] {
        match self {
            Self::Ed25519 => ED25519_INFO,
            Self::MlDsa44Ed25519 => MLDSA44_ED25519_INFO,
        }
    }

    /// Bytes of its seed, the private key as OpenSSH keeps it.
    fn seed_bytes(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa44Ed25519 => MAX_SEED_BYTES,
        }
    }
}

impl fmt::Display for KeyType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

impl FromStr for KeyType {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|key_type| key_type.label() == text)
            .with_context(|| format!("{text:?} is no type of a derived key"))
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
                "For backup, add a key from a second security key to your servers and test it."
            }
            Self::Host | Self::HostAnyBoot => {
                "Keep a tested way in that doesn't depend on this TPM or this security key. \
                Use a portable key on a second security key if allowed, or a second authorized machine with its own security key."
            }
        }
    }

    /// What the labels of the salt and the mix start with, for a per-host
    /// key.
    fn host_prefixes(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Portable => None,
            Self::Host => Some(HOST_PREFIXES),
            Self::HostAnyBoot => Some(HOST_ANY_BOOT_PREFIXES),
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

/// The PCR a key of the mode `host` is bound to (PCR 7, the Secure Boot
/// state; another only with `--tpm-boot-pcr-for-tests`) and the value it
/// held when the key was made: what the TPM's key for it is made from, and
/// what tells a changed boot state before anything else is asked. Not
/// secret; kept with the key in `ssh.toml`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BootState {
    /// The PCR's index.
    pub pcr: u8,
    /// Its value.
    pub value: [u8; 32],
}

impl fmt::Debug for BootState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "BootState(PCR {}: {})",
            self.pcr,
            hex(&self.value)
        )
    }
}

/// A key bound to the boot state of another PCR than this agent binds keys
/// to: one made with `--tpm-boot-pcr-for-tests`, bound to nothing, which
/// only an agent with the same override uses. Nothing was asked of the
/// TPM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtherBootPcr {
    /// The PCR the key is bound to.
    pub key: u8,
    /// The PCR this agent binds keys to.
    pub agent: u8,
}

impl fmt::Display for OtherBootPcr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the key is bound to PCR {}, and this agent binds per-host keys to PCR {}: a key made \
             with --tpm-boot-pcr-for-tests is bound to nothing and works only with the same \
             override",
            self.key, self.agent
        )
    }
}

impl std::error::Error for OtherBootPcr {}

/// What a machine adds to its per-host keys: HMAC-SHA-256 under a key that
/// only its TPM computes (`skagent_tpm::Tpm`; a stand-in in tests), for
/// any boot or bound to its boot state.
pub trait MachineKey: Send + Sync + fmt::Debug {
    /// The HMAC of each of `labels`, in their order, 32 bytes each, under
    /// the key for `binding`, and the boot state it is bound to.
    ///
    /// # Errors
    ///
    /// Returns an error if the machine can't be asked, or isn't in the
    /// boot state `binding` expects (`skagent_tpm::BootStateChanged`), or
    /// is to make a key bound to a boot state without Secure Boot
    /// (`skagent_tpm::NoSecureBoot`).
    fn hmacs(&self, labels: &[&[u8]], binding: Binding) -> Result<skagent_tpm::Answers>;

    /// The PCR keys bound to the boot state are bound to: 7, the Secure
    /// Boot state.
    fn boot_pcr(&self) -> u8;
}

impl MachineKey for skagent_tpm::Tpm {
    fn hmacs(&self, labels: &[&[u8]], binding: Binding) -> Result<skagent_tpm::Answers> {
        skagent_tpm::Tpm::hmacs(self, labels, binding)
    }

    fn boot_pcr(&self) -> u8 {
        skagent_tpm::Tpm::boot_pcr(self).index()
    }
}

/// What a key's derivation needs besides its security key.
pub struct Inputs {
    /// What the security key is asked for: the SHA-256 of the key's label,
    /// or for a per-host key the TPM's HMAC of its salt label.
    pub salt: Zeroizing<[u8; SALT_BYTES]>,
    /// For a per-host key: the TPM's HMAC of its mix label, HKDF's salt,
    /// which never leaves this machine.
    pub mix: Option<SecretBuffer>,
    /// For a key bound to the boot state: the value of the PCR it is bound
    /// to, which the TPM answered under.
    pub boot: Option<BootState>,
}

impl fmt::Debug for Inputs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Inputs")
            .field("salt", &"<redacted>")
            .field("mix", &self.mix)
            .field("boot", &self.boot)
            .finish()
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

    /// What the key's labels end with, after their prefix: `<policy>/`,
    /// `<type>/` for a type other than `ssh-ed25519`, so that two types of
    /// one id never share the security key's answer, and `hex(id)`.
    fn label(&self, prefix: &str) -> String {
        let mut label = format!("{prefix}{}/", self.policy.label());
        if self.key_type != KeyType::Ed25519 {
            label.push_str(self.key_type.label());
            label.push('/');
        }
        label.push_str(&self.id.to_string());
        label
    }

    /// What deriving the key needs besides its security key. A portable
    /// key's salt is `SHA-256("skagent/ssh/v1/<policy>/[<type>/]" ‖
    /// hex(id))`. A per-host key's salt and mix are `machine`'s HMACs of
    /// `"skagent/ssh/v1/<mode>/salt/<policy>/[<type>/]" ‖ hex(id)` and of
    /// `"skagent/ssh/v1/<mode>/mix/…"`, asked for together: for the mode
    /// `host` under the TPM's key bound to the boot state `boot` (where the
    /// key was made, if it is known; else the one the machine is in), for
    /// `host-any-boot` under its key for any boot.
    ///
    /// # Errors
    ///
    /// Returns an error for a per-host key without a machine to ask, a boot
    /// state for a key that isn't bound to one, or if the machine fails,
    /// isn't in the boot state `boot`, or answers something else than two
    /// HMACs.
    pub fn inputs(
        &self,
        machine: Option<&dyn MachineKey>,
        boot: Option<BootState>,
    ) -> Result<Inputs> {
        ensure!(
            boot.is_none() || self.mode == Mode::Host,
            "{self} isn't bound to a boot state"
        );
        let Some((salt, mix)) = self.mode.host_prefixes() else {
            return Ok(Inputs {
                salt: Zeroizing::new(Sha256::digest(self.label(SALT_PREFIX)).into()),
                mix: None,
                boot: None,
            });
        };
        let machine = machine
            .with_context(|| format!("{self} is a per-host key, which takes this machine's TPM"))?;
        if let Some(boot) = boot
            && boot.pcr != machine.boot_pcr()
        {
            return Err(anyhow::Error::new(OtherBootPcr {
                key: boot.pcr,
                agent: machine.boot_pcr(),
            }));
        }
        let binding = match self.mode {
            Mode::Host => Binding::Boot {
                expected: boot.map(|boot| boot.value),
            },
            Mode::Portable | Mode::HostAnyBoot => Binding::AnyBoot,
        };
        let (salt, mix) = (self.label(salt), self.label(mix));
        let answers = machine
            .hmacs(&[salt.as_bytes(), mix.as_bytes()], binding)
            .with_context(|| format!("asking this machine's TPM for {self}"))?;
        ensure!(
            answers.boot.is_some() == matches!(binding, Binding::Boot { .. }),
            "the TPM's answers are bound to another boot state than asked"
        );
        let boot = answers.boot.map(|value| BootState {
            pcr: machine.boot_pcr(),
            value,
        });
        let [salt, mix] = <[SecretBuffer; 2]>::try_from(answers.hmacs)
            .map_err(|answers| anyhow!("the TPM gave {} answers for two labels", answers.len()))?;
        ensure!(
            salt.len() == SALT_BYTES && mix.len() == SALT_BYTES,
            "the TPM's answers aren't {SALT_BYTES} bytes each"
        );
        let salt: [u8; SALT_BYTES] = salt
            .expose()
            .try_into()
            .map_err(|_short| anyhow!("a salt has {SALT_BYTES} bytes"))?;
        Ok(Inputs {
            salt: Zeroizing::new(salt),
            mix: Some(mix),
            boot,
        })
    }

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

/// The private key of a derived key, in locked memory, for as long as one
/// signature takes, or an unlock or a batch keeps it: an `ssh-ed25519`
/// key's 32-byte seed, or an `ssh-mldsa44-ed25519` key's 64 bytes, which
/// are OpenSSH's private key (ML-DSA-44's key generation seed, then an
/// Ed25519 seed).
///
/// Locked memory holds the seed only. Deriving it and signing with it pass
/// it through ordinary memory. Wiped on drop for certain, where a buffer is
/// skagent's or a type wipes itself: the HKDF output (`Zeroizing`), the key
/// pair `ssh-key` builds for one signature (its own `Drop`, `Zeroizing` for
/// the ML-DSA seed), the ML-DSA signing key and its expanded key (`ml-dsa`'s
/// `zeroize` feature) and the signing key `ed25519-dalek` expands from a
/// seed (its `zeroize` feature). The workspace turns both features on, and
/// this crate doesn't build without them. Not wiped, so best effort: what
/// `hkdf` keeps inside while it derives (its pseudorandom key, the
/// expansion blocks) and what the hash functions leave on the stack. None of
/// it is locked: it may be swapped out while it lives. No core dump has it:
/// the agent turns them off (`skagent_secret::harden_process`).
pub struct DerivedSeed {
    key_type: KeyType,
    seed: SecretBuffer,
}

// `ssh-key` signs with keys it builds from the seed for one signature, of
// `ed25519-dalek` and `ml-dsa`, which wipe themselves only with their
// `zeroize` features: `ssh-key` turns on `ml-dsa`'s and not
// `ed25519-dalek`'s, the workspace both. Without them, this doesn't build.
const _: () = {
    const fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<ed25519_dalek::SigningKey>();
    wiped_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa44>>();
    wiped_on_drop::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa44>>();
};

impl DerivedSeed {
    /// The seed of a portable key of `key_type` derived from a security
    /// key's answer `output`, see [`DerivedSeed::derive`].
    ///
    /// # Errors
    ///
    /// Returns an error where [`DerivedSeed::derive`] does.
    pub fn from_device_output(key_type: KeyType, output: &SecretBuffer) -> Result<Self> {
        Self::derive(key_type, output, None)
    }

    /// The seed of a key of `key_type` derived from a security key's answer
    /// `output`: `HKDF-SHA-256(ikm = output, salt = mix or "", info =
    /// "skagent/ssh/v1/<type>")`, as many bytes as the type's private key
    /// has. `mix`: a per-host key's ([`Inputs::mix`]).
    ///
    /// # Errors
    ///
    /// Returns an error if `output` or `mix` isn't 32 bytes, or locked
    /// memory can't be had.
    pub fn derive(
        key_type: KeyType,
        output: &SecretBuffer,
        mix: Option<&SecretBuffer>,
    ) -> Result<Self> {
        ensure!(
            output.len() == DERIVED_SECRET_BYTES,
            "a security key's answer has {DERIVED_SECRET_BYTES} bytes, not {}",
            output.len()
        );
        ensure!(
            mix.is_none_or(|mix| mix.len() == SALT_BYTES),
            "a per-host key's mix has {SALT_BYTES} bytes"
        );
        let mut expanded = Zeroizing::new([0_u8; MAX_SEED_BYTES]);
        let seed = expanded
            .get_mut(..key_type.seed_bytes())
            .context("a seed longer than any")?;
        Hkdf::<Sha256>::new(mix.map(SecretBuffer::expose), output.expose())
            .expand(key_type.info(), seed)
            .map_err(|error| anyhow!("deriving the key: {error}"))?;
        Ok(Self {
            key_type,
            seed: SecretBuffer::from_slice(seed).context("keeping the key in locked memory")?,
        })
    }

    /// The same seed in a buffer of `backend`'s memory: for an unlock, which
    /// keeps it ([`crate::unlocked`]).
    ///
    /// # Errors
    ///
    /// Returns an error if such memory can't be had.
    pub fn copy_in(&self, backend: skagent_secret::Backend) -> Result<Self> {
        SecretBuffer::from_slice_in(self.seed.expose(), backend)
            .map(|seed| Self {
                key_type: self.key_type,
                seed,
            })
            .context("keeping the key in protected memory")
    }

    /// The type of the key it is the seed of.
    #[must_use]
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// The `ssh-ed25519` key pair, for as long as it is used. Its private
    /// half is wiped when it is dropped.
    fn ed25519(&self) -> Result<Ed25519Keypair> {
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            self.seed
                .expose()
                .try_into()
                .map_err(|_short| anyhow!("an Ed25519 seed has 32 bytes"))?,
        );
        Ok(Ed25519Keypair::from_seed(&seed))
    }

    /// The `ssh-mldsa44-ed25519` key pair, for as long as it is used. Its
    /// private half is wiped when it is dropped.
    fn mldsa44_ed25519(&self) -> Result<MlDsa44Ed25519Keypair> {
        let seed: Zeroizing<[u8; MAX_SEED_BYTES]> = Zeroizing::new(
            self.seed
                .expose()
                .try_into()
                .map_err(|_short| anyhow!("an ML-DSA-44 and Ed25519 seed has 64 bytes"))?,
        );
        MlDsa44Ed25519Keypair::from_seed(&seed)
            .map_err(|error| anyhow!("making the key from its seed: {error}"))
    }

    /// The public key.
    ///
    /// # Errors
    ///
    /// Returns an error if the seed isn't its type's length.
    pub fn public_key(&self) -> Result<KeyData> {
        Ok(match self.key_type {
            KeyType::Ed25519 => KeyData::Ed25519(self.ed25519()?.public),
            KeyType::MlDsa44Ed25519 => KeyData::MlDsa44Ed25519(self.mldsa44_ed25519()?.public),
        })
    }

    /// Signs `data`, as an SSH agent does with a key of its type: an
    /// `ssh-mldsa44-ed25519` signature hedged, like OpenSSH's, with 32 bytes
    /// from the kernel for ML-DSA.
    ///
    /// # Errors
    ///
    /// Returns an error if signing fails, or the kernel gives no randomness.
    pub fn sign(&self, data: &[u8]) -> Result<Signature> {
        match self.key_type {
            KeyType::Ed25519 => self.ed25519()?.try_sign(data),
            KeyType::MlDsa44Ed25519 => self
                .mldsa44_ed25519()?
                .try_sign_with_rng(&mut getrandom::SysRng, data),
        }
        .map_err(|error| anyhow!("signing with a derived key: {error}"))
    }
}

impl fmt::Debug for DerivedSeed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "DerivedSeed({}, <redacted>)", self.key_type)
    }
}

/// An SSH key derived from a security key, as the agent knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedKey {
    credential: SshCredential,
    /// The credential's public key, which checks the security key's answers.
    credential_key: [u8; AGE_PUBLIC_KEY_BYTES],
    descriptor: Descriptor,
    /// Its public key, of the descriptor's type.
    public: KeyData,
    /// The user's comment, after the descriptor.
    comment: Option<String>,
    /// Whether a derivation showed that its credential derives it: not yet
    /// for a key a load added from the configuration, whose credential is
    /// only the one the security key listed.
    verified: bool,
    /// For a key of the mode `host`: the boot state it was made (or
    /// recovered) in, if this machine knows it. Not for one the
    /// configuration names: that one is derived in the state the machine
    /// is in.
    boot: Option<BootState>,
}

impl DerivedKey {
    /// A key derived from `credential` (whose public key is
    /// `credential_key`), described by `descriptor`, whose public key is
    /// `public`.
    ///
    /// # Errors
    ///
    /// Returns an error for a public key of another type than the
    /// descriptor's, or a comment longer than [`MAX_COMMENT_BYTES`] or with
    /// control characters.
    pub fn new(
        credential: SshCredential,
        credential_key: [u8; AGE_PUBLIC_KEY_BYTES],
        descriptor: Descriptor,
        public: KeyData,
        comment: Option<String>,
    ) -> Result<Self> {
        check_type(&public, &descriptor)?;
        if let Some(comment) = &comment {
            check_comment(comment)?;
        }
        Ok(Self {
            credential,
            credential_key,
            descriptor,
            public,
            comment: comment.filter(|comment| !comment.is_empty()),
            verified: true,
            boot: None,
        })
    }

    /// The same key, made (or recovered) in the boot state `boot`.
    ///
    /// # Errors
    ///
    /// Returns an error if the key isn't bound to a boot state.
    pub fn in_boot_state(self, boot: BootState) -> Result<Self> {
        ensure!(
            self.descriptor.mode == Mode::Host,
            "{} isn't bound to a boot state",
            self.descriptor
        );
        Ok(Self {
            boot: Some(boot),
            ..self
        })
    }

    /// The boot state it was made in, for a key bound to one, where it is
    /// known.
    #[must_use]
    pub fn boot(&self) -> Option<BootState> {
        self.boot
    }

    /// The same key, not yet shown to be derived from its credential: one a
    /// load adds from the configuration.
    #[must_use]
    pub fn unverified(self) -> Self {
        Self {
            verified: false,
            ..self
        }
    }

    /// Whether a derivation showed that its credential derives it.
    #[must_use]
    pub fn verified(&self) -> bool {
        self.verified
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

    /// Its public key.
    #[must_use]
    pub fn public(&self) -> &KeyData {
        &self.public
    }

    /// The public key as it appears on the wire.
    #[must_use]
    pub fn key_data(&self) -> KeyData {
        self.public.clone()
    }

    /// Whether `key` is this key.
    #[must_use]
    pub fn matches(&self, key: &KeyData) -> bool {
        *key == self.public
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

    /// What its entry takes of a listing ([`DerivedKey::identity`]).
    #[must_use]
    pub fn listed_bytes(&self) -> usize {
        use ssh_agent_lib::ssh_encoding::Encode as _;
        self.identity().encoded_len().unwrap_or(usize::MAX)
    }

    /// The `REQUEST_IDENTITIES` entry for this key.
    #[must_use]
    pub fn identity(&self) -> Identity {
        Identity {
            credential: PublicCredential::Key(self.key_data()),
            comment: self.comment(),
        }
    }

    /// The public key line: `ssh-ed25519 AAAA… skagent:v1:…`, or another
    /// type's.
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

/// Checks that `public` is of the type `descriptor` names.
fn check_type(public: &KeyData, descriptor: &Descriptor) -> Result<()> {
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
/// ([`crate::display::is_hidden`]), and it is read back from the key's line,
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
        !comment.chars().any(crate::display::is_hidden),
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

/// The derived keys the agent knows.
///
/// Their file is what recovers them: a key's derivation id is random, and
/// no security key can tell it. It is never replaced by anything the agent
/// didn't read from it: a file that can't be read is left as it is, and
/// nothing changes until it can be ([`DerivedKeys::remembered_in`]). One
/// agent at a time changes it, and only what it read: a change is written
/// down before the agent makes it ([`DerivedKeys::add`],
/// [`DerivedKeys::remove`]). A removed key stays in the file, marked, so
/// that `skagent ssh recover` brings it back.
#[derive(Debug)]
pub struct DerivedKeys {
    known: Vec<DerivedKey>,
    /// Keys removed (`ssh-add -d`, `-D`), kept to recover them.
    removed: Vec<DerivedKey>,
    store: Store,
}

/// Where the derived keys are remembered.
#[derive(Debug)]
enum Store {
    /// Nowhere: the keys last as long as the agent. Only for tests
    /// ([`DerivedKeys::in_memory_for_tests`]); an agent without a place for
    /// its file gets [`Store::Unusable`].
    Memory,
    /// In `path`, which this agent alone writes while `_lock` is open
    /// ([`state_files::lock`]). `text`: what the file held when the agent
    /// last read or wrote it, `None` for no file.
    File {
        path: PathBuf,
        _lock: std::fs::File,
        text: Option<String>,
    },
    /// Nowhere, and nothing changes: `reason` says why.
    Unusable { reason: String },
}

impl Store {
    /// Writes `known` and `removed` down, before the agent's own lists
    /// change: only over what the file held when the agent last read or
    /// wrote it.
    fn write(&mut self, known: &[DerivedKey], removed: &[DerivedKey]) -> Result<()> {
        match self {
            Self::Memory => Ok(()),
            Self::Unusable { reason } => bail!("{reason}"),
            Self::File { path, text, .. } => {
                let now = state_files::read(path)?;
                ensure!(
                    now == *text,
                    "{} changed since skagent read it; it changes nothing in it until the agent is \
                     restarted",
                    path.display()
                );
                let written = remembered_text(known, removed)?;
                state_files::write(path, &written)
                    .with_context(|| format!("writing {}", path.display()))?;
                *text = Some(written);
                Ok(())
            }
        }
    }
}

impl DerivedKeys {
    /// Keys remembered nowhere, made anyway: each one is lost with the
    /// agent, and with it the only record of its derivation id. For tests
    /// only; an agent without a place for the file gets
    /// [`DerivedKeys::unavailable`], which makes none.
    #[must_use]
    pub fn in_memory_for_tests() -> Self {
        Self::kept_in(Store::Memory)
    }

    fn kept_in(store: Store) -> Self {
        Self {
            known: Vec::new(),
            removed: Vec::new(),
            store,
        }
    }

    /// The keys remembered in `file`, and remembered there from now on, by
    /// this agent alone: it holds the file's lock while it lives.
    ///
    /// A file that can't be read, or holds what skagent wouldn't have
    /// written (two public keys for one credential), is kept as it is: the
    /// agent starts without derived keys and makes none until the file is
    /// fixed or moved away and the agent restarted. While another agent
    /// holds the lock, this one signs with the keys it read and changes
    /// nothing.
    #[must_use]
    pub fn remembered_in(file: PathBuf) -> Self {
        let lock = state_files::lock(&file);
        let (known, removed, text) = match read_remembered(&file) {
            Ok(read) => read,
            Err(error) => {
                let error = format!("{error:#}");
                tracing::error!(
                    file = %file.display(),
                    %error,
                    "can't read the derived SSH keys; their file is kept as it is, and no derived \
                     key is made until it is fixed or moved away"
                );
                return Self::unavailable(format!(
                    "{} can't be read ({error}); skagent keeps it as it is and makes no derived \
                     key until it is fixed or moved away, and the agent restarted",
                    file.display()
                ));
            }
        };
        let store = match lock {
            Ok(Some(lock)) => Store::File {
                path: file,
                _lock: lock,
                text,
            },
            Ok(None) => {
                tracing::warn!(
                    file = %file.display(),
                    "another skagent holds the derived SSH keys' file: this one signs with the \
                     keys in it and changes nothing"
                );
                Store::Unusable {
                    reason: format!(
                        "another skagent holds {}; only one agent at a time changes it",
                        file.display()
                    ),
                }
            }
            Err(error) => {
                let error = format!("{error:#}");
                tracing::error!(
                    file = %file.display(),
                    %error,
                    "can't lock the derived SSH keys' file: this agent changes nothing in it"
                );
                Store::Unusable {
                    reason: format!(
                        "{} can't be locked ({error}), so skagent changes nothing in it",
                        file.display()
                    ),
                }
            }
        };
        Self {
            known,
            removed,
            store,
        }
    }

    /// No derived keys, and none can be made or changed, for `reason`: an
    /// agent with no place for their file.
    #[must_use]
    pub fn unavailable(reason: String) -> Self {
        Self {
            known: Vec::new(),
            removed: Vec::new(),
            store: Store::Unusable { reason },
        }
    }

    /// Whether a key can be added at all: the file is this agent's to
    /// change, and there is room. For a request to check before anything is
    /// asked of a security key.
    ///
    /// # Errors
    ///
    /// Returns an error naming why not.
    pub fn check_room(&self) -> Result<()> {
        self.check_room_for(MAX_IDENTITY_BYTES)
    }

    /// [`DerivedKeys::check_room`] for a key that takes `listed` bytes of a
    /// listing.
    fn check_room_for(&self, listed: usize) -> Result<()> {
        if let Store::Unusable { reason } = &self.store {
            bail!("{reason}");
        }
        ensure!(
            self.known.len().saturating_add(self.removed.len()) < MAX_KEYS,
            "skagent knows {MAX_KEYS} derived keys already, removed ones included"
        );
        self.fits_listing(listed)
    }

    /// What the known keys take of a listing.
    fn listed_bytes(&self) -> usize {
        self.known
            .iter()
            .map(DerivedKey::listed_bytes)
            .fold(0, usize::saturating_add)
    }

    /// Fails unless a key that takes `listed` bytes of a listing fits next
    /// to the known ones ([`MAX_LISTED_BYTES`]).
    fn fits_listing(&self, listed: usize) -> Result<()> {
        ensure!(
            self.listed_bytes().saturating_add(listed) <= MAX_LISTED_BYTES,
            "another derived key wouldn't fit into the listing of keys ssh reads (256 KiB, sk \
             keys included): remove one first"
        );
        Ok(())
    }

    /// Whether this agent changes the file, so that it may hold seeds:
    /// an unlocked key has to end when it is removed, which only the agent
    /// that writes its removal down can promise. Not for an agent with no
    /// place for the file, one whose file can't be read, or one another
    /// agent holds the lock of.
    #[must_use]
    pub fn owns_file(&self) -> bool {
        !matches!(self.store, Store::Unusable { .. })
    }

    /// Every key in the file: the known ones, then the removed ones.
    fn every(&self) -> impl Iterator<Item = &DerivedKey> {
        self.known.iter().chain(&self.removed)
    }

    /// The public key known for the credential `credential`, if a key
    /// derived from it is known. A credential has one: every key derived
    /// from it is checked against it ([`DerivedKeys::add`]).
    #[must_use]
    pub fn credential_key_of(
        &self,
        credential: &SshCredential,
    ) -> Option<[u8; AGE_PUBLIC_KEY_BYTES]> {
        self.every()
            .find(|known| known.credential == *credential)
            .map(|known| known.credential_key)
    }

    /// The credentials known, each once with its public key.
    #[must_use]
    pub fn credentials(&self) -> Vec<(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])> {
        let mut credentials: Vec<(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])> = Vec::new();
        for known in self.every() {
            if !credentials
                .iter()
                .any(|(credential, _)| *credential == known.credential)
            {
                credentials.push((known.credential.clone(), known.credential_key));
            }
        }
        credentials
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

    /// The known key `text` names: by its fingerprint (`SHA256:…`), its
    /// descriptor, or its public key line, whose key has to be the one the
    /// descriptor gives. An empty `text` names the one known key whose
    /// policy unlocks, if there is one alone.
    ///
    /// # Errors
    ///
    /// Returns an error if `text` names no known key, or an empty one more
    /// or less than one.
    pub fn named(&self, text: &str) -> Result<&DerivedKey> {
        let text = text.trim();
        if text.is_empty() {
            let mut unlocking = self
                .known
                .iter()
                .filter(|known| known.descriptor.policy.unlocks());
            return match (unlocking.next(), unlocking.next()) {
                (Some(only), None) => Ok(only),
                (None, _) => bail!("skagent knows no derived key that unlocks"),
                (Some(_), Some(_)) => {
                    bail!("skagent knows several keys that unlock: name one")
                }
            };
        }
        if text.starts_with("SHA256:") {
            return self
                .known
                .iter()
                .find(|known| known.fingerprint() == text)
                .with_context(|| format!("skagent knows no derived key {text}"));
        }
        let named: Recovery = text.parse()?;
        let key = self
            .known
            .iter()
            .find(|known| known.descriptor == named.descriptor)
            .with_context(|| format!("skagent knows no derived key {}", named.descriptor))?;
        ensure!(
            named.public.is_none_or(|public| public == key.public),
            "the line's key isn't the one this descriptor gives"
        );
        Ok(key)
    }

    /// The keys derived from the credential `key`.
    pub fn of_credential<'a>(
        &'a self,
        key: &'a CredentialKey,
    ) -> impl Iterator<Item = &'a DerivedKey> {
        self.known.iter().filter(move |known| known.key() == *key)
    }

    /// Whether `key` can be added: see [`DerivedKeys::add`].
    ///
    /// # Errors
    ///
    /// Returns an error naming why not.
    pub fn check(&self, key: &DerivedKey) -> Result<()> {
        self.check_room_for(key.listed_bytes())?;
        self.check_consistent(key)
    }

    /// Whether `key` agrees with the keys known and removed: no public key
    /// or descriptor twice, one public key for its credential. What a file
    /// is read by, which no limit of room refuses: a file of more keys than
    /// make fits now is read whole.
    fn check_consistent(&self, key: &DerivedKey) -> Result<()> {
        ensure!(
            !self.every().any(|known| known.public == key.public
                || (known.credential == key.credential && known.descriptor == key.descriptor)),
            "a derived key with this public key or descriptor is known, or was removed; \
             `skagent ssh recover` brings a removed one back"
        );
        if let Some(known) = self.credential_key_of(&key.credential) {
            ensure!(
                known == key.credential_key,
                "the credential the key is derived from is known with another public key"
            );
        }
        Ok(())
    }

    /// Adds `key`: written down first, then known. Nothing changes if it
    /// can't be written.
    ///
    /// # Errors
    ///
    /// Returns an error if the file couldn't be read, there are too many
    /// keys, a key with its public key or its descriptor is known, its
    /// credential is known with another public key, or the file can't be
    /// written.
    pub fn add(&mut self, key: DerivedKey) -> Result<()> {
        self.check(&key)?;
        let mut staged = self.known.clone();
        staged.push(key);
        self.store
            .write(&staged, &self.removed)
            .context("remembering the new derived key; it isn't made")?;
        self.known = staged;
        Ok(())
    }

    /// Adds `keys` at once, see [`DerivedKeys::add`]: written down in one
    /// go, then known, or none of them.
    ///
    /// # Errors
    ///
    /// Returns an error where [`DerivedKeys::add`] does for any of them.
    pub fn add_all(&mut self, keys: Vec<DerivedKey>) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        self.check_room()?;
        let mut staged = Self {
            known: self.known.clone(),
            removed: self.removed.clone(),
            store: Store::Memory,
        };
        for key in keys {
            staged.check(&key)?;
            staged.known.push(key);
        }
        self.store
            .write(&staged.known, &self.removed)
            .context("remembering the derived keys; none is added")?;
        self.known = staged.known;
        Ok(())
    }

    /// Notes that a derivation of the known key `key` gave it: its
    /// credential is its. Returns whether it wasn't noted before.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be written; the key stays
    /// unverified.
    pub fn verified(&mut self, key: &KeyData) -> Result<bool> {
        let Some(position) = self
            .known
            .iter()
            .position(|known| known.matches(key) && !known.verified)
        else {
            return Ok(false);
        };
        let mut known = self.known.clone();
        if let Some(verified) = known.get_mut(position) {
            verified.verified = true;
        }
        self.store
            .write(&known, &self.removed)
            .context("remembering that the derived key is its credential's")?;
        self.known = known;
        Ok(true)
    }

    /// Lets go of the unverified key `key` whose credential derived another
    /// key: it isn't that credential's, and a load of the security key that
    /// holds it adds it again. Not kept as removed: the configuration names
    /// it still. Returns it, if it was such a key.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be written; the key stays.
    pub fn let_go(&mut self, key: &KeyData) -> Result<Option<DerivedKey>> {
        let Some(position) = self
            .known
            .iter()
            .position(|known| known.matches(key) && !known.verified)
        else {
            return Ok(None);
        };
        let mut known = self.known.clone();
        let gone = known.remove(position);
        self.store
            .write(&known, &self.removed)
            .context("letting go of a derived key that isn't its credential's")?;
        self.known = known;
        Ok(Some(gone))
    }

    /// The keys `configured` names that a load of a security key may add:
    /// those the file doesn't hold (also not as removed: the user removed
    /// those), each derived from `credential`, the one the security key
    /// holds ([`listed_credential`]), unverified. Never a per-host key: a
    /// configuration is shared by machines, and on every one but the
    /// machine that made it the key is another one; this machine's comes
    /// back with `skagent ssh recover`, which checks it against the
    /// configured line. So no per-host key is ever unverified. Only the
    /// ones that name no
    /// security key, or this one (`holds` says whether a name is this
    /// security key's), and none whose descriptor is known on this
    /// credential with another key: the security key derives that one, and
    /// the configured key isn't on it. As many as there is room for, and
    /// none where [`DerivedKeys::check_room`] says no key can be added.
    ///
    /// # Errors
    ///
    /// Returns an error if a key can't be made of what the configuration
    /// says.
    pub fn configured_additions(
        &self,
        configured: &[crate::config::ConfiguredDerived],
        credential: &SshCredential,
        credential_key: [u8; AGE_PUBLIC_KEY_BYTES],
        holds: impl Fn(&str) -> bool,
    ) -> Result<Vec<DerivedKey>> {
        if self.check_room().is_err() {
            return Ok(Vec::new());
        }
        let room = MAX_KEYS.saturating_sub(self.every().count());
        let mut listed = self.listed_bytes();
        configured
            .iter()
            .filter(|named| !named.descriptor.mode.per_host())
            .filter(|named| named.security_key.as_deref().is_none_or(&holds))
            .filter(|named| {
                !self.every().any(|known| {
                    known.public == named.public
                        || (known.credential == *credential && known.descriptor == named.descriptor)
                })
            })
            .map(|named| {
                DerivedKey::new(
                    credential.clone(),
                    credential_key,
                    named.descriptor,
                    named.public.clone(),
                    named.comment.clone(),
                )
                .map(DerivedKey::unverified)
            })
            .take(room)
            // As many as fit into a listing.
            .take_while(|key| {
                let Ok(key) = key else {
                    return true;
                };
                listed = listed.saturating_add(key.listed_bytes());
                listed <= MAX_LISTED_BYTES
            })
            .collect()
    }

    /// Removes the key whose public key is `key`: written down as removed,
    /// then no longer known. Returns it, or `None` if it isn't known.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be written: the key stays.
    pub fn remove(&mut self, key: &KeyData) -> Result<Option<DerivedKey>> {
        let Some(position) = self.known.iter().position(|known| known.matches(key)) else {
            return Ok(None);
        };
        let mut known = self.known.clone();
        let removed = known.remove(position);
        let mut staged = self.removed.clone();
        staged.push(removed.clone());
        self.store
            .write(&known, &staged)
            .context("remembering that the derived key was removed; it stays")?;
        self.known = known;
        self.removed = staged;
        Ok(Some(removed))
    }

    /// Removes every key, see [`DerivedKeys::remove`]. Returns them.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be written: every key stays.
    pub fn remove_all(&mut self) -> Result<Vec<DerivedKey>> {
        if self.known.is_empty() {
            return Ok(Vec::new());
        }
        let staged: Vec<DerivedKey> = self.removed.iter().chain(&self.known).cloned().collect();
        self.store
            .write(&[], &staged)
            .context("remembering that the derived keys were removed; they stay")?;
        self.removed = staged;
        Ok(std::mem::take(&mut self.known))
    }

    /// The removed keys, kept to recover them.
    #[must_use]
    pub fn removed(&self) -> &[DerivedKey] {
        &self.removed
    }

    /// Brings back the removed key `descriptor` describes: written down as
    /// known, then known. Returns it, or `None` if no removed key has it.
    ///
    /// # Errors
    ///
    /// Returns an error if two removed keys have it, or the file can't be
    /// written: the key stays removed.
    pub fn recover(&mut self, descriptor: &Descriptor) -> Result<Option<DerivedKey>> {
        let matching: Vec<usize> = self
            .removed
            .iter()
            .enumerate()
            .filter(|(_, removed)| removed.descriptor == *descriptor)
            .map(|(position, _)| position)
            .collect();
        let position = match matching.as_slice() {
            [] => return Ok(None),
            [only] => *only,
            _ => bail!("removed keys on different credentials have the descriptor {descriptor}"),
        };
        let mut removed = self.removed.clone();
        let recovered = removed.remove(position);
        self.fits_listing(recovered.listed_bytes())?;
        let mut known = self.known.clone();
        known.push(recovered.clone());
        self.store
            .write(&known, &removed)
            .context("remembering the recovered derived key; it stays removed")?;
        self.known = known;
        self.removed = removed;
        Ok(Some(recovered))
    }
}

/// The credential SSH keys are derived from, of those a security key
/// `listed`, if it holds one: skagent makes one, and of several takes none,
/// since nothing tells which one the keys known on this machine are derived
/// from. One `known` holds has to have the public key it holds for it.
///
/// # Errors
///
/// Returns an error for several credentials, or one known with another
/// public key.
pub fn listed_credential(
    mut listed: Vec<(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])>,
    known: &[(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])],
) -> Result<Option<(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])>> {
    ensure!(
        listed.len() <= 1,
        "the security key holds {} credentials SSH keys are derived from (relying party {}); \
         skagent makes one, and takes none of several",
        listed.len(),
        SSH_DERIVED_RP_ID
    );
    let found = listed.pop();
    if let Some((credential, credential_key)) = &found
        && let Some((_, remembered)) = known.iter().find(|(known, _)| known == credential)
        && remembered != credential_key
    {
        bail!(
            "the security key lists the credential SSH keys are derived from with another public \
             key than the one skagent knows for it; no key is made"
        );
    }
    Ok(found)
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

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RememberedFile {
    #[serde(default = "state_files::format_version")]
    version: u32,
    #[serde(default)]
    key: Vec<Remembered>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Remembered {
    credential: String,
    credential_key: String,
    public_key: String,
    comment: String,
    /// Removed, and kept to recover it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    removed: bool,
    /// Added from the configuration, and not yet derived.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unverified: bool,
    /// The PCR the boot state is of: 7, another only for tests.
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_pcr: Option<u8>,
    /// For a key bound to the boot state: the PCR's value when it was
    /// made, in hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_state: Option<String>,
}

/// The keys in `file`, known and removed, checked like keys added one by
/// one, and the file's text (`None`: no file).
fn read_remembered(file: &Path) -> Result<(Vec<DerivedKey>, Vec<DerivedKey>, Option<String>)> {
    let Some(text) = state_files::read(file)? else {
        return Ok((Vec::new(), Vec::new(), None));
    };
    let parsed: RememberedFile = state_files::parse(file, &text)?;
    ensure!(
        parsed.key.len() <= MAX_KEYS,
        "{} holds more than {MAX_KEYS} keys",
        file.display()
    );
    // Checked like keys added one by one, in a list of their own.
    let mut known = DerivedKeys::kept_in(Store::Memory);
    for remembered in parsed.key {
        let credential =
            SshCredential::new(parse_hex(&remembered.credential, 1024).context("credential id")?)?;
        let credential_key: [u8; AGE_PUBLIC_KEY_BYTES] =
            parse_hex(&remembered.credential_key, AGE_PUBLIC_KEY_BYTES)
                .context("credential key")?
                .try_into()
                .map_err(|_short: Vec<u8>| anyhow!("a credential key has 32 bytes"))?;
        let public = PublicKey::from_openssh(&remembered.public_key).context("public key")?;
        let (descriptor, user) = Descriptor::from_comment(&remembered.comment)?;
        let key = DerivedKey::new(
            credential,
            credential_key,
            descriptor,
            public.key_data().clone(),
            user.map(str::to_owned),
        )?;
        let key = if remembered.unverified {
            // Only a load adds unverified keys, and never a per-host one.
            ensure!(
                !key.descriptor.mode.per_host(),
                "a per-host key is never unverified"
            );
            key.unverified()
        } else {
            key
        };
        let key = match (&remembered.boot_state, remembered.boot_pcr) {
            (Some(boot), Some(pcr)) => {
                let value: [u8; 32] = parse_hex(boot, 32)
                    .context("boot state")?
                    .try_into()
                    .map_err(|_short: Vec<u8>| anyhow!("a boot state has 32 bytes"))?;
                ensure!(
                    skagent_tpm::Pcr::new(pcr).is_some(),
                    "a boot state of PCR {pcr}, which there is none of"
                );
                key.in_boot_state(BootState { pcr, value })?
            }
            (None, None) => key,
            _ => bail!("a boot state goes with the PCR it is of (boot-state, boot-pcr)"),
        };
        known.check_consistent(&key)?;
        if remembered.removed {
            known.removed.push(key);
        } else {
            known.known.push(key);
        }
    }
    Ok((known.known, known.removed, Some(text)))
}

/// The file that remembers `known` and `removed`.
fn remembered_text(known: &[DerivedKey], removed: &[DerivedKey]) -> Result<String> {
    let key = known
        .iter()
        .map(|key| (key, false))
        .chain(removed.iter().map(|key| (key, true)))
        .map(|(key, removed)| {
            Ok(Remembered {
                credential: hex(key.credential.id()),
                credential_key: hex(&key.credential_key),
                public_key: PublicKey::new(key.key_data(), "")
                    .to_openssh()
                    .context("encoding a derived key's public key")?,
                comment: key.comment(),
                removed,
                unverified: !key.verified,
                boot_pcr: key.boot.map(|boot| boot.pcr),
                boot_state: key.boot.map(|boot| hex(&boot.value)),
            })
        })
        .collect::<Result<_>>()?;
    let contents = RememberedFile {
        version: state_files::FORMAT_VERSION,
        key,
    };
    state_files::text(HEADER, &contents)
}

/// The extension `skagent ssh new` asks the agent with, on the socket for
/// skagent's own programs.
pub const NEW_EXTENSION: &str = "ssh-new@skagent";

/// The version of the requests and replies of `skagent ssh`: a version
/// byte, then a number of strings each message kind fixes, each with its
/// length as a big-endian u32.
const NEW_VERSION: u8 = 2;

/// What `skagent ssh new` asks for: everything of the key's descriptor
/// but its id, which the agent draws, and the user's comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKey {
    /// Whether this machine's TPM goes into it.
    pub mode: Mode,
    /// What it is on the wire.
    pub key_type: KeyType,
    /// What it may do.
    pub policy: Policy,
    /// The user's comment, after the descriptor.
    pub comment: Option<String>,
    /// Whether the credential SSH keys are derived from may be created on
    /// a security key that holds none: never unless asked, since it changes
    /// the security key and decides where every later key comes from.
    pub create_credential: bool,
    /// With `create_credential`: only on the plug-in a refusal named and
    /// handed this out for ([`NoCredential::permit`]), which the user
    /// confirmed creating it on.
    pub permit: Option<Permit>,
}

impl NewKey {
    /// A key of the security key alone, from the credential it holds.
    #[must_use]
    pub fn portable(key_type: KeyType, policy: Policy, comment: Option<&str>) -> Self {
        Self {
            mode: Mode::Portable,
            key_type,
            policy,
            comment: comment.map(str::to_owned),
            create_credential: false,
            permit: None,
        }
    }
}

/// What lets a request create the credential on the one plug-in a refusal
/// named: 16 random bytes the agent hands out, as 32 hex digits on the
/// wire. Compared in constant time.
#[derive(Clone)]
pub struct Permit([u8; DERIVATION_ID_BYTES]);

impl Permit {
    /// A fresh permit.
    ///
    /// # Errors
    ///
    /// Returns an error if the system has no randomness to give.
    pub fn random() -> Result<Self> {
        DerivationId::random().map(|random| Self(*random.bytes()))
    }
}

impl PartialEq for Permit {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(&self.0[..], &other.0[..]))
    }
}

impl Eq for Permit {}

impl fmt::Display for Permit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex(&self.0))
    }
}

impl fmt::Debug for Permit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Permit(<redacted>)")
    }
}

impl FromStr for Permit {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let id: DerivationId = text
            .parse()
            .context("a permit is 32 lowercase hex digits")?;
        Ok(Self(*id.bytes()))
    }
}

/// What allows creating the credential, last in a request for a new key.
const CREATE_CREDENTIAL: &str = "create-credential";

/// What a reply says when the security key holds no credential SSH keys
/// are derived from and creating one wasn't asked for.
const NO_CREDENTIAL: &str = "no-credential";

/// Risks to availability of a key made with `--host-secure-boot`.
const SECURE_BOOT_WARNING: &str = "This key needs this TPM and today's Secure Boot measurements \
    (PCR 7). Another system can have the same measurements. A Secure Boot update or clearing \
    the TPM can permanently cost you access. Keep another way in.";

/// Risks of unrestricted boot policy, shown on every `--host-any-boot` creation.
const ANY_BOOT_WARNING: &str = "This key isn't bound to this machine's Secure Boot state. \
    Anyone who boots it from a USB stick and has your security key and PIN can derive the same \
    key. It survives Secure Boot changes, but not a TPM clear.";

const NO_SECURE_BOOT: &str = "no-secure-boot";
const UNKNOWN_SECURE_BOOT: &str = "unknown-secure-boot";
const UNMEASURED: &str = "unmeasured-pcr";
const NEED_LINE: &str = "need-public-key";
const DIFFERENT_KEY: &str = "different-public-key";

/// Why the agent made no new key where the user can do something about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotMade {
    /// The security key holds no credential SSH keys are derived from.
    NoCredential(NoCredential),
    /// No usable Secure Boot measurement. Neither PIN nor touch was asked for.
    Boot(NoSecureBoot),
}

/// A security key that holds no credential SSH keys are derived from, for a
/// request that didn't ask to create one: nothing was made, nor touched
/// for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoCredential {
    /// The security key, as the popup names it.
    pub security_key: String,
    /// What lets a request create the credential on this plug-in of it,
    /// and on no other ([`NewKey::permit`]).
    pub permit: Permit,
}

impl fmt::Display for NoCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} holds no credential SSH keys are derived from, and creating one wasn't asked for \
             (repeat the same command with `--create-credential`)",
            crate::display::shown(&self.security_key, crate::display::MAX_COMMENT_CHARS)
        )
    }
}

impl std::error::Error for NoCredential {}

/// A request for the new derived key `key`: its policy and comment; then
/// its type for a portable key that isn't `ssh-ed25519`; then its type and
/// `host` for a per-host key; and where creating the credential is allowed,
/// its type, its mode and `create-credential`, and the permit that binds it
/// to one plug-in, if any. A portable `ssh-ed25519`
/// key's request is the one agents knew before there were types and
/// per-host keys; what comes after it makes those agents refuse the others.
/// Agents from before the credential needed asking for create it anyway.
///
/// # Errors
///
/// Returns an error for a comment [`check_comment`] refuses, or a permit
/// without creating.
pub fn new_request(key: &NewKey) -> Result<Vec<u8>> {
    let comment = key.comment.as_deref().unwrap_or_default();
    check_comment(comment)?;
    let (policy, key_type, mode) = (key.policy.label(), key.key_type.label(), key.mode.label());
    match (key.create_credential, &key.permit) {
        (true, Some(permit)) => {
            return encode_strings(&[
                policy,
                comment,
                key_type,
                mode,
                CREATE_CREDENTIAL,
                &permit.to_string(),
            ]);
        }
        (true, None) => {
            return encode_strings(&[policy, comment, key_type, mode, CREATE_CREDENTIAL]);
        }
        (false, Some(_)) => bail!("a permit goes with creating the credential"),
        (false, None) => {}
    }
    match (key.mode, key.key_type) {
        (Mode::Portable, KeyType::Ed25519) => encode_strings(&[policy, comment]),
        (Mode::Portable, KeyType::MlDsa44Ed25519) => encode_strings(&[policy, comment, key_type]),
        (Mode::Host | Mode::HostAnyBoot, _) => encode_strings(&[policy, comment, key_type, mode]),
    }
}

/// The key a request for a new derived key asks for.
///
/// # Errors
///
/// Returns an error for anything but a request [`new_request`] makes.
pub fn decode_new_request(details: &[u8]) -> Result<NewKey> {
    let texts = decode_string_list(details, 6)?;
    let mut create_credential = false;
    let mut permit = None;
    let (policy, comment, key_type, mode) = match texts.as_slice() {
        [policy, comment] => (policy, comment, KeyType::Ed25519, Mode::Portable),
        [policy, comment, key_type] => {
            let key_type: KeyType = key_type.parse()?;
            ensure!(
                key_type != KeyType::Ed25519,
                "a request for a portable ssh-ed25519 key doesn't name its type"
            );
            (policy, comment, key_type, Mode::Portable)
        }
        [policy, comment, key_type, mode] => {
            let mode: Mode = mode.parse()?;
            ensure!(
                mode.per_host(),
                "a request names its mode for a per-host key only"
            );
            (policy, comment, key_type.parse()?, mode)
        }
        [policy, comment, key_type, mode, create, rest @ ..] => {
            ensure!(
                create == CREATE_CREDENTIAL,
                "a request for a new key ends with {CREATE_CREDENTIAL}, if anything"
            );
            create_credential = true;
            permit = match rest {
                [] => None,
                [bound] => Some(bound.parse()?),
                _ => bail!("a request for a new key with more after its permit"),
            };
            (policy, comment, key_type.parse()?, mode.parse()?)
        }
        _ => bail!(
            "a request for a new key has its policy, its comment, maybe its type and its mode, \
             not {} strings",
            texts.len()
        ),
    };
    check_comment(comment)?;
    Ok(NewKey {
        mode,
        key_type,
        policy: policy.parse()?,
        comment: Some(comment.clone()).filter(|comment| !comment.is_empty()),
        create_credential,
        permit,
    })
}

/// The reply to a request for a new derived key: its public key line.
///
/// # Errors
///
/// Returns an error if the line is too long to send.
pub fn new_reply(line: &str) -> Result<Vec<u8>> {
    encode_string(line)
}

/// The reply to a request for a new derived key on a security key that
/// holds no credential, where creating one wasn't asked for: the security
/// key's name.
///
/// # Errors
///
/// Returns an error if it is too long to send.
pub fn no_credential_reply(missing: &NoCredential) -> Result<Vec<u8>> {
    encode_strings(&[
        NO_CREDENTIAL,
        &missing.security_key,
        &missing.permit.to_string(),
    ])
}

/// A binding refused before asking the security key, for creation or recovery.
///
/// # Errors
///
/// Never in practice; for the encoding's sake.
pub fn no_secure_boot_reply(reason: NoSecureBoot) -> Result<Vec<u8>> {
    match reason {
        NoSecureBoot::Off => encode_string(NO_SECURE_BOOT),
        NoSecureBoot::Unknown => encode_string(UNKNOWN_SECURE_BOOT),
        NoSecureBoot::Unmeasured { pcr } => encode_strings(&[UNMEASURED, &pcr.to_string()]),
    }
}

/// The two operations share successful replies and the boot-state checks.
fn key_reply(fields: &[String]) -> Result<std::result::Result<String, NoSecureBoot>> {
    match fields {
        [status] if status == NO_SECURE_BOOT => Ok(Err(NoSecureBoot::Off)),
        [status] if status == UNKNOWN_SECURE_BOOT => Ok(Err(NoSecureBoot::Unknown)),
        [status, index] if status == UNMEASURED => {
            let pcr =
                skagent_tpm::Pcr::new(index.parse().context("reading the unmeasured PCR index")?)
                    .context("invalid unmeasured PCR index")?;
            Ok(Err(NoSecureBoot::Unmeasured { pcr: pcr.index() }))
        }
        [line] => {
            check_line(line)?;
            Ok(Ok(line.clone()))
        }
        _ => bail!("not a reply to a request for an SSH key"),
    }
}

/// What a request for a new derived key came to: the new key's line, or
/// why none was made ([`NotMade`]).
///
/// # Errors
///
/// Returns an error for anything but a reply [`new_reply`],
/// [`no_credential_reply`] or [`no_secure_boot_reply`] makes.
pub fn decode_new_key_reply(details: &[u8]) -> Result<std::result::Result<String, NotMade>> {
    match decode_string_list(details, 3)?.as_slice() {
        [status, security_key, permit] if status == NO_CREDENTIAL => {
            ensure!(
                security_key.len() <= MAX_COMMENT_BYTES,
                "a security key's name of more than {MAX_COMMENT_BYTES} bytes"
            );
            Ok(Err(NotMade::NoCredential(NoCredential {
                security_key: security_key.clone(),
                permit: permit.parse()?,
            })))
        }
        fields => Ok(key_reply(fields)?.map_err(NotMade::Boot)),
    }
}

/// A descriptor names a derivation, not necessarily the same public key
/// on this machine. A recovery must have a reference and match it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RecoveryRefusal {
    /// A per-host descriptor unknown here, without a public key to compare.
    NeedLine,
    /// The line, the known key or the key actually derived don't agree.
    DifferentKey,
}

impl RecoveryRefusal {
    pub(crate) fn reply(self) -> Result<Vec<u8>> {
        encode_string(match self {
            Self::NeedLine => NEED_LINE,
            Self::DifferentKey => DIFFERENT_KEY,
        })
    }
}

impl fmt::Display for RecoveryRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NeedLine => "this per-host descriptor isn't known here. Pass the complete public key line, including its comment, so skagent can check it is the original key",
            Self::DifferentKey => "the public keys don't match. Check the original line and security key. A per-host key also needs its original TPM and, if bound, the same Secure Boot state",
        })
    }
}

impl std::error::Error for RecoveryRefusal {}

/// The public key line restored by a recovery.
///
/// # Errors
///
/// Returns the reason if the identity couldn't be recovered, or an error
/// for anything else, including a request to create a credential.
pub fn decode_recover_reply(details: &[u8]) -> Result<String> {
    match decode_string_list(details, 2)?.as_slice() {
        [status] if status == NEED_LINE => Err(RecoveryRefusal::NeedLine.into()),
        [status] if status == DIFFERENT_KEY => Err(RecoveryRefusal::DifferentKey.into()),
        fields => Ok(key_reply(fields)??),
    }
}

/// The public key line a reply to a request for a new derived key (or a
/// recovered one) carries: one line of a derived key's type whose comment
/// is a descriptor of that type and a comment [`check_comment`] takes, as
/// the agent writes it, and nothing else.
///
/// # Errors
///
/// Returns an error for anything but a reply [`new_reply`] makes.
pub fn decode_new_reply(details: &[u8]) -> Result<String> {
    let line = decode_string(details)?;
    check_line(&line)?;
    Ok(line)
}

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

/// The extension `skagent ssh recover` asks the agent with, on the socket
/// for skagent's own programs.
pub const RECOVER_EXTENSION: &str = "ssh-recover@skagent";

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

/// A request to recover a key: a descriptor or a public key line with one.
///
/// # Errors
///
/// Returns an error for text [`Recovery`] doesn't take.
pub fn recover_request(text: &str) -> Result<Vec<u8>> {
    let _checked: Recovery = text.parse()?;
    ensure!(
        text.len() <= MAX_RECOVERY_BYTES,
        "at most {MAX_RECOVERY_BYTES} bytes"
    );
    encode_string(text.trim())
}

/// What a request to recover a key asks for.
///
/// # Errors
///
/// Returns an error for anything but a request [`recover_request`] makes.
pub fn decode_recover_request(details: &[u8]) -> Result<Recovery> {
    let text = decode_string(details)?;
    ensure!(
        text.len() <= MAX_RECOVERY_BYTES,
        "at most {MAX_RECOVERY_BYTES} bytes"
    );
    text.parse()
}

/// The longest a recovery request's text is: a public key line with the
/// longest descriptor and comment, room to spare. An `ssh-mldsa44-ed25519`
/// line has 1848 bytes before its comment, a descriptor at most
/// [`MAX_DESCRIPTOR_BYTES`], a comment [`MAX_COMMENT_BYTES`].
pub const MAX_RECOVERY_BYTES: usize = 4096;

/// The extension `skagent ssh unlock` asks the agent with, on the socket
/// for skagent's own programs.
pub const UNLOCK_EXTENSION: &str = "ssh-unlock@skagent";

/// A request to unlock the key `key` names ([`DerivedKeys::named`]), or
/// the only key that unlocks.
///
/// # Errors
///
/// Returns an error for a name longer than any.
pub fn unlock_request(key: Option<&str>) -> Result<Vec<u8>> {
    let key = key.unwrap_or_default().trim();
    ensure!(
        key.len() <= MAX_RECOVERY_BYTES,
        "at most {MAX_RECOVERY_BYTES} bytes"
    );
    encode_string(key)
}

/// What a request to unlock a key names.
///
/// # Errors
///
/// Returns an error for anything but a request [`unlock_request`] makes.
pub fn decode_unlock_request(details: &[u8]) -> Result<String> {
    let key = decode_string(details)?;
    ensure!(
        key.len() <= MAX_RECOVERY_BYTES,
        "at most {MAX_RECOVERY_BYTES} bytes"
    );
    Ok(key)
}

/// What unlocking a key came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnlockReply {
    /// How long the unlock lasts at most, unless it is used: in seconds.
    pub seconds: u64,
    /// It was unlocked by this request, rather than before.
    pub now: bool,
}

/// The reply to a request to unlock a key.
///
/// # Errors
///
/// Returns an error if it can't be encoded.
pub fn unlock_reply(reply: UnlockReply) -> Result<Vec<u8>> {
    let now = if reply.now { "now" } else { "before" };
    encode_strings(&[&reply.seconds.to_string(), now])
}

/// What a reply to a request to unlock a key says.
///
/// # Errors
///
/// Returns an error for anything but a reply [`unlock_reply`] makes.
pub fn decode_unlock_reply(details: &[u8]) -> Result<UnlockReply> {
    let [seconds, now] = decode_strings(details)?;
    let seconds = seconds
        .parse()
        .ok()
        .filter(|_| seconds.bytes().all(|byte| byte.is_ascii_digit()))
        .context("a reply without its seconds")?;
    let now = match now.as_str() {
        "now" => true,
        "before" => false,
        _ => bail!("a reply that doesn't say when the key was unlocked"),
    };
    Ok(UnlockReply { seconds, now })
}

/// A version byte and one string with its length, as a big-endian u32.
fn encode_string(text: &str) -> Result<Vec<u8>> {
    encode_strings(&[text])
}

/// The version byte, then each of `texts` with its length as a big-endian
/// u32.
fn encode_strings(texts: &[&str]) -> Result<Vec<u8>> {
    let mut bytes = vec![NEW_VERSION];
    for text in texts {
        let length = u32::try_from(text.len()).context("a string too long to send")?;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(text.as_bytes());
    }
    Ok(bytes)
}

/// The string [`encode_string`] encoded, and nothing after it.
fn decode_string(bytes: &[u8]) -> Result<String> {
    let [text] = decode_strings(bytes)?;
    Ok(text)
}

/// The `N` strings [`encode_strings`] encoded, and nothing after them.
fn decode_strings<const N: usize>(bytes: &[u8]) -> Result<[String; N]> {
    decode_string_list(bytes, N)?
        .try_into()
        .map_err(|texts: Vec<String>| anyhow!("a message of {} strings, not {N}", texts.len()))
}

/// The strings [`encode_strings`] encoded, at most `most` of them, and
/// nothing after them.
fn decode_string_list(bytes: &[u8], most: usize) -> Result<Vec<String>> {
    let (&version, mut rest) = bytes.split_first().context("an empty message")?;
    ensure!(version == NEW_VERSION, "version {version} isn't known");
    let mut texts = Vec::new();
    while !rest.is_empty() {
        ensure!(texts.len() < most, "a message with more after it");
        let (length, after) = rest
            .split_first_chunk::<4>()
            .context("a message cut short")?;
        let length =
            usize::try_from(u32::from_be_bytes(*length)).context("a length out of range")?;
        let (bytes, after) = after
            .split_at_checked(length)
            .context("a message cut short")?;
        texts.push(String::from_utf8(bytes.to_vec()).context("a message that isn't UTF-8")?);
        rest = after;
    }
    Ok(texts)
}
