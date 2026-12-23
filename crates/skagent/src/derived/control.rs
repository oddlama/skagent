//! Typed payloads of the local control protocol's derived SSH operations.
use super::descriptor::{
    DERIVATION_ID_BYTES, DerivationId, MAX_COMMENT_BYTES, Mode, Policy, Recovery, check_comment,
    check_line,
};
use crate::state_files::hex;
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use skagent_core::seed::KeyType;
use skagent_tpm::NoSecureBoot;
use std::fmt;
use std::str::FromStr;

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

const NO_SECURE_BOOT: &str = "no-secure-boot";
const UNKNOWN_SECURE_BOOT: &str = "unknown-secure-boot";
const UNMEASURED: &str = "unmeasured-pcr";
const NEED_LINE: &str = "need-public-key";
const DIFFERENT_KEY: &str = "different-public-key";
const AMBIGUOUS: &str = "ambiguous-descriptor";
const MISSING_CREDENTIAL: &str = "missing-credential";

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
            skagent_core::display::shown(
                &self.security_key,
                skagent_core::display::MAX_COMMENT_CHARS
            )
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
        (Mode::Portable, _) => encode_strings(&[policy, comment, key_type]),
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
    /// Several credentials share this descriptor.
    Ambiguous,
    /// The selected device cannot derive any SSH key.
    MissingCredential,
}

impl RecoveryRefusal {
    pub(crate) fn reply(self) -> Result<Vec<u8>> {
        encode_string(match self {
            Self::NeedLine => NEED_LINE,
            Self::DifferentKey => DIFFERENT_KEY,
            Self::Ambiguous => AMBIGUOUS,
            Self::MissingCredential => MISSING_CREDENTIAL,
        })
    }
}

impl fmt::Display for RecoveryRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Ambiguous => "several credentials share this descriptor; supply the complete public key line",
            Self::MissingCredential => "no SSH derivation credential on this device; use the original security key",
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
        [status] if status == AMBIGUOUS => Err(RecoveryRefusal::Ambiguous.into()),
        [status] if status == MISSING_CREDENTIAL => Err(RecoveryRefusal::MissingCredential.into()),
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
/// longest descriptor and comment. An `ssh-mldsa87-p384` line has 3641
/// bytes before its comment, a descriptor at most
/// [`super::descriptor::MAX_DESCRIPTOR_BYTES`], a comment [`MAX_COMMENT_BYTES`].
pub const MAX_RECOVERY_BYTES: usize = 4096;

/// A request to unlock the key `key` names ([`super::store::DerivedKeys::named`]), or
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
