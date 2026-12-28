//! A machine's part of its per-host derived SSH keys
//! (`docs/ssh-derived.md`, per-host keys): HMAC-SHA-256 under a key that
//! only this machine's TPM computes.
//!
//! The key is a keyed-hash primary key of the owner hierarchy with a fixed
//! template ([`hmac_template`]). The TPM derives a primary key from the
//! hierarchy's seed and the template, the same one every time: nothing is
//! stored, and clearing the TPM, which gives the hierarchy a new seed, gives
//! another key. The HMACs go through a session salted with a P-256 primary
//! key, which encrypts what is asked and what the TPM answers: a discrete
//! TPM's bus can be read like USB. The salt key isn't checked against an
//! endorsement: it keeps a passive listener on the bus out, not a device
//! that answers in the TPM's place.
//!
//! The agent asks the TPM itself, through the kernel's resource manager
//! (`/dev/tpmrm0`): the user has to be allowed to open it (on NixOS,
//! `security.tpm2.enable` and the `tss` group).
//!
//! A key bound to the boot state ([`Binding::Boot`]) is another HMAC key:
//! its template carries a policy on the boot PCR (Secure Boot's, PCR 7, in
//! the SHA-256 bank) with the value it had when the key was made, and it is
//! used through a policy session alone. Booted otherwise (Secure Boot off,
//! other keys enrolled, another `dbx`), the TPM computes nothing for it.
//! The value isn't secret; it is remembered to tell a changed boot state
//! apart before anything else is asked ([`BootStateChanged`]).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::str::FromStr as _;

use anyhow::{Context as _, Result, anyhow, ensure};
use sha2::{Digest as _, Sha256};
use skagent_secret::SecretBuffer;
use tss_esapi::Context;
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::SessionType;
use tss_esapi::handles::{KeyHandle, ObjectHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Digest, EccPoint, KeyedHashScheme, MaxBuffer, PcrSelectSize, PcrSelectionList, PcrSlot, Public,
    PublicBuilder, PublicEccParametersBuilder, PublicKeyedHashParameters, SymmetricDefinition,
    SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::{DeviceConfig, NetworkTPMConfig, TctiNameConf};
use tss_esapi::traits::Marshall as _;

/// The kernel's resource manager for the TPM.
pub const DEFAULT_DEVICE: &str = "/dev/tpmrm0";

/// What the HMAC key's template is made unique with: another label, another
/// key. Never changes once a key exists on a real TPM.
const KEY_LABEL: &[u8] = b"skagent/ssh/v1/host/key";

/// The most bytes a label may have: the TPM's `MAX_DIGEST_BUFFER` in the PC
/// Client profile.
pub const MAX_LABEL_BYTES: usize = 1024;

/// The bytes of an HMAC-SHA-256.
pub const HMAC_BYTES: usize = 32;

/// tpm2-tss logs what it sends and receives, decrypted, while this is set.
const DEBUG_VARIABLE: &str = "TSS2_LOG";

/// How many octets a PCR selection has: what `TPM2_PolicyPCR` hashes into
/// a key's policy, so it is set, never left to the library's default. Three
/// select PCRs 0 to 23.
const SELECT: PcrSelectSize = PcrSelectSize::ThreeOctets;

/// A PCR of the SHA-256 bank a key can be bound to: one that a selection of
/// `SELECT` octets holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pcr(u8);

impl Pcr {
    /// The PCR that holds the Secure Boot state: whether it is on, the
    /// keys and databases (PK, KEK, `db`, `dbx`) and the authorities that
    /// verified what booted.
    pub const SECURE_BOOT: Self = Self(7);

    /// PCR `index`, if a selection holds it.
    #[must_use]
    pub fn new(index: u8) -> Option<Self> {
        let selectable = SELECT.as_usize().saturating_mul(8);
        (usize::from(index) < selectable).then_some(Self(index))
    }

    /// Its index.
    #[must_use]
    pub fn index(self) -> u8 {
        self.0
    }
}

/// The TPM has no SHA-256 bank of PCRs (SHA-1 only firmware): a key can't
/// be bound to its boot state.
#[derive(Debug, Clone, Copy)]
pub struct NoSha256Bank;

impl std::fmt::Display for NoSha256Bank {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "this machine's TPM has no SHA-256 bank of PCRs, which a key bound to the boot state \
             takes",
        )
    }
}

impl std::error::Error for NoSha256Bank {}

/// UEFI's variable that says whether Secure Boot is on, in efivarfs.
const SECURE_BOOT_VARIABLE: &str =
    "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// `TPM_CC_PolicyPCR`, in a policy digest.
const POLICY_PCR: u32 = 0x0000_017F;

/// What a key is bound to besides this machine's TPM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    /// Any boot of the machine: the owner hierarchy alone.
    AnyBoot,
    /// The boot state: the value the TPM's boot PCR holds. `expected`: the
    /// value a key was made under, if it is known: a TPM whose PCR holds
    /// another is asked nothing more ([`BootStateChanged`]).
    Boot {
        /// The PCR's value when the key was made.
        expected: Option<[u8; 32]>,
    },
}

/// What the TPM answered: the HMACs, in their labels' order, and the boot
/// PCR's value they are bound to, for a key bound to the boot state.
pub struct Answers {
    /// The HMACs, in locked memory.
    pub hmacs: Vec<SecretBuffer>,
    /// The boot PCR's value, for [`Binding::Boot`].
    pub boot: Option<[u8; 32]>,
}

/// The machine is in another boot state than the key was made under: its
/// boot PCR holds another value (a Secure Boot update, Secure Boot turned
/// off, keys enrolled). Nothing was asked of the TPM's key.
#[derive(Debug, Clone, Copy)]
pub struct BootStateChanged {
    /// The PCR.
    pub pcr: u8,
}

impl std::fmt::Display for BootStateChanged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.pcr == Pcr::SECURE_BOOT.index() {
            formatter.write_str(
                "this machine's Secure Boot state changed since the key was made (PCR 7 holds \
                 another value: an update of Secure Boot's databases, SBAT or the firmware, Secure \
                 Boot turned off, other keys enrolled, a system signed by another key, or a \
                 device the firmware checks at boot, a dock say, plugged in or out)",
            )
        } else {
            write!(
                formatter,
                "this machine's boot state changed since the key was made (PCR {} holds another \
                 value)",
                self.pcr
            )
        }
    }
}

impl std::error::Error for BootStateChanged {}

/// Why this boot cannot be used to enroll a PCR-bound key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoSecureBoot {
    /// UEFI reports Secure Boot disabled, regardless of the PCR value.
    Off,
    /// The EFI variable was missing, unreadable or malformed.
    Unknown,
    /// The boot PCR holds its reset value, 32 zeros, in this boot.
    Unmeasured {
        /// The PCR.
        pcr: u8,
    },
}

impl std::fmt::Display for NoSecureBoot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off => formatter.write_str("Secure Boot is disabled"),
            Self::Unknown => write!(
                formatter,
                "can't verify Secure Boot: {SECURE_BOOT_VARIABLE} is missing, unreadable or invalid"
            ),
            Self::Unmeasured { pcr } => write!(
                formatter,
                "the firmware measured nothing into PCR {pcr} (it holds its reset value), so a \
                 key can't be bound to this machine's boot state: turn the TPM's measurements on \
                 in the firmware's setup"
            ),
        }
    }
}

impl std::error::Error for NoSecureBoot {}

/// What UEFI reports about Secure Boot. Only a positive reading permits
/// enrollment. An unavailable reading is not evidence that it is disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureBoot {
    /// UEFI reports that Secure Boot is on.
    Enabled,
    /// UEFI reports that Secure Boot is off.
    Disabled,
    /// No usable reading, including on machines without UEFI.
    Unknown,
}

impl SecureBoot {
    /// An efivarfs record: four bytes of attributes and exactly one boolean.
    #[must_use]
    pub fn from_variable(record: Option<&[u8]>) -> Self {
        match record {
            Some([_, _, _, _, 1]) => Self::Enabled,
            Some([_, _, _, _, 0]) => Self::Disabled,
            _ => Self::Unknown,
        }
    }

    /// # Errors
    ///
    /// Refuses both a negative reading and a missing one, distinguishing them.
    pub fn require_enabled(self) -> Result<(), NoSecureBoot> {
        match self {
            Self::Enabled => Ok(()),
            Self::Disabled => Err(NoSecureBoot::Off),
            Self::Unknown => Err(NoSecureBoot::Unknown),
        }
    }
}

/// Secure Boot for this boot, from UEFI's `SecureBoot` variable.
#[must_use]
pub fn secure_boot() -> SecureBoot {
    SecureBoot::from_variable(std::fs::read(SECURE_BOOT_VARIABLE).ok().as_deref())
}

/// Where the TPM is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tcti {
    /// A device node: [`DEFAULT_DEVICE`].
    Device(PathBuf),
    /// swtpm's TPM 2.0 simulator on a TCP port of this machine: for tests.
    Swtpm(u16),
}

impl Tcti {
    fn name_conf(&self) -> Result<TctiNameConf> {
        Ok(match self {
            Self::Device(path) => {
                let path = path
                    .to_str()
                    .with_context(|| format!("{} isn't UTF-8", path.display()))?;
                TctiNameConf::Device(
                    DeviceConfig::from_str(path)
                        .map_err(|error| anyhow!("the TPM's device {path}: {error}"))?,
                )
            }
            Self::Swtpm(port) => TctiNameConf::Swtpm(
                NetworkTPMConfig::from_str(&format!("host=127.0.0.1,port={port}"))
                    .map_err(|error| anyhow!("swtpm's address: {error}"))?,
            ),
        })
    }
}

impl std::fmt::Display for Tcti {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Device(path) => write!(formatter, "{}", path.display()),
            Self::Swtpm(port) => write!(formatter, "swtpm on port {port}"),
        }
    }
}

/// A machine's TPM, opened for each request and closed after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpm {
    tcti: Tcti,
    /// The PCR keys bound to the boot state are bound to.
    boot_pcr: Pcr,
}

impl Tpm {
    /// The TPM at `tcti`, binding keys to the boot state of
    /// [`Pcr::SECURE_BOOT`].
    #[must_use]
    pub fn new(tcti: Tcti) -> Self {
        Self {
            tcti,
            boot_pcr: Pcr::SECURE_BOOT,
        }
    }

    /// The same, binding keys to the boot state of PCR `pcr` instead: for
    /// tests, on machines without Secure Boot (the resettable PCR 16).
    /// Secure Boot isn't asked for then.
    #[must_use]
    pub fn bound_to_pcr(mut self, pcr: Pcr) -> Self {
        self.boot_pcr = pcr;
        self
    }

    /// The PCR keys bound to the boot state are bound to.
    #[must_use]
    pub fn boot_pcr(&self) -> Pcr {
        self.boot_pcr
    }

    /// The TPM behind the kernel's resource manager, [`DEFAULT_DEVICE`].
    #[must_use]
    pub fn device() -> Self {
        Self::new(Tcti::Device(PathBuf::from(DEFAULT_DEVICE)))
    }

    /// Where it is.
    #[must_use]
    pub fn tcti(&self) -> &Tcti {
        &self.tcti
    }

    /// HMAC-SHA-256 of each of `labels` under this machine's key for
    /// `binding`, in one session: what the TPM answers, in locked memory,
    /// and for a key bound to the boot state the boot PCR's value.
    ///
    /// # Errors
    ///
    /// Returns an error if tpm2-tss would log (`TSS2_LOG`), there is no
    /// label or one is too long, the TPM can't be opened, its owner
    /// hierarchy wants a password, a command fails, or the boot PCR holds
    /// another value than `binding` expects ([`BootStateChanged`]). A key
    /// bound to the Secure Boot state that no value is expected for (it is
    /// made, or recovered) is refused without Secure Boot ([`NoSecureBoot`]),
    /// before the TPM is opened. An unmeasured PCR is refused after reading it.
    pub fn hmacs(&self, labels: &[&[u8]], binding: Binding) -> Result<Answers> {
        if binding == (Binding::Boot { expected: None }) && self.boot_pcr == Pcr::SECURE_BOOT {
            secure_boot().require_enabled()?;
        }
        ensure_debug_off()?;
        ensure!(!labels.is_empty(), "no label to ask the TPM for");
        let buffers = labels
            .iter()
            .map(|label| {
                ensure!(
                    !label.is_empty() && label.len() <= MAX_LABEL_BYTES,
                    "a label for the TPM has 1 to {MAX_LABEL_BYTES} bytes"
                );
                MaxBuffer::try_from(label.to_vec())
                    .map_err(|error| anyhow!("a label for the TPM: {error}"))
            })
            .collect::<Result<Vec<MaxBuffer>>>()?;
        if let Tcti::Device(path) = &self.tcti {
            check_access(path)?;
        }
        let mut context = Context::new(self.tcti.name_conf()?)
            .map_err(|error| anyhow!("opening the TPM at {}: {error}", self.tcti))?;
        let answers = match binding {
            Binding::AnyBoot => {
                ask(&mut context, buffers, None).map(|hmacs| Answers { hmacs, boot: None })
            }
            Binding::Boot { expected } => {
                bound_to_boot(&mut context, buffers, self.boot_pcr, expected)
            }
        };
        drop(context);
        answers.with_context(|| format!("asking the TPM at {}", self.tcti))
    }
}

/// [`ask`] with the key bound to PCR `pcr` holding `expected`, where that
/// is known, else the value it holds now, which has to be one the firmware
/// measured something into ([`NoSecureBoot::Unmeasured`]). Another value now is refused
/// twice: here, saying why, and by the TPM, whose policy session can't be
/// satisfied for the key made from `expected` (if the PCR changes after it
/// was read).
fn bound_to_boot(
    context: &mut Context,
    labels: Vec<MaxBuffer>,
    pcr: Pcr,
    expected: Option<[u8; 32]>,
) -> Result<Answers> {
    let value = read_pcr(context, pcr)?;
    if expected.is_none() && value == [0; 32] {
        return Err(anyhow::Error::new(NoSecureBoot::Unmeasured {
            pcr: pcr.index(),
        }));
    }
    let bound_to = expected.unwrap_or(value);
    if bound_to != value {
        return Err(anyhow::Error::new(BootStateChanged { pcr: pcr.index() }));
    }
    let hmacs = ask(context, labels, Some((pcr, bound_to)))?;
    Ok(Answers {
        hmacs,
        boot: Some(bound_to),
    })
}

/// PCR `pcr`'s value in the SHA-256 bank.
fn read_pcr(context: &mut Context, pcr: Pcr) -> Result<[u8; 32]> {
    let index = pcr.index();
    let selection = pcr_selection(pcr)?;
    let (_, _, values) = context
        .pcr_read(selection)
        .map_err(|error| anyhow!("reading PCR {index}: {error}"))?;
    let value = values
        .value()
        .first()
        .ok_or_else(|| anyhow::Error::new(NoSha256Bank))?;
    value
        .value()
        .try_into()
        .map_err(|_| anyhow!("PCR {index} of the SHA-256 bank isn't 32 bytes"))
}

/// PCR `pcr` of the SHA-256 bank, as the TPM selects it: in [`SELECT`]
/// octets, as [`boot_policy`] hashes it.
fn pcr_selection(pcr: Pcr) -> Result<PcrSelectionList> {
    let index = pcr.index();
    let slot = 1_u32
        .checked_shl(u32::from(index))
        .and_then(|bit| PcrSlot::try_from(bit).ok())
        .with_context(|| format!("there is no PCR {index}"))?;
    PcrSelectionList::builder()
        .with_size_of_select(SELECT)
        .with_selection(HashingAlgorithm::Sha256, &[slot])
        .build()
        .map_err(|error| anyhow!("selecting PCR {index}: {error}"))
}

/// The policy digest of `TPM2_PolicyPCR` on PCR `pcr` of the SHA-256 bank
/// holding `value`, from an empty policy: what a key bound to it carries in
/// its template, as the TPM computes it.
#[must_use]
pub fn boot_policy(pcr: Pcr, value: &[u8; 32]) -> [u8; 32] {
    // TPML_PCR_SELECTION: one selection of the SHA-256 bank (0x000B), its
    // size, and that many octets of PCR bits, as `pcr_selection` sends it.
    let index = pcr.index();
    let mut select = vec![0_u8; SELECT.as_usize()];
    if let Some(byte) = select.get_mut(usize::from(index / 8)) {
        *byte = 1 << (index % 8);
    }
    let selection = [
        &1_u32.to_be_bytes()[..],
        &0x000B_u16.to_be_bytes(),
        &[SELECT.as_u8()],
        &select,
    ]
    .concat();
    let values: [u8; 32] = Sha256::digest(value).into();
    Sha256::new()
        .chain_update([0_u8; 32])
        .chain_update(POLICY_PCR.to_be_bytes())
        .chain_update(selection)
        .chain_update(values)
        .finalize()
        .into()
}

/// Creates the keys, asks for each HMAC, and flushes what it made, also
/// when a step fails. `boot`: the key is bound to PCR `.0` holding `.1`,
/// and used through a policy session on it.
fn ask(
    context: &mut Context,
    labels: Vec<MaxBuffer>,
    boot: Option<(Pcr, [u8; 32])>,
) -> Result<Vec<SecretBuffer>> {
    let salt = context
        .execute_with_nullauth_session(|context| {
            context.create_primary(Hierarchy::Owner, salt_template()?, None, None, None, None)
        })
        .map_err(|error| owner_error("creating the session's salt key", error))?
        .key_handle;
    let session = salted_session(context, salt, SessionType::Hmac);
    let policy = boot.map(|(pcr, value)| boot_policy(pcr, &value));
    let key = session.and_then(|session| {
        context
            .execute_with_session(Some(session), |context| {
                context.create_primary(
                    Hierarchy::Owner,
                    hmac_template(policy)?,
                    None,
                    None,
                    None,
                    None,
                )
            })
            .map_err(|error| owner_error("creating the HMAC key", error))
            .map(|created| (session, created.key_handle))
            .inspect_err(|_| flush(context, ObjectHandle::from(SessionHandle::from(session))))
    });
    // A key bound to the boot state is used through a policy session on its
    // PCR, salted like the other.
    let session = key.and_then(|(session, key)| {
        if boot.is_none() {
            return Ok((session, key));
        }
        flush(context, ObjectHandle::from(SessionHandle::from(session)));
        salted_session(context, salt, SessionType::Policy)
            .map(|policy| (policy, key))
            .inspect_err(|_| flush(context, ObjectHandle::from(key)))
    });
    let answers = session.and_then(|(session, key)| {
        let answers = labels
            .into_iter()
            .map(|label| {
                if let Some((pcr, value)) = boot {
                    satisfy_boot_policy(context, session, pcr, &value)?;
                }
                let digest = context
                    .execute_with_session(Some(session), |context| {
                        context.hmac(ObjectHandle::from(key), label, HashingAlgorithm::Sha256)
                    })
                    .map_err(|error| anyhow!("the TPM's HMAC: {error}"))?;
                ensure!(
                    digest.len() == HMAC_BYTES,
                    "the TPM's HMAC has {} bytes, not {HMAC_BYTES}",
                    digest.len()
                );
                SecretBuffer::from_slice(digest.value())
                    .context("keeping the TPM's answer in locked memory")
            })
            .collect::<Result<Vec<SecretBuffer>>>();
        flush(context, ObjectHandle::from(key));
        flush(context, ObjectHandle::from(SessionHandle::from(session)));
        answers
    });
    flush(context, ObjectHandle::from(salt));
    answers
}

/// Puts the policy session `session` in the state the key bound to PCR
/// `pcr` holding `value` asks for: from the start, then `TPM2_PolicyPCR`,
/// which the TPM refuses if the PCR holds anything else now. A command the
/// session authorized leaves it to be satisfied again.
fn satisfy_boot_policy(
    context: &mut Context,
    session: AuthSession,
    pcr: Pcr,
    value: &[u8; 32],
) -> Result<()> {
    let index = pcr.index();
    let policy = PolicySession::try_from(session)
        .map_err(|error| anyhow!("not a policy session: {error}"))?;
    context
        .policy_restart(policy)
        .map_err(|error| anyhow!("restarting the policy session: {error}"))?;
    let values: [u8; 32] = Sha256::digest(value).into();
    let values = Digest::try_from(values.to_vec())
        .map_err(|error| anyhow!("PCR {index}'s digest: {error}"))?;
    context
        .policy_pcr(policy, values, pcr_selection(pcr)?)
        .map_err(|error| {
            anyhow!("PCR {index} holds another value than the key was made under: {error}")
        })
}

/// A session of `kind` salted with `salt`, which encrypts the first
/// parameter of what is asked and of what the TPM answers.
fn salted_session(
    context: &mut Context,
    salt: KeyHandle,
    kind: SessionType,
) -> Result<AuthSession> {
    let session = context
        .start_auth_session(
            Some(salt),
            None,
            None,
            kind,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .map_err(|error| anyhow!("starting a salted session: {error}"))?
        .context("the TPM started no session")?;
    let (attributes, mask) = SessionAttributesBuilder::new()
        .with_decrypt(true)
        .with_encrypt(true)
        .with_continue_session(true)
        .build();
    context
        .tr_sess_set_attributes(session, attributes, mask)
        .map_err(|error| anyhow!("encrypting the session's parameters: {error}"))?;
    Ok(session)
}

/// Flushes `handle` from the TPM; a failure is only logged: the context
/// flushes what is left when it closes.
fn flush(context: &mut Context, handle: ObjectHandle) {
    if let Err(error) = context.flush_context(handle) {
        tracing::warn!(%error, "flushing a TPM object failed");
    }
}

/// An error of a command authorized by the owner hierarchy: the likely
/// cause named.
fn owner_error(doing: &str, error: tss_esapi::Error) -> anyhow::Error {
    anyhow!(
        "{doing}: {error} (skagent uses the owner hierarchy without a password; one that has \
         one is refused)"
    )
}

/// The HMAC key's template: a keyed-hash HMAC-SHA-256 key, fixed to this
/// TPM, its secret made by the TPM, outside dictionary-attack lockout,
/// unique to skagent. Without `policy`, used without a password, in any
/// boot. With `policy` (a [`boot_policy`]), used through that policy alone:
/// never with a password, and only while the boot PCR holds the value it
/// names. The TPM derives the same key from a template every time; another
/// template is another key, so it never changes once a key exists on a
/// real TPM.
///
/// # Errors
///
/// Returns an error if tss-esapi refuses the template.
pub fn hmac_template(policy: Option<[u8; 32]>) -> tss_esapi::Result<Public> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(policy.is_none())
        .with_no_da(true)
        .with_sign_encrypt(true)
        .build()?;
    let unique: [u8; 32] = Sha256::digest(KEY_LABEL).into();
    let builder = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(
            KeyedHashScheme::HMAC_SHA_256,
        ))
        .with_keyed_hash_unique_identifier(Digest::try_from(unique.to_vec())?);
    match policy {
        Some(policy) => builder
            .with_auth_policy(Digest::try_from(policy.to_vec())?)
            .build(),
        None => builder.build(),
    }
}

/// [`hmac_template`] as the TPM gets it (`TPM2B_PUBLIC`'s contents): what
/// a test pins.
///
/// # Errors
///
/// Returns an error if it can't be marshalled.
pub fn hmac_template_bytes(policy: Option<[u8; 32]>) -> Result<Vec<u8>> {
    hmac_template(policy)
        .and_then(|template| template.marshall())
        .map_err(|error| anyhow!("marshalling the HMAC key's template: {error}"))
}

/// The salt key's template: a P-256 storage key, like the TCG's ECC storage
/// root key. Only the session's encryption depends on it.
fn salt_template() -> tss_esapi::Result<Public> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(true)
        .with_restricted(true)
        .with_decrypt(true)
        .build()?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_ecc_parameters(
            PublicEccParametersBuilder::new_restricted_decryption_key(
                SymmetricDefinitionObject::AES_128_CFB,
                EccCurve::NistP256,
            )
            .build()?,
        )
        .with_ecc_unique_identifier(EccPoint::default())
        .build()
}

/// Fails if tpm2-tss would log: with `TSS2_LOG` set, it can write what the
/// TPM answers, decrypted, to the agent's log.
///
/// # Errors
///
/// Returns an error naming the variable.
pub fn ensure_debug_off() -> Result<()> {
    ensure!(
        std::env::var_os(DEBUG_VARIABLE).is_none(),
        "{DEBUG_VARIABLE} is set: tpm2-tss would log what the TPM answers; skagent asks the TPM \
         nothing until it is unset"
    );
    Ok(())
}

/// Whether this process may open the TPM at [`DEFAULT_DEVICE`].
#[must_use]
pub fn usable() -> bool {
    device_access().is_ok()
}

/// Check permissions without opening the TPM. Asking it checks again.
///
/// # Errors
/// Returns the OS error so the wizard can distinguish a missing device
/// from a user without permission to use it.
pub fn device_access() -> std::io::Result<()> {
    read_write_access(Path::new(DEFAULT_DEVICE))
}

fn read_write_access(path: &Path) -> std::io::Result<()> {
    rustix::fs::access(
        path,
        rustix::fs::Access::READ_OK | rustix::fs::Access::WRITE_OK,
    )
    .map_err(Into::into)
}

/// Fails with what the user can do if `path` can't be opened for reading
/// and writing.
fn check_access(path: &Path) -> Result<()> {
    read_write_access(path).with_context(|| {
        format!(
            "can't open the TPM at {} (it has to exist, and the user be allowed to open it: \
                 on NixOS, security.tpm2.enable and the tss group)",
            path.display()
        )
    })
}
