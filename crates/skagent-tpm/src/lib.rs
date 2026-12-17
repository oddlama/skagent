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
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    Digest, EccPoint, KeyedHashScheme, MaxBuffer, Public, PublicBuilder,
    PublicEccParametersBuilder, PublicKeyedHashParameters, SymmetricDefinition,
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
}

impl Tpm {
    /// The TPM at `tcti`.
    #[must_use]
    pub fn new(tcti: Tcti) -> Self {
        Self { tcti }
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

    /// HMAC-SHA-256 of each of `labels` under this machine's key, in one
    /// session: what the TPM answers, in locked memory.
    ///
    /// # Errors
    ///
    /// Returns an error if tpm2-tss would log (`TSS2_LOG`), there is no
    /// label or one is too long, the TPM can't be opened, its owner
    /// hierarchy wants a password, or a command fails.
    pub fn hmacs(&self, labels: &[&[u8]]) -> Result<Vec<SecretBuffer>> {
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
        let answers = ask(&mut context, buffers);
        drop(context);
        answers.with_context(|| format!("asking the TPM at {}", self.tcti))
    }
}

/// Creates the keys, asks for each HMAC, and flushes what it made.
fn ask(context: &mut Context, labels: Vec<MaxBuffer>) -> Result<Vec<SecretBuffer>> {
    let salt = context
        .execute_with_nullauth_session(|context| {
            context.create_primary(Hierarchy::Owner, salt_template()?, None, None, None, None)
        })
        .map_err(|error| owner_error("creating the session's salt key", error))?
        .key_handle;
    let session = salted_session(context, salt);
    let key = session.and_then(|session| {
        context
            .execute_with_session(Some(session), |context| {
                context.create_primary(Hierarchy::Owner, hmac_template()?, None, None, None, None)
            })
            .map_err(|error| owner_error("creating the HMAC key", error))
            .map(|created| (session, created.key_handle))
    });
    let answers = key.and_then(|(session, key)| {
        let answers = labels
            .into_iter()
            .map(|label| {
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

/// An HMAC session salted with `salt`, which encrypts the first parameter
/// of what is asked and of what the TPM answers.
fn salted_session(context: &mut Context, salt: KeyHandle) -> Result<AuthSession> {
    let session = context
        .start_auth_session(
            Some(salt),
            None,
            None,
            SessionType::Hmac,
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
/// TPM, its secret made by the TPM, used without a password and outside
/// dictionary-attack lockout, unique to skagent. The TPM derives the same
/// key from it every time; another template is another key, so it never
/// changes once a key exists on a real TPM.
///
/// # Errors
///
/// Returns an error if tss-esapi refuses the template.
pub fn hmac_template() -> tss_esapi::Result<Public> {
    let attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(true)
        .with_sign_encrypt(true)
        .build()?;
    let unique: [u8; 32] = Sha256::digest(KEY_LABEL).into();
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attributes)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(
            KeyedHashScheme::HMAC_SHA_256,
        ))
        .with_keyed_hash_unique_identifier(Digest::try_from(unique.to_vec())?)
        .build()
}

/// [`hmac_template`] as the TPM gets it (`TPM2B_PUBLIC`'s contents): what
/// a test pins.
///
/// # Errors
///
/// Returns an error if it can't be marshalled.
pub fn hmac_template_bytes() -> Result<Vec<u8>> {
    hmac_template()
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

/// Whether this process may open the TPM at [`DEFAULT_DEVICE`]: whether
/// there is one, and the user is allowed to. For offering per-host keys;
/// asking the TPM still checks everything again.
#[must_use]
pub fn usable() -> bool {
    check_access(Path::new(DEFAULT_DEVICE)).is_ok()
}

/// Fails with what the user can do if `path` can't be opened for reading
/// and writing.
fn check_access(path: &Path) -> Result<()> {
    rustix::fs::access(
        path,
        rustix::fs::Access::READ_OK | rustix::fs::Access::WRITE_OK,
    )
    .with_context(|| {
        format!(
            "can't open the TPM at {} (it has to exist, and the user be allowed to open it: \
                 on NixOS, security.tpm2.enable and the tss group)",
            path.display()
        )
    })
}

/// Fails unless `answer` is an HMAC's length: for the callers' checks.
///
/// # Errors
///
/// Returns an error naming the length.
pub fn check_hmac(answer: &SecretBuffer) -> Result<()> {
    ensure!(
        answer.len() == HMAC_BYTES,
        "an HMAC of the TPM has {HMAC_BYTES} bytes, not {}",
        answer.len()
    );
    Ok(())
}
