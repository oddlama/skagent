//! The credential an age identity is derived from. FIDO2 has no decryption;
//! the hmac-secret extension gives a secret that never changes, and the
//! agent derives the identity's private key from it (`docs/age.md`).
//!
//! One credential per identity: discoverable, so a load finds it on any
//! machine; credProtect 3, so the key denies it exists without the PIN; and
//! with hmac-secret. Deriving always asks for a touch. Security keys refuse
//! the extension without one, and nothing here ever asks for that.
//!
//! The relying party `skagent:age` isn't `ssh:…`, so OpenSSH's tools and the
//! SSH side of `skagent load` leave these credentials alone, and it is no web
//! origin, so no browser can use them.

use std::ffi::CStr;
use std::fmt;

use anyhow::{Context as _, Result, bail, ensure};
use libfido2_sys as sys;
use skagent_secret::SecretBuffer;

use crate::error::ErrorKind;
use crate::{Device, Statement, nul_terminated_pin, raw};

/// The relying party of age credentials.
pub const AGE_RP_ID: &str = "skagent:age";
const AGE_RP_ID_C: &CStr = c"skagent:age";
/// The relying parties' name, for every one of skagent's.
const RP_NAME: &CStr = c"skagent";
const AGE_USER_NAME: &CStr = c"skagent age";

/// Bytes of a user id, which tells the credentials of one key apart.
pub const AGE_USER_ID_BYTES: usize = 16;

/// Bytes a derivation returns: one HMAC-SHA-256 output.
pub const DERIVED_SECRET_BYTES: usize = 32;

/// Bytes of an age credential's public key (Ed25519).
pub const AGE_PUBLIC_KEY_BYTES: usize = 32;

/// What a security key answered for a derivation: the secret, and what its
/// credential signed along with it. The secret arrived encrypted inside the
/// authenticator data, so the signature over it says whether the answer is
/// the one the key gave: whoever read it on the way (a relay) had to change
/// it to pass it on. Checking it takes the credential's public key, known
/// from before (`docs/ssh-derived.md`, checking a derivation).
#[derive(Debug)]
pub struct Derivation {
    /// The HMAC-SHA-256 output, decrypted.
    pub secret: SecretBuffer,
    /// The authenticator data as the credential signed it.
    pub authenticator_data: Vec<u8>,
    /// The client data hash the request sent: random, for this request.
    pub client_data_hash: [u8; 32],
    /// The credential's Ed25519 signature over both.
    pub signature: Vec<u8>,
}

impl Derivation {
    /// What the credential signed: the authenticator data, then the client
    /// data hash.
    #[must_use]
    pub fn signed_message(&self) -> Vec<u8> {
        let mut message = self.authenticator_data.clone();
        message.extend_from_slice(&self.client_data_hash);
        message
    }
}

/// What a security key answered for a confirming touch: its credential's
/// signature over a random challenge, made with the PIN verified and a
/// touch, and no secret (`docs/ssh-derived.md`, consent). It stands in for
/// the touch a derivation would take where the agent holds the key's seed.
#[derive(Debug)]
pub struct Confirmation {
    /// The authenticator data as the credential signed it.
    pub authenticator_data: Vec<u8>,
    /// The client data hash the request sent: random, for this request.
    pub client_data_hash: [u8; 32],
    /// The credential's Ed25519 signature over both.
    pub signature: Vec<u8>,
}

impl Confirmation {
    /// What the credential signed: the authenticator data, then the client
    /// data hash.
    #[must_use]
    pub fn signed_message(&self) -> Vec<u8> {
        let mut message = self.authenticator_data.clone();
        message.extend_from_slice(&self.client_data_hash);
        message
    }
}

/// `bytes` as an age credential's public key, if it is one.
fn public_key(bytes: &[u8]) -> Option<[u8; AGE_PUBLIC_KEY_BYTES]> {
    bytes.try_into().ok()
}

/// The extensions a security key has to list to hold an age credential.
const NEEDED_EXTENSIONS: [&str; 2] = ["credProtect", "hmac-secret"];

/// An age credential on one security key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AgeCredential {
    id: Vec<u8>,
}

impl AgeCredential {
    /// A credential by its id, e.g. one remembered from an earlier listing.
    ///
    /// # Errors
    ///
    /// Returns an error if `id` is empty or longer than 1024 bytes.
    pub fn new(id: Vec<u8>) -> Result<Self> {
        ensure!(
            !id.is_empty() && id.len() <= 1024,
            "an age credential id must have 1 to 1024 bytes"
        );
        Ok(Self { id })
    }

    /// The credential id.
    #[must_use]
    pub fn id(&self) -> &[u8] {
        &self.id
    }
}

impl fmt::Debug for AgeCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AgeCredential")
            .field("id", &"<redacted>")
            .finish()
    }
}

/// One of skagent's relying parties whose credentials derive secrets
/// (hmac-secret): age's, or the derived SSH keys' (`crate::ssh_derived`).
/// Their credentials are made alike: discoverable, credProtect 3,
/// hmac-secret, Ed25519, a random user id.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deriving {
    /// The relying party.
    pub(crate) rp_id: &'static CStr,
    /// Its user name on the credentials, which credential management shows.
    pub(crate) user_name: &'static CStr,
    /// What one credential is, for errors: "an age identity".
    pub(crate) what: &'static str,
}

/// The age credentials' relying party.
const AGE: Deriving = Deriving {
    rp_id: AGE_RP_ID_C,
    user_name: AGE_USER_NAME,
    what: "an age identity",
};

impl Device {
    /// Checks that this key can hold an age credential: it lists the
    /// credProtect and hmac-secret extensions and has credential management.
    ///
    /// # Errors
    ///
    /// Returns an error that names what is missing, or one with a
    /// [`crate::FidoError`] inside if the key can't be asked.
    pub fn check_age_support(&mut self) -> Result<()> {
        self.check_deriving_support(AGE)
    }

    /// The age credentials on this key, ordered by id, each with its public
    /// key. Credential management with `pin`; no touch. Credentials of the
    /// relying party that could be used without the PIN aren't ours and are
    /// left out, and so are any that aren't Ed25519.
    ///
    /// # Errors
    ///
    /// Returns an error if the key has no credential management, refuses the
    /// PIN, or the listing fails.
    pub fn age_credentials(
        &mut self,
        pin: &SecretBuffer,
    ) -> Result<Vec<(AgeCredential, [u8; AGE_PUBLIC_KEY_BYTES])>> {
        self.deriving_credentials(AGE, pin)?
            .into_iter()
            .map(|(id, key)| Ok((AgeCredential::new(id)?, key)))
            .collect()
    }

    /// Creates an age credential on this key. Needs `pin` and a touch. A
    /// fresh `user_id` adds a credential; one that the key already has under
    /// this relying party would replace that credential and destroy the
    /// identity derived from it, so callers pass random bytes.
    ///
    /// The new credential is looked up again before it is returned, with its
    /// public key, so the key is known to have stored it with credProtect 3.
    ///
    /// # Errors
    ///
    /// Returns an error if the key can't hold age credentials, refuses, or
    /// nobody touches it; see [`crate::error_kind`].
    pub fn create_age_credential(
        &mut self,
        user_id: &[u8; AGE_USER_ID_BYTES],
        pin: &SecretBuffer,
    ) -> Result<(AgeCredential, [u8; AGE_PUBLIC_KEY_BYTES])> {
        let (id, key) = self.create_deriving_credential(AGE, user_id, pin)?;
        Ok((AgeCredential::new(id)?, key))
    }

    /// Derives the secret of `credential` for `salt`: the key computes an
    /// HMAC-SHA-256 over the salt with a secret it keeps with the credential.
    /// The same salt gives the same secret, every time. Needs `pin` and a
    /// touch; blocks until touched or until the operation times out. Comes
    /// with what the credential signed, over a random client data hash, for
    /// the caller to check ([`Derivation`]).
    ///
    /// # Errors
    ///
    /// Returns an error with a [`crate::FidoError`] inside if the key
    /// refuses, e.g. because it doesn't hold the credential; see
    /// [`crate::error_kind`]. An answer the key gave without a touch or
    /// without verifying the PIN is refused too.
    pub fn derive(
        &mut self,
        credential: &AgeCredential,
        salt: &[u8; 32],
        pin: &SecretBuffer,
    ) -> Result<Derivation> {
        self.derive_on(AGE, &credential.id, salt, pin)
    }

    /// Checks that this key can hold a credential of `rp`: it lists the
    /// credProtect and hmac-secret extensions and has credential management.
    pub(crate) fn check_deriving_support(&mut self, rp: Deriving) -> Result<()> {
        let listed = self
            .inner
            .extensions()
            .with_context(|| format!("reading the extensions of {}", self.path))?;
        for needed in NEEDED_EXTENSIONS {
            if !listed.iter().any(|extension| extension == needed) {
                bail!(
                    "security key {} doesn't support {needed}, which {} needs",
                    self.path,
                    rp.what
                );
            }
        }
        if !self.inner.supports_credman() {
            bail!(
                "security key {} has no credential management, which {} needs",
                self.path,
                rp.what
            );
        }
        Ok(())
    }

    /// The credentials of `rp` on this key, by id and with their public
    /// keys, ordered by id: see [`Device::age_credentials`].
    pub(crate) fn deriving_credentials(
        &mut self,
        rp: Deriving,
        pin: &SecretBuffer,
    ) -> Result<Vec<(Vec<u8>, [u8; AGE_PUBLIC_KEY_BYTES])>> {
        if !self.inner.supports_credman() {
            bail!(
                "security key {} has no credential management to list the credentials of {}",
                self.path,
                rp.what
            );
        }
        let terminated = nul_terminated_pin(pin)?;
        let pin = CStr::from_bytes_with_nul(terminated.expose())
            .context("the PIN contains a NUL byte")?;
        let keys = match self.inner.resident_keys(rp.rp_id, pin) {
            Ok(keys) => keys,
            Err(error) if error.kind() == ErrorKind::NoCredentials => return Ok(Vec::new()),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("listing the credentials of {} on {}", rp.what, self.path)
                });
            }
        };
        let mut credentials: Vec<(Vec<u8>, [u8; AGE_PUBLIC_KEY_BYTES])> = keys
            .into_iter()
            .filter(|key| key.protection == sys::FIDO_CRED_PROT_UV_REQUIRED)
            .filter(|key| !key.key_handle.is_empty() && key.key_handle.len() <= 1024)
            .filter_map(|key| Some((key.key_handle, public_key(&key.public_key)?)))
            .collect();
        credentials.sort_by(|(left, _), (right, _)| left.cmp(right));
        Ok(credentials)
    }

    /// Creates a credential of `rp` on this key: see
    /// [`Device::create_age_credential`].
    pub(crate) fn create_deriving_credential(
        &mut self,
        rp: Deriving,
        user_id: &[u8; AGE_USER_ID_BYTES],
        pin: &SecretBuffer,
    ) -> Result<(Vec<u8>, [u8; AGE_PUBLIC_KEY_BYTES])> {
        self.check_deriving_support(rp)?;
        let terminated = nul_terminated_pin(pin)?;
        let c_pin = CStr::from_bytes_with_nul(terminated.expose())
            .context("the PIN contains a NUL byte")?;
        let mut credential = raw::Credential::new()?;
        credential.set_type_eddsa()?;
        credential.set_rp(rp.rp_id, RP_NAME)?;
        credential.set_user(user_id, rp.user_name)?;
        // Nothing to attest to anyone: the attestation isn't kept. What the
        // credential signs later is checked with the public key it returns.
        credential.set_clientdata_hash(&[0; 32])?;
        credential.set_resident(raw::Opt::True)?;
        credential.set_protection_uv_required()?;
        credential.enable_hmac_secret()?;
        self.inner
            .make_cred(&mut credential, Some(c_pin))
            .with_context(|| format!("creating a credential for {} on {}", rp.what, self.path))?;
        let created = credential.id()?;
        let created_key = public_key(&credential.public_key()?).with_context(|| {
            format!(
                "security key {} created a credential for {} without an Ed25519 public key",
                self.path, rp.what
            )
        })?;
        if !self
            .deriving_credentials(rp, pin)?
            .contains(&(created.clone(), created_key))
        {
            bail!(
                "security key {} created a credential for {}, but doesn't list it as protected \
                 by the PIN, with the public key it was created with; it is not used",
                self.path,
                rp.what
            );
        }
        Ok((created, created_key))
    }

    /// Derives the secret of the credential `id` of `rp` for `salt`: see
    /// [`Device::derive`].
    pub(crate) fn derive_on(
        &mut self,
        rp: Deriving,
        id: &[u8],
        salt: &[u8; 32],
        pin: &SecretBuffer,
    ) -> Result<Derivation> {
        let (assertion, signed) = self.signed_assertion(rp, id, Some(salt), pin)?;
        let secret = assertion
            .with_hmac_secret(0, SecretBuffer::from_slice)
            .with_context(|| format!("{} returned no secret for {}", self.path, rp.what))?
            .context("keeping the derived secret in locked memory")?;
        ensure!(
            secret.len() == DERIVED_SECRET_BYTES,
            "{} derived a secret of {} bytes instead of {DERIVED_SECRET_BYTES}",
            self.path,
            secret.len()
        );
        let Confirmation {
            authenticator_data,
            client_data_hash,
            signature,
        } = signed;
        Ok(Derivation {
            secret,
            authenticator_data,
            client_data_hash,
            signature,
        })
    }

    /// A confirming touch with the credential `id` of `rp`: see
    /// [`Device::confirm_ssh`].
    pub(crate) fn confirm_on(
        &mut self,
        rp: Deriving,
        id: &[u8],
        pin: &SecretBuffer,
    ) -> Result<Confirmation> {
        Ok(self.signed_assertion(rp, id, None, pin)?.1)
    }

    /// One assertion of the credential `id` of `rp` with the PIN and a
    /// touch, over a random client data hash, and with hmac-secret for
    /// `salt` if given: the assertion, and what the credential signed. Its
    /// flags are checked: the PIN verified, a touch seen.
    fn signed_assertion(
        &mut self,
        rp: Deriving,
        id: &[u8],
        salt: Option<&[u8; 32]>,
        pin: &SecretBuffer,
    ) -> Result<(raw::Assertion, Confirmation)> {
        let terminated = nul_terminated_pin(pin)?;
        let pin = CStr::from_bytes_with_nul(terminated.expose())
            .context("the PIN contains a NUL byte")?;

        // Random, so a signed answer from before can't stand in for this one.
        let mut client_data_hash = [0_u8; 32];
        let drawn =
            rustix::rand::getrandom(&mut client_data_hash, rustix::rand::GetRandomFlags::empty())
                .context("drawing a client data hash")?;
        ensure!(
            drawn == client_data_hash.len(),
            "drew {drawn} random bytes for a client data hash, not 32"
        );
        let mut assertion = raw::Assertion::new()?;
        assertion.set_rp(&rp.rp_id.to_owned())?;
        assertion.set_clientdata_hash(&client_data_hash)?;
        assertion.allow_credential(id)?;
        // Never without: a key refuses hmac-secret without a touch, and
        // nothing here asks it to.
        assertion.set_user_presence(raw::Opt::True)?;
        assertion.set_user_verification(raw::Opt::Omit)?;
        if let Some(salt) = salt {
            assertion.derive_with(salt)?;
        }
        let doing = if salt.is_some() {
            "deriving a secret"
        } else {
            "confirming with a touch"
        };

        self.inner
            .get_assert(&mut assertion, Some(pin))
            .with_context(|| format!("{doing} for {} on {}", rp.what, self.path))?;

        if assertion.count() != 1 {
            bail!(
                "{} returned {} assertions for one allowed credential",
                self.path,
                assertion.count()
            );
        }
        let Some((signature, flags, _)) = assertion.statement(0) else {
            bail!("{} returned an assertion without a signature", self.path);
        };
        let authenticator_data = assertion.authdata_raw(0).with_context(|| {
            format!(
                "{} returned an assertion without authenticator data",
                self.path
            )
        })?;
        check_derivation_flags(flags).with_context(|| format!("{doing} on {}", self.path))?;
        Ok((
            assertion,
            Confirmation {
                authenticator_data,
                client_data_hash,
                signature,
            },
        ))
    }
}

/// Checks the flags of a derivation's answer: the security key verified the
/// PIN and saw a touch. Without verification a key may answer with another
/// secret (CTAP 2.1 keeps one for either case), and without a touch it
/// shouldn't answer at all.
///
/// # Errors
///
/// Returns an error naming the flag that is missing: the answer isn't used.
pub fn check_derivation_flags(flags: u8) -> Result<()> {
    ensure!(
        flags & Statement::USER_VERIFIED != 0,
        "the security key derived a secret without verifying the PIN; it is not used"
    );
    ensure!(
        flags & Statement::USER_PRESENT != 0,
        "the security key derived a secret without a touch; it is not used"
    );
    Ok(())
}
