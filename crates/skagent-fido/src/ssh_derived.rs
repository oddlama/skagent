//! The credential SSH keys are derived from (`docs/ssh-derived.md`): one per
//! security key, under the relying party `skagent:ssh`, made like an age
//! credential (discoverable, credProtect 3, hmac-secret). Every key derived
//! from it has a salt of its own; the agent derives the private key from
//! the security key's answer, and the credential only ever answers with a
//! touch.
//!
//! Not the age credential: deleting one must not take the other with it,
//! and one touch could answer two salts of one credential.

use std::ffi::CStr;
use std::fmt;

use anyhow::{Result, ensure};
use skagent_secret::SecretBuffer;

use crate::age::Deriving;
use crate::{AGE_PUBLIC_KEY_BYTES, AGE_USER_ID_BYTES, Confirmation, Derivation, Device};

/// The relying party of the credential SSH keys are derived from.
pub const SSH_DERIVED_RP_ID: &str = "skagent:ssh";

/// Its relying party, user name and what it is.
const SSH: Deriving = Deriving {
    rp_id: c"skagent:ssh",
    user_name: SSH_USER_NAME,
    what: "derived SSH keys",
};
const SSH_USER_NAME: &CStr = c"skagent ssh";

/// The credential SSH keys are derived from, on one security key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SshCredential {
    id: Vec<u8>,
}

impl SshCredential {
    /// A credential by its id, e.g. one remembered from an earlier listing.
    ///
    /// # Errors
    ///
    /// Returns an error if `id` is empty or longer than 1024 bytes.
    pub fn new(id: Vec<u8>) -> Result<Self> {
        ensure!(
            !id.is_empty() && id.len() <= 1024,
            "a credential id must have 1 to 1024 bytes"
        );
        Ok(Self { id })
    }

    /// The credential id.
    #[must_use]
    pub fn id(&self) -> &[u8] {
        &self.id
    }
}

impl fmt::Debug for SshCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SshCredential")
            .field("id", &"<redacted>")
            .finish()
    }
}

impl Device {
    /// The credentials SSH keys are derived from on this key, each with its
    /// public key: one, if the key has been used for them. Credential
    /// management with `pin`; no touch.
    ///
    /// # Errors
    ///
    /// Returns an error if the key has no credential management, refuses the
    /// PIN, or the listing fails.
    pub fn ssh_credentials(
        &mut self,
        pin: &SecretBuffer,
    ) -> Result<Vec<(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])>> {
        self.deriving_credentials(SSH, pin)?
            .into_iter()
            .map(|(id, key)| Ok((SshCredential::new(id)?, key)))
            .collect()
    }

    /// Creates the credential SSH keys are derived from on this key: see
    /// [`Device::create_age_credential`]. Callers create one only where
    /// [`Device::ssh_credentials`] found none.
    ///
    /// # Errors
    ///
    /// Returns an error if the key can't hold it, refuses, or nobody touches
    /// it.
    pub fn create_ssh_credential(
        &mut self,
        user_id: &[u8; AGE_USER_ID_BYTES],
        pin: &SecretBuffer,
    ) -> Result<(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])> {
        let (id, key) = self.create_deriving_credential(SSH, user_id, pin)?;
        Ok((SshCredential::new(id)?, key))
    }

    /// Derives the secret of `credential` for `salt`, from which one SSH
    /// key is derived: see [`Device::derive`]. The PIN and a touch, always.
    ///
    /// # Errors
    ///
    /// Like [`Device::derive`].
    pub fn derive_ssh(
        &mut self,
        credential: &SshCredential,
        salt: &[u8; 32],
        pin: &SecretBuffer,
    ) -> Result<Derivation> {
        self.derive_on(SSH, &credential.id, salt, pin)
    }

    /// A confirming touch with `credential`: an assertion with the PIN and
    /// a touch over a random challenge, which derives nothing. Where the
    /// agent holds a key's seed it stands in for the derivation a touch
    /// would otherwise take (`docs/ssh-derived.md`, consent). The flags
    /// are checked; the caller checks the signature with the credential's
    /// public key.
    ///
    /// # Errors
    ///
    /// Returns an error if the security key refuses (no touch, a wrong
    /// PIN), or answers without the PIN verified or a touch seen.
    pub fn confirm_ssh(
        &mut self,
        credential: &SshCredential,
        pin: &SecretBuffer,
    ) -> Result<Confirmation> {
        self.confirm_on(SSH, &credential.id, pin)
    }
}
