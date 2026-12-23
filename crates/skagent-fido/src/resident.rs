//! Enrollment and public metadata of Ed25519 SSH resident credentials.

use std::ffi::{CStr, CString};
use std::fmt;
use std::str::FromStr;

use anyhow::{Context as _, Result, ensure};
use skagent_secret::SecretBuffer;

use crate::{Device, ErrorKind, Statement, nul_terminated_pin, raw};

/// The relying party for a new OpenSSH credential. Its suffix also becomes
/// part of the filename when OpenSSH downloads a stub with `ssh-keygen -K`.
/// Existing credentials can have other names; this only limits new ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResidentApplication(String);

impl ResidentApplication {
    /// The complete application, including `ssh:`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ResidentApplication {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let name = value
            .strip_prefix("ssh:")
            .context("an SSH application must start with ssh:")?;
        ensure!(
            name.len() <= 60
                && !name.contains("..")
                && name != "."
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
            "after ssh: use at most 60 ASCII letters, digits, dots, dashes or underscores, without .."
        );
        Ok(Self(value.to_owned()))
    }
}

/// Enrollment never replaces a resident key, including a different algorithm
/// or a credential made by another tool for the same application.
#[derive(Debug)]
pub struct ApplicationOccupied;

impl fmt::Display for ApplicationOccupied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the security key already holds a credential for this SSH application")
    }
}

impl std::error::Error for ApplicationOccupied {}

impl Device {
    /// Checks the PIN and the complete RP inventory before any enrollment
    /// touch or optional pairing. Never infer absence from a failed listing.
    ///
    /// # Errors
    /// Refuses occupied names and devices without credential management or credProtect.
    pub fn check_ssh_enrollment(
        &mut self,
        application: &ResidentApplication,
        pin: &SecretBuffer,
    ) -> Result<()> {
        ensure!(
            self.inner.supports_credman(),
            "{} lacks resident credential management",
            self.path
        );
        ensure!(
            self.inner
                .extensions()
                .with_context(|| format!("reading extensions on {}", self.path))?
                .iter()
                .any(|name| name == "credProtect"),
            "{} can't protect a resident SSH key with a verified PIN",
            self.path
        );
        let terminated = nul_terminated_pin(pin)?;
        let pin = CStr::from_bytes_with_nul(terminated.expose())
            .context("the PIN contains a NUL byte")?;
        match self.inner.resident_rps(pin) {
            Ok(parties) => ensure!(!parties.contains(&application.0), ApplicationOccupied),
            Err(error) if error.kind() == ErrorKind::NoCredentials => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("checking existing applications on {}", self.path));
            }
        }
        Ok(())
    }

    /// Creates a discoverable, verify-required `ed25519-sk` key. No hmac-secret
    /// extension: the authenticator itself signs every SSH request.
    ///
    /// # Errors
    /// Requires an unused application, a PIN, a touch, and an authenticated
    /// readback of the exact protected credential. A late error can leave a
    /// credential on the device; never retry creation automatically.
    pub fn enroll_ssh(
        &mut self,
        application: &ResidentApplication,
        pin: &SecretBuffer,
    ) -> Result<ResidentCredential> {
        self.check_ssh_enrollment(application, pin)?;
        let rp = CString::new(application.as_str()).context("encoding SSH application")?;
        let terminated = nul_terminated_pin(pin)?;
        let pin = CStr::from_bytes_with_nul(terminated.expose())
            .context("the PIN contains a NUL byte")?;
        // Even a concurrent enrollment under the same RP must not collide
        // with our user handle. OpenSSH includes this handle in stub names.
        let mut random = [0_u8; 48];
        ensure!(
            rustix::rand::getrandom(&mut random, rustix::rand::GetRandomFlags::empty())
                .context("generating the SSH enrollment challenge and user handle")?
                == random.len(),
            "short random SSH enrollment challenge"
        );
        let (challenge, id) = random
            .split_first_chunk::<32>()
            .context("missing SSH enrollment challenge")?;
        let user = u128::from_be_bytes(id.try_into().context("missing SSH user handle")?);
        let mut credential = raw::Credential::new()?;
        credential.set_type_eddsa()?;
        credential.set_rp(&rp, c"OpenSSH")?;
        credential.set_user(format!("{user:032x}").as_bytes(), c"openssh")?;
        credential.set_clientdata_hash(challenge)?;
        credential.set_resident(raw::Opt::True)?;
        credential.set_protection_uv_required()?;
        self.inner
            .make_cred(&mut credential, Some(pin))
            .with_context(|| format!("creating a resident SSH key on {}", self.path))?;
        let flags = credential
            .verify_enrollment()
            .context("verifying SSH credential enrollment")?;
        let required = Statement::USER_PRESENT | Statement::USER_VERIFIED;
        ensure!(
            flags & required == required,
            "SSH enrollment did not confirm both touch and PIN"
        );
        let handle = credential.id()?;
        let public = credential.public_key()?;
        let stored = self
            .inner
            .resident_keys(&rp, pin)
            .with_context(|| format!("reading back the SSH credential on {}", self.path))?
            .into_iter()
            .find(|key| key.key_handle == handle && key.public_key == public)
            .context("the security key did not list the SSH credential it just created")?;
        let key = ResidentCredential::new(
            application.0.clone(),
            &stored.public_key,
            stored.key_handle,
            stored.protection,
            stored.user_name,
        )?;
        ensure!(
            key.requires_pin(),
            "the new resident SSH credential is not PIN-protected"
        );
        Ok(key)
    }
}

/// A resident SSH credential. No private key is exported by the device.
#[derive(Clone, PartialEq, Eq)]
pub struct ResidentCredential {
    application: String,
    public_key: [u8; 32],
    key_handle: Vec<u8>,
    protection: u8,
    user_name: String,
}

impl ResidentCredential {
    /// Validates credential-management metadata before it becomes an identity.
    /// Protection 0 means the authenticator omitted the optional policy field.
    ///
    /// # Errors
    /// Refuses non-SSH RPs, invalid public keys/handles or unknown protection policies.
    pub fn new(
        application: String,
        public_key: &[u8],
        key_handle: Vec<u8>,
        protection: i32,
        user_name: String,
    ) -> Result<Self> {
        ensure!(
            application.starts_with("ssh:") && !application.contains('\0'),
            "resident credential is not an SSH relying party"
        );
        let public_key = public_key
            .try_into()
            .context("resident Ed25519 public key must have 32 bytes")?;
        ensure!(
            !key_handle.is_empty() && key_handle.len() <= 1024,
            "resident credential handle must have 1 to 1024 bytes"
        );
        let protection =
            u8::try_from(protection).context("invalid resident credential protection policy")?;
        ensure!(
            protection <= 3,
            "unknown resident credential protection policy {protection}"
        );
        Ok(Self {
            application,
            public_key,
            key_handle,
            protection,
            user_name,
        })
    }

    /// SSH relying party id, including the `ssh:` prefix.
    #[must_use]
    pub fn application(&self) -> &str {
        &self.application
    }

    /// Raw Ed25519 public key bytes.
    #[must_use]
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Credential id used in subsequent assertions.
    #[must_use]
    pub fn key_handle(&self) -> &[u8] {
        &self.key_handle
    }

    /// Whether the device enforces user verification (credProtect 3).
    #[must_use]
    pub fn requires_pin(&self) -> bool {
        self.protection == 3
    }

    /// Public user name stored at enrollment; the original SSH comment is not stored.
    #[must_use]
    pub fn user_name(&self) -> &str {
        &self.user_name
    }
}

impl fmt::Debug for ResidentCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentCredential")
            .field("application", &self.application)
            .field("protection", &self.protection)
            .field("user_name", &self.user_name)
            .field("key_handle_len", &self.key_handle.len())
            .finish_non_exhaustive()
    }
}
