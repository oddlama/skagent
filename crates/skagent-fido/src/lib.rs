//! Safe wrapper over the parts of libfido2 skagent needs: find devices (on
//! Linux from sysfs, [`hidraw`]), read the PIN retry counter, get one assertion,
//! list and enroll resident SSH credentials,
//! create and use skagent's pairing credential, and create age credentials
//! and derive their secrets.
//!
//! All calls block. Run them off the async runtime (`spawn_blocking`).
//!
//! Errors are `anyhow` errors with a [`FidoError`] inside; [`error_kind`]
//! finds it, so callers can react to e.g. a wrong PIN.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// libfido2 is a C library. Only `raw.rs` may use `unsafe` (the workspace
// denies it everywhere else), every block holds one operation and carries a
// SAFETY comment (clippy enforces both).

mod age;
mod error;
pub mod hidraw;
pub mod model;
mod pairing;
#[allow(unsafe_code)]
mod raw;
mod resident;
mod ssh_derived;
pub mod yubikey;
pub use age::{
    AGE_PUBLIC_KEY_BYTES, AGE_RP_ID, AGE_USER_ID_BYTES, AgeCredential, Confirmation,
    DERIVED_SECRET_BYTES, Derivation, check_derivation_flags,
};
pub use pairing::{PAIRING_RP_ID, PairingCredential};
pub use resident::{ApplicationOccupied, ResidentApplication, ResidentCredential};
pub use ssh_derived::{SSH_DERIVED_RP_ID, SshCredential};

/// What the relying parties of skagent's own credentials start with
/// ([`AGE_RP_ID`], [`SSH_DERIVED_RP_ID`], [`PAIRING_RP_ID`]): no SSH key the
/// agent is given may be of one.
pub const SKAGENT_RP_PREFIX: &str = "skagent:";

use std::ffi::{CStr, CString};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use skagent_secret::SecretBuffer;

pub use crate::error::{ErrorKind, FidoError};

/// Most devices listed at once.
#[cfg(not(target_os = "linux"))]
const MAX_DEVICES: usize = 16;

/// Device paths of USB HID authenticators on Linux. Only these are used:
/// libfido2 also knows CCID (`pcsc://...`) and NFC devices, where a YubiKey
/// would show up a second time.
pub const HIDRAW_PREFIX: &str = "/dev/hidraw";

/// How long one device operation may block, touch included. A YubiKey gives up
/// waiting for a touch after about 30 s on its own.
const OPERATION_TIMEOUT_MS: i32 = 35_000;

/// The FIDO PIN is 4 to 63 bytes of UTF-8 (CTAP 2.1, `authenticatorClientPIN`).
pub const PIN_MAX_BYTES: usize = 63;

/// Shortest FIDO PIN in bytes: 4 code points take at least 4 bytes. A
/// device may require more (its `minPINLength`).
pub const PIN_MIN_BYTES: usize = 4;

/// Environment variable that turns on libfido2's debug output on stderr,
/// whatever flags `fido_init` gets (see `fido_init(3)`).
pub const DEBUG_VARIABLE: &str = "FIDO_DEBUG";

/// Refuses to use libfido2 while [`DEBUG_VARIABLE`] is set. Its debug
/// output dumps every message to and from the security key, key handles
/// included, and would bypass the agent's log redaction. Logging also uses
/// global state that the concurrent cancel in `raw.rs` assumes untouched.
///
/// # Errors
///
/// Returns an error if the variable is set, even to an empty value.
pub fn ensure_debug_off() -> Result<()> {
    if std::env::var_os(DEBUG_VARIABLE).is_some() {
        bail!(
            "{DEBUG_VARIABLE} is set: libfido2 would write every message exchanged with \
             security keys, key handles included, to stderr; unset it"
        );
    }
    Ok(())
}

/// How long reading a YubiKey's serial may take.
const SERIAL_TIMEOUT: Duration = Duration::from_secs(1);

/// The serial number of the YubiKey at `path` (`/dev/hidraw*`), or `None`
/// for authenticators that don't report one. Doesn't go through libfido2:
/// call it while no libfido2 request runs on the device, e.g. before opening
/// it, and under the device's lock.
///
/// # Errors
///
/// Returns an error if the device can't be opened or answers malformed
/// frames, or doesn't answer within a second.
pub fn yubikey_serial(path: &str) -> Result<Option<u32>> {
    Ok(yubikey_info(path)?.and_then(|info| info.serial))
}

/// The device info of the YubiKey at `path`: its serial and what its model
/// is called ([`model::DeviceInfo::model`]). `None` for authenticators that
/// have none. Like [`yubikey_serial`].
///
/// # Errors
///
/// As [`yubikey_serial`].
pub fn yubikey_info(path: &str) -> Result<Option<model::DeviceInfo>> {
    #[cfg(target_os = "linux")]
    {
        let mut device = yubikey::Hidraw::open(path)?;
        yubikey::info(&mut device, yubikey::nonce(), SERIAL_TIMEOUT)
            .with_context(|| format!("reading the device info of {path}"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, SERIAL_TIMEOUT);
        Ok(None)
    }
}

/// The [`ErrorKind`] of the libfido2 failure inside `error`, if there is one.
#[must_use]
pub fn error_kind(error: &anyhow::Error) -> Option<ErrorKind> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<FidoError>())
        .map(FidoError::kind)
}

/// A connected FIDO device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Device path, e.g. `/dev/hidraw3`.
    pub path: String,
    /// USB manufacturer string.
    pub manufacturer: String,
    /// USB product string.
    pub product: String,
}

/// The connected USB HID FIDO devices. On Linux read from sysfs
/// ([`hidraw::list`]), without libfido2 and without opening any device.
///
/// # Errors
///
/// Returns an error if the devices can't be listed, or if
/// [`DEBUG_VARIABLE`] is set.
pub fn hid_devices() -> Result<Vec<DeviceInfo>> {
    ensure_debug_off()?;
    #[cfg(target_os = "linux")]
    {
        hidraw::list(
            std::path::Path::new(hidraw::SYSFS_CLASS),
            std::path::Path::new(hidraw::DEV),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        libfido2_devices()
    }
}

/// The devices libfido2 lists, with the HID ones kept.
#[cfg(not(target_os = "linux"))]
fn libfido2_devices() -> Result<Vec<DeviceInfo>> {
    let listed = raw::list_devices(MAX_DEVICES).map_err(anyhow::Error::new)?;
    Ok(listed
        .into_iter()
        .filter(|device| device.path.starts_with(HIDRAW_PREFIX))
        .map(|device| DeviceInfo {
            path: device.path,
            manufacturer: device.manufacturer,
            product: device.product,
        })
        .collect())
}

/// What to ask the authenticator to sign.
#[derive(Debug, Clone, Copy)]
pub struct AssertRequest<'a> {
    /// Relying party id, e.g. `ssh:example`.
    pub rp_id: &'a str,
    /// SHA-256 of the client data. OpenSSH uses the SHA-256 of the message.
    pub client_data_hash: [u8; 32],
    /// Credential id of the key to use.
    pub key_handle: &'a [u8],
    /// Whether the device must see a touch.
    pub user_presence: bool,
}

/// One signature from the authenticator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// The raw signature (64 bytes for EdDSA).
    pub signature: Vec<u8>,
    /// Authenticator data flags (user present, user verified, ...).
    pub flags: u8,
    /// The credential's signature counter.
    pub counter: u32,
}

impl Statement {
    /// Authenticator data flag UP: the user touched the authenticator.
    pub const USER_PRESENT: u8 = 0x01;
    /// Authenticator data flag UV: the user was verified (here: by PIN).
    pub const USER_VERIFIED: u8 = 0x04;

    /// Whether the authenticator saw a touch for this signature.
    #[must_use]
    pub fn user_present(&self) -> bool {
        self.flags & Self::USER_PRESENT != 0
    }

    /// Whether the authenticator verified the user for this signature.
    #[must_use]
    pub fn user_verified(&self) -> bool {
        self.flags & Self::USER_VERIFIED != 0
    }
}

/// An open FIDO device.
pub struct Device {
    inner: raw::Device,
    path: String,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Device")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Public claims from CTAP getInfo, not a proof of device identity or of
/// a particular credential's usability. Empty lists may mean not reported.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    /// Opaque vendor firmware number. Older devices can omit it.
    pub firmware: Option<u64>,
    /// CTAP versions advertised by the authenticator.
    pub versions: Vec<String>,
    /// COSE signing algorithm identifiers, not SSH algorithms.
    pub algorithms: Vec<i32>,
    /// Extension names as reported, not safe to display verbatim.
    pub extensions: Vec<String>,
    /// PIN/UV protocols, not a record of what was negotiated.
    pub pin_protocols: Vec<u8>,
    /// Whether a client PIN is configured.
    pub pin_set: bool,
    /// Credential management, including the preview variant.
    pub credential_management: bool,
    /// Discoverable credentials, if the device reports the option.
    pub resident_keys: Option<bool>,
}

/// Query public capabilities without requesting a PIN, touch or credentials.
/// `None` means the device doesn't support CTAP2.
///
/// # Errors
/// Refuses debug logging and reports failure to open or query this device.
pub fn capabilities(path: &str) -> Result<Option<Capabilities>> {
    ensure_debug_off()?;
    let c_path = CString::new(path).context("device path contains a NUL byte")?;
    raw::Device::inspect(&c_path).with_context(|| format!("reading capabilities of {path}"))
}

impl Device {
    /// Opens the device at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the device can't be opened or doesn't speak CTAP2,
    /// or if [`DEBUG_VARIABLE`] is set.
    pub fn open(path: &str) -> Result<Self> {
        ensure_debug_off()?;
        let c_path = CString::new(path)
            .with_context(|| format!("device path {path:?} contains a NUL byte"))?;
        let mut inner =
            raw::Device::open(&c_path).with_context(|| format!("opening FIDO device {path}"))?;
        if !inner.is_fido2() {
            bail!("FIDO device {path} doesn't support CTAP2 (U2F only)");
        }
        inner
            .set_timeout(OPERATION_TIMEOUT_MS)
            .with_context(|| format!("setting the operation timeout of {path}"))?;
        Ok(Self {
            inner,
            path: path.to_owned(),
        })
    }

    /// The device path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// A handle that cancels the request running on this device from
    /// another thread, e.g. an assertion waiting for a touch.
    #[must_use]
    pub fn canceller(&self) -> Canceller {
        Canceller {
            slot: self.inner.cancel_slot(),
            path: self.path.clone(),
        }
    }

    /// Enumerates Ed25519 resident credentials in SSH relying parties.
    /// The PIN is authenticated by credential management before anything is
    /// returned. Other algorithms and non-SSH relying parties are skipped.
    ///
    /// # Errors
    /// Refuses unsupported devices, bad PINs or malformed credential data.
    pub fn resident_ssh_keys(&mut self, pin: &SecretBuffer) -> Result<Vec<ResidentCredential>> {
        if !self.inner.supports_credman() {
            bail!(
                "security key {} does not support resident credential management",
                self.path
            );
        }
        let terminated = nul_terminated_pin(pin)?;
        let pin = CStr::from_bytes_with_nul(terminated.expose())
            .context("the PIN contains a NUL byte")?;
        let parties = match self.inner.resident_rps(pin) {
            Ok(parties) => parties,
            Err(error) if error.kind() == ErrorKind::NoCredentials => return Ok(Vec::new()),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("enumerating resident relying parties on {}", self.path)
                });
            }
        };
        let mut credentials = Vec::new();
        for application in parties.into_iter().filter(|id| id.starts_with("ssh:")) {
            let rp = CString::new(application.as_bytes())
                .context("resident relying party contains a NUL byte")?;
            for key in self.inner.resident_keys(&rp, pin).with_context(|| {
                format!(
                    "enumerating resident credentials on {} for {application}",
                    self.path
                )
            })? {
                credentials.push(ResidentCredential::new(
                    application.clone(),
                    &key.public_key,
                    key.key_handle,
                    key.protection,
                    key.user_name,
                )?);
                if credentials.len() > 1024 {
                    bail!(
                        "security key {} returned more than 1024 SSH credentials",
                        self.path
                    );
                }
            }
        }
        Ok(credentials)
    }

    /// Checks `pin` without a touch, where the device can: it trades the
    /// PIN for a token to read credential management metadata. A wrong PIN
    /// costs a retry, like in an assertion. `Ok(false)`: the device has no
    /// credential management, so only an assertion can check the PIN.
    ///
    /// # Errors
    ///
    /// Returns an error with a [`FidoError`] inside if the device refuses
    /// the PIN or the request; see [`error_kind`].
    pub fn check_pin(&mut self, pin: &SecretBuffer) -> Result<bool> {
        if !self.inner.supports_credman() {
            return Ok(false);
        }
        let terminated = nul_terminated_pin(pin)?;
        let pin = CStr::from_bytes_with_nul(terminated.expose())
            .context("the PIN contains a NUL byte")?;
        self.inner
            .credman_metadata(pin)
            .with_context(|| format!("checking the PIN on {}", self.path))?;
        Ok(true)
    }

    /// Starts PIN-free touch selection. Consumes the device so no assertion
    /// can race the pending response. Dropping the probe cancels it.
    ///
    /// # Errors
    /// Returns an error if the selection request cannot be sent.
    pub fn begin_touch(mut self) -> Result<TouchProbe> {
        self.inner
            .touch_begin()
            .with_context(|| format!("starting touch selection on {}", self.path))?;
        Ok(TouchProbe {
            device: self,
            touched: false,
        })
    }

    /// Whether a PIN is set on the device, as it said when it was opened.
    /// Asking takes no PIN.
    #[must_use]
    pub fn has_pin(&self) -> bool {
        self.inner.has_pin()
    }

    /// PIN attempts left. Reading it doesn't use one.
    ///
    /// # Errors
    ///
    /// Returns an error if the device can't be asked.
    pub fn pin_retries(&mut self) -> Result<u32> {
        self.inner
            .pin_retries()
            .with_context(|| format!("reading the PIN retry counter of {}", self.path))
    }

    /// Asks the device for one signature. Blocks until touched, if a touch is
    /// required, or until the operation times out.
    ///
    /// With a `pin`, libfido2 first trades it for a PIN token. A wrong PIN
    /// costs a retry.
    ///
    /// # Errors
    ///
    /// Returns an error with a [`FidoError`] inside if the device refuses;
    /// see [`error_kind`].
    pub fn assert(
        &mut self,
        request: &AssertRequest<'_>,
        pin: Option<&SecretBuffer>,
    ) -> Result<Statement> {
        let rp_id = CString::new(request.rp_id)
            .with_context(|| format!("relying party id {:?} contains a NUL byte", request.rp_id))?;
        let pin = pin.map(nul_terminated_pin).transpose()?;
        let pin = pin
            .as_ref()
            .map(|pin| {
                CStr::from_bytes_with_nul(pin.expose()).context("the PIN contains a NUL byte")
            })
            .transpose()?;

        let mut assertion = raw::Assertion::new()?;
        assertion.set_rp(&rp_id)?;
        assertion.set_clientdata_hash(&request.client_data_hash)?;
        assertion.allow_credential(request.key_handle)?;
        assertion.set_user_presence(if request.user_presence {
            raw::Opt::True
        } else {
            raw::Opt::False
        })?;
        // With a PIN, user verification happens through the PIN token, like
        // OpenSSH does it; the `uv` option itself stays unset.
        assertion.set_user_verification(raw::Opt::Omit)?;

        self.inner
            .get_assert(&mut assertion, pin)
            .with_context(|| {
                format!(
                    "getting an assertion from {} for {}",
                    self.path, request.rp_id
                )
            })?;

        if assertion.count() != 1 {
            bail!(
                "{} returned {} assertions for one allowed credential",
                self.path,
                assertion.count()
            );
        }
        let (signature, flags, counter) = assertion
            .statement(0)
            .ok_or_else(|| anyhow!("{} returned an assertion without a signature", self.path))?;
        Ok(Statement {
            signature,
            flags,
            counter,
        })
    }
}

/// Cancels the request running on a [`Device`], from any thread.
#[derive(Clone)]
pub struct Canceller {
    slot: Arc<raw::CancelSlot>,
    path: String,
}

impl std::fmt::Debug for Canceller {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Canceller")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Canceller {
    /// Sends `CTAPHID_CANCEL`: a request waiting for a touch fails promptly
    /// with [`ErrorKind::Cancelled`]. Requests that don't wait (PIN token,
    /// retry counter) aren't affected, and with nothing pending the device
    /// ignores it, so callers repeat it until the operation ended. Only
    /// writes one HID report, it doesn't wait for the device.
    ///
    /// # Errors
    ///
    /// Returns an error if the device is already closed or the report
    /// couldn't be sent.
    pub fn cancel(&self) -> Result<()> {
        self.slot
            .cancel()
            .with_context(|| format!("cancelling the request on {}", self.path))
    }
}

/// A PIN-free selection request pending on one device. Drop cancels it.
#[derive(Debug)]
pub struct TouchProbe {
    device: Device,
    touched: bool,
}

impl TouchProbe {
    /// Polls for touch for at most `timeout`, without sending any PIN.
    ///
    /// # Errors
    /// Returns an error if the device refuses or the timeout is out of range.
    pub fn poll(&mut self, timeout: Duration) -> Result<bool> {
        if !self.touched {
            let milliseconds =
                i32::try_from(timeout.as_millis()).context("touch poll timeout is too large")?;
            self.touched = self
                .device
                .inner
                .touch_status(milliseconds)
                .with_context(|| format!("polling touch selection on {}", self.device.path))?;
        }
        Ok(self.touched)
    }

    /// Returns the same open device, only after a successful touch.
    ///
    /// # Errors
    /// Refuses to finish an untouched probe.
    pub fn finish(self) -> Result<Device> {
        if !self.touched {
            bail!(
                "security key {} was not selected by touch",
                self.device.path
            );
        }
        Ok(self.device)
    }
}

/// Copies `pin` with a trailing NUL into locked memory, for libfido2.
fn nul_terminated_pin(pin: &SecretBuffer) -> Result<SecretBuffer> {
    if pin.len() < PIN_MIN_BYTES || pin.len() > PIN_MAX_BYTES {
        bail!("a FIDO PIN has {PIN_MIN_BYTES} to {PIN_MAX_BYTES} bytes");
    }
    let capacity = pin
        .len()
        .checked_add(1)
        .ok_or_else(|| anyhow!("PIN length overflows"))?;
    let mut terminated = SecretBuffer::with_capacity(capacity)?;
    terminated.extend_from_slice(pin.expose())?;
    terminated.extend_from_slice(&[0])?;
    Ok(terminated)
}
