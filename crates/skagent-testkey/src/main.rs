//! `skagent-testkey`: run the virtual security key until killed.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use clap::{Parser, ValueEnum};
use sha2::{Digest as _, Sha256};
use skagent_testkey::callbacks::{Callbacks, UndoHandle};
use skagent_testkey::catalog::Catalog;
use skagent_testkey::ctap::{
    STATUS_INVALID_CBOR, STATUS_KEEPALIVE_CANCEL, STATUS_OK, STATUS_OPERATION_DENIED,
    STATUS_PIN_AUTH_INVALID, STATUS_UP_REQUIRED, TouchRequirement, list_hmac_secret,
    tamper_with_answer, touch_requirement,
};
use skagent_testkey::state::{self, State};
use skagent_testkey::touch::{DEFAULT_TOUCH_TIMEOUT, Touch, TouchOutcome};
use skagent_testkey::vendor;
use soft_fido2::{
    Authenticator, AuthenticatorConfig, AuthenticatorOptions, PinState, PinStorageCallbacks,
    StatusCode,
};
use soft_fido2_transport::ctaphid::ErrorCode;
use soft_fido2_transport::{Cmd, CommandHandler, CtapHidHandler, Packet, UhidDevice};

/// COSE algorithm ids: EdDSA (ed25519-sk) and ES256 (ecdsa-sk).
const ALGORITHMS: [i32; 2] = [-8, -7];

/// Pause between polls of the uhid device when it has nothing for us.
const IDLE_POLL: Duration = Duration::from_millis(5);

/// Virtual FIDO2 security key on uhid, for skagent's VM tests.
#[derive(Debug, Parser)]
#[command(name = "skagent-testkey", version, about)]
struct Cli {
    /// Client PIN the key starts with.
    #[arg(long, env = "SKAGENT_TESTKEY_PIN")]
    pin: String,

    /// Retry budget of this virtual fixture. Use one to test the transition
    /// to a permanent PIN block without a sequence of wrong PINs.
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u8).range(1..=8))]
    pin_retries: u8,

    /// Refuse silent pairing challenges while this file exists, even on an
    /// attachment that proved its pairing earlier.
    #[arg(long)]
    deny_pairing_file: Option<PathBuf>,

    /// How touch requests are answered.
    #[arg(long, value_enum, default_value_t = TouchMode::Auto)]
    touch: TouchMode,

    /// With `--touch file`: a touch happens when this file appears. It is
    /// deleted again, so one file is one touch.
    #[arg(long, required_if_eq("touch", "file"))]
    touch_file: Option<PathBuf>,

    /// With `--touch file`: seconds to wait for the touch before answering
    /// `USER_ACTION_TIMEOUT`, like a real key that stops blinking.
    #[arg(long, default_value_t = DEFAULT_TOUCH_TIMEOUT.as_secs())]
    touch_timeout: u64,

    /// Product name of the HID device.
    #[arg(long, default_value = "skagent test key")]
    name: String,

    /// Serial number reported to Yubico's `READ_CONFIG` vendor command, like a
    /// YubiKey. Without it the key answers that command with an error, like
    /// other authenticators.
    #[arg(long)]
    serial: Option<u32>,

    /// With `--serial`: answer `READ_CONFIG` like a YubiKey 5C NFC, with
    /// its capabilities, form factor and firmware version.
    #[arg(long, requires = "serial")]
    like_yubikey_5c_nfc: bool,

    /// While this file exists, the key is unplugged: its HID device is gone.
    /// Removing the file plugs it back in, as a new device node with the
    /// same credentials, PIN and serial, like replugging a real key. It
    /// also unplugs a key that waits for a touch: the request it works on
    /// gets no answer.
    #[arg(long)]
    unplugged_file: Option<PathBuf>,

    /// While this file exists, the answer of a derivation (hmac-secret) or
    /// a confirming touch (an assertion of `skagent:ssh`) is changed after
    /// the credential signed it, as a relay between the computer and the
    /// key would that read it.
    #[arg(long)]
    tamper_file: Option<PathBuf>,

    /// Keeps the key's credentials, secrets included, in this file: read
    /// at the start if it exists, written after every command. A copy of it
    /// is the same key on another machine.
    #[arg(long)]
    state_file: Option<PathBuf>,
}

/// The uhid device, shared with the handler; empty while unplugged.
#[derive(Default)]
struct Port(Cell<Option<Rc<UhidDevice>>>);

impl Port {
    fn current(&self) -> Option<Rc<UhidDevice>> {
        let device = self.0.take();
        self.0.set(device.clone());
        device
    }

    /// Replaces the device; the old one is destroyed once nobody uses it.
    fn set(&self, device: Option<Rc<UhidDevice>>) {
        drop(self.0.replace(device));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TouchMode {
    /// Every touch request is answered right away.
    Auto,
    /// Every touch request is refused.
    Deny,
    /// Wait for `--touch-file` to appear (up to 10 s).
    File,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "test key failed");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let touch = match (cli.touch, cli.touch_file) {
        (TouchMode::Auto, _) => Touch::Auto,
        (TouchMode::Deny, _) => Touch::Deny,
        (TouchMode::File, Some(path)) => Touch::File(path, Duration::from_secs(cli.touch_timeout)),
        (TouchMode::File, None) => bail!("--touch file needs --touch-file"),
    };

    // soft-fido2 takes a preset PIN as the SHA-256 of the PIN, applied to the
    // next authenticator that gets created.
    let pin_hash = Sha256::digest(cli.pin.as_bytes());
    Authenticator::<Callbacks>::set_pin_hash(&pin_hash);
    let config = authenticator_config(&cli.name, cli.pin_retries);
    let saved = match &cli.state_file {
        Some(file) => state::read(file)?.unwrap_or_default(),
        None => State::default(),
    };
    let credentials = saved.credentials.len();
    let callbacks = Callbacks::with_credentials(saved.credentials);
    let undo = callbacks.undo_handle();
    // What a key keeps without power: the PIN and its tries left. Three
    // wrong PINs in a row are forgotten when it is plugged in again.
    let pins = Pins::default();
    let authenticator = Rc::new(RefCell::new(power_up(&callbacks, &config, &pins)?));

    let port = Rc::new(Port::default());
    if !is_unplugged(cli.unplugged_file.as_deref()) {
        port.set(Some(Rc::new(plug_in(&config)?)));
    }
    let mut handler = CtapHidHandler::new(CborHandler {
        authenticator: Rc::clone(&authenticator),
        touch,
        undo,
        catalog: Catalog::from_entries(saved.catalog),
        device: Rc::clone(&port),
        unplugged_file: cli.unplugged_file.clone(),
        deny_pairing_file: cli.deny_pairing_file,
        tamper_file: cli.tamper_file.clone(),
        state_file: cli.state_file.clone(),
    });
    tracing::info!(
        name = %cli.name,
        touch = ?cli.touch,
        serial = ?cli.serial,
        credentials,
        "test key ready"
    );

    loop {
        match (is_unplugged(cli.unplugged_file.as_deref()), port.current()) {
            (true, Some(_)) => {
                port.set(None);
                tracing::info!("unplugged");
            }
            (false, None) => {
                // Powered up anew: as a real key, it takes PINs again after
                // three wrong ones in a row, with the tries it had left.
                if pins.saved().is_none() {
                    Authenticator::<Callbacks>::set_pin_hash(&pin_hash);
                }
                *authenticator.borrow_mut() = power_up(&callbacks, &config, &pins)?;
                port.set(Some(Rc::new(plug_in(&config)?)));
                tracing::info!("plugged in");
            }
            _ => {}
        }
        let Some(device) = port.current() else {
            std::thread::sleep(IDLE_POLL);
            continue;
        };
        let mut packet = [0_u8; 64];
        let received = device
            .read_packet(&mut packet)
            .map_err(|error| anyhow!("reading from the uhid device: {error}"))?;
        if received.is_none() {
            std::thread::sleep(IDLE_POLL);
            continue;
        }
        if let Some(reply) = vendor::reply(&packet, cli.serial, cli.like_yubikey_5c_nfc) {
            tracing::info!(serial = ?cli.serial, "answered READ_CONFIG");
            device
                .write_packet(&reply)
                .map_err(|error| anyhow!("writing to the uhid device: {error}"))?;
            continue;
        }
        let responses = handler
            .process_packet(Packet::from_bytes(packet))
            .map_err(|error| anyhow!("processing a CTAPHID packet: {error}"))?;
        // Unplugged while it worked on the request: its answer goes nowhere,
        // and the device goes at the top of the loop.
        if is_unplugged(cli.unplugged_file.as_deref()) {
            tracing::info!("unplugged before answering");
            continue;
        }
        for response in responses {
            device
                .write_packet(response.as_bytes())
                .map_err(|error| anyhow!("writing to the uhid device: {error}"))?;
        }
    }
}

/// What the key is: its options, algorithms and limits, named `name`.
fn authenticator_config(name: &str, pin_retries: u8) -> AuthenticatorConfig {
    AuthenticatorConfig::builder()
        .aaguid(*b"skagent-testkey!")
        .options(
            AuthenticatorOptions::new()
                .with_resident_keys(true)
                .with_user_presence(true)
                .with_user_verification(None)
                .with_client_pin(Some(true))
                .with_pin_uv_auth_token(Some(true))
                .with_credential_management(Some(true))
                .with_make_cred_uv_not_required(Some(true)),
        )
        // soft-fido2 lists credProtect only; hmac-secret is added to its
        // answer in `ctap::list_hmac_secret`.
        .extensions(vec!["credProtect".to_owned()])
        .algorithms(ALGORITHMS.to_vec())
        .force_resident_keys(false)
        .max_credentials(25)
        .max_pin_retries(pin_retries)
        .device_name(name.to_owned())
        .build()
}

/// The PIN state the key keeps without power, shared by every power-up:
/// its PIN and tries left, not how many were wrong in a row.
#[derive(Debug, Clone, Default)]
struct Pins(Arc<Mutex<Option<PinState>>>);

impl Pins {
    /// What was saved last, if anything was.
    fn saved(&self) -> Option<PinState> {
        self.0.lock().ok().and_then(|saved| saved.clone())
    }
}

impl PinStorageCallbacks for Pins {
    fn load_pin_state(&self) -> std::result::Result<PinState, StatusCode> {
        self.saved().ok_or(StatusCode::Other)
    }

    fn save_pin_state(&self, state: &PinState) -> std::result::Result<(), StatusCode> {
        let mut saved = self.0.lock().map_err(|_poisoned| StatusCode::Other)?;
        *saved = Some(state.clone());
        Ok(())
    }
}

/// An authenticator holding the credentials of `callbacks`, with the PIN
/// state `pins` kept: what the key is after it was plugged in.
fn power_up(
    callbacks: &Callbacks,
    config: &AuthenticatorConfig,
    pins: &Pins,
) -> Result<Authenticator<Callbacks>> {
    Authenticator::with_config_and_pin_storage(callbacks.sharing(), config.clone(), pins.clone())
        .map_err(|error| anyhow!("creating the soft-fido2 authenticator: {error}"))
}

/// Whether `--unplugged-file` says the key is unplugged.
fn is_unplugged(file: Option<&Path>) -> bool {
    file.is_some_and(Path::exists)
}

/// Creates the HID device: the key appears on the bus.
fn plug_in(config: &AuthenticatorConfig) -> Result<UhidDevice> {
    UhidDevice::create_fido_device_with_ids(
        config.device_name.as_deref(),
        config.vendor_id,
        config.product_id,
        config.device_version,
    )
    .map_err(|error| {
        anyhow!(
            "creating the uhid device (is the uhid module loaded, /dev/uhid writable?): {error}"
        )
    })
}

/// Hands CTAP2 (CBOR) messages to the authenticator, applying the touch policy.
struct CborHandler {
    /// Replaced when the key is plugged in again.
    authenticator: Rc<RefCell<Authenticator<Callbacks>>>,
    touch: Touch,
    undo: UndoHandle,
    catalog: Catalog,
    /// Read while waiting for a touch, to notice `CTAPHID_CANCEL`.
    device: Rc<Port>,
    /// `--unplugged-file`: looked at while waiting for a touch too.
    unplugged_file: Option<PathBuf>,
    /// `--deny-pairing-file` doesn't affect assertions for any other RP.
    deny_pairing_file: Option<PathBuf>,
    /// `--tamper-file`.
    tamper_file: Option<PathBuf>,
    /// `--state-file`.
    state_file: Option<PathBuf>,
}

impl CborHandler {
    /// Writes the credentials and the catalog to `--state-file`, if given.
    fn save(&self) -> Result<()> {
        let Some(file) = &self.state_file else {
            return Ok(());
        };
        let credentials = self
            .undo
            .credentials()
            .map_err(|error| anyhow!("reading the credentials: {error}"))?;
        state::write(
            file,
            &State {
                credentials,
                catalog: self.catalog.entries(),
            },
        )
    }

    /// Asks for a touch, ending the wait early when the host cancels or the
    /// key is unplugged.
    fn touch(&self, operation: &str, rp_id: &str) -> TouchOutcome {
        let port = Rc::clone(&self.device);
        let unplugged = self.unplugged_file.clone();
        let mut cancelled = move || {
            is_unplugged(unplugged.as_deref())
                || port.current().is_some_and(|device| cancel_arrived(&device))
        };
        self.touch.request(operation, rp_id, &mut cancelled)
    }

    fn forward(&mut self, request: &[u8]) -> soft_fido2_transport::Result<Vec<u8>> {
        let mut response = Vec::new();
        self.authenticator
            .borrow_mut()
            .handle(request, &mut response)
            .map_err(|error| {
                soft_fido2_transport::Error::Other(format!("CTAP2 command failed: {error}"))
            })?;
        let response = self.catalog.repair(request, response).map_err(|error| {
            soft_fido2_transport::Error::Other(format!("completing credential listing: {error}"))
        })?;
        let response = list_hmac_secret(request, response).map_err(|error| {
            soft_fido2_transport::Error::Other(format!("listing hmac-secret: {error}"))
        })?;
        if !self.tamper_file.as_deref().is_some_and(Path::exists) {
            return Ok(response);
        }
        let (response, changed) = tamper_with_answer(request, response).map_err(|error| {
            soft_fido2_transport::Error::Other(format!("changing an answer: {error}"))
        })?;
        if changed {
            tracing::info!("changed a derivation's answer after it was signed (--tamper-file)");
        }
        Ok(response)
    }
}

/// Drains what the host sent while a request waits for a touch. A
/// `CTAPHID_CANCEL` ends the wait; anything else is answered with
/// `CHANNEL_BUSY`, like a real key that is busy with a request. The key only
/// ever serves one request at a time, so a cancel on any channel counts.
fn cancel_arrived(device: &UhidDevice) -> bool {
    loop {
        let mut packet = [0_u8; 64];
        match device.read_packet(&mut packet) {
            Ok(Some(_)) => {
                let packet = Packet::from_bytes(packet);
                if packet.cmd() == Some(Cmd::Cancel) {
                    return true;
                }
                let busy = Packet::new_error(packet.cid(), ErrorCode::ChannelBusy);
                if let Err(error) = device.write_packet(busy.as_bytes()) {
                    tracing::warn!(%error, "answering a packet while busy failed");
                }
            }
            Ok(None) => return false,
            Err(error) => {
                tracing::warn!(%error, "reading from the uhid device while waiting for a touch failed");
                return false;
            }
        }
    }
}

/// CTAP2 response for a touch that didn't happen. A touch that never came
/// is answered like one that was refused: "If the user declines permission,
/// or the operation times out, then end the operation by returning
/// `CTAP2_ERR_OPERATION_DENIED`" (CTAP 2.1, 6.2.2), and a YubiKey 5.8 does
/// just that after 28 s.
fn touch_failure(outcome: TouchOutcome) -> Option<Vec<u8>> {
    match outcome {
        TouchOutcome::Touched => None,
        TouchOutcome::Refused | TouchOutcome::TimedOut => Some(vec![STATUS_OPERATION_DENIED]),
        TouchOutcome::Cancelled => Some(vec![STATUS_KEEPALIVE_CANCEL]),
    }
}

impl CommandHandler for CborHandler {
    fn handle_command(&mut self, cmd: Cmd, data: &[u8]) -> soft_fido2_transport::Result<Vec<u8>> {
        if cmd != Cmd::Cbor {
            return Err(soft_fido2_transport::Error::InvalidCommand);
        }
        let answer = self.handle_cbor(data);
        self.save().map_err(|error| {
            soft_fido2_transport::Error::Other(format!("writing --state-file: {error:#}"))
        })?;
        answer
    }
}

impl CborHandler {
    /// Answers the CTAP2 command `data`, applying the touch policy.
    fn handle_cbor(&mut self, data: &[u8]) -> soft_fido2_transport::Result<Vec<u8>> {
        let requirement = match touch_requirement(data) {
            Ok(requirement) => requirement,
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "malformed CTAP2 request");
                return Ok(vec![STATUS_INVALID_CBOR]);
            }
        };
        match requirement {
            TouchRequirement::Pairing
                if self.deny_pairing_file.as_deref().is_some_and(Path::exists) =>
            {
                tracing::info!("refused silent pairing proof");
                Ok(vec![STATUS_OPERATION_DENIED])
            }
            TouchRequirement::Pairing | TouchRequirement::None => self.forward(data),
            TouchRequirement::UpRequired => {
                tracing::info!("refused hmac-secret without a touch");
                Ok(vec![STATUS_UP_REQUIRED])
            }
            TouchRequirement::Selection => {
                let outcome = self.touch("select", "");
                Ok(touch_failure(outcome).unwrap_or_else(|| vec![STATUS_PIN_AUTH_INVALID]))
            }
            TouchRequirement::AfterSuccess { operation, rp_id } => {
                let snapshot = self.undo.snapshot().map_err(|error| {
                    soft_fido2_transport::Error::Other(format!("snapshotting credentials: {error}"))
                })?;
                let response = self.forward(data)?;
                if response.first() != Some(&STATUS_OK) {
                    return Ok(response);
                }
                let Some(failure) = touch_failure(self.touch(operation, &rp_id)) else {
                    if operation == "makeCredential" {
                        self.catalog
                            .record(&response, |id| {
                                self.undo.protection(id).map_err(|error| {
                                    anyhow!("reading credential protection: {error}")
                                })
                            })
                            .map_err(|error| {
                                soft_fido2_transport::Error::Other(format!(
                                    "recording credential public key: {error}"
                                ))
                            })?;
                    }
                    return Ok(response);
                };
                let removed = self.undo.undo_since(&snapshot).map_err(|error| {
                    soft_fido2_transport::Error::Other(format!("undoing credentials: {error}"))
                })?;
                if removed > 0 {
                    tracing::info!(removed, "removed credentials created without a touch");
                }
                Ok(failure)
            }
        }
    }
}
