//! Which security key holds which credential.
//!
//! A binding records the plug-in a credential last signed on and, where
//! known, the YubiKey's serial and skagent's pairing credential on the key
//! (`pairing.rs`). The plug-in tells the device apart only until it is
//! unplugged. The pairing survives replugs and agent restarts and can't be
//! faked: the device that answers its challenge is the key. The serial
//! survives too, but any device can claim it; it names the key and, for keys
//! paired before, tells a fake that claims it.
//!
//! Bindings with a serial or a pairing are remembered in a file, under a
//! digest of the credential rather than its key handle. Nothing in it is
//! secret; losing it only means selecting by touch once more.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize};
use skagent_fido::PairingCredential;

use crate::pairing::Proof;
use crate::state_files::{self, hex, parse_fixed, parse_hex};
use skagent_core::device::DeviceIdentity;
use skagent_core::pin_cache::CredentialKey;

/// The file's name in `$XDG_STATE_HOME/skagent`.
pub const DEFAULT_BINDINGS_NAME: &str = "bindings.toml";

const HEADER: &str = "\
# Which security key holds which of skagent's SSH keys, learned from
# signatures and loading: the YubiKey's serial, and skagent's pairing
# credential on the key, which it has to prove before it gets a PIN.
# skagent rewrites this file; deleting it only means selecting a key by touch
# once more. Credentials are SHA-256 digests.
";

/// Where a credential was last used.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Binding {
    /// The plug-in, unless remembered from an earlier run.
    device: Option<DeviceIdentity>,
    /// The YubiKey's serial, if it reports one.
    serial: Option<u32>,
    /// skagent's pairing credential on the key, once paired.
    pairing: Option<PairingCredential>,
}

impl Binding {
    fn remembered(&self) -> bool {
        self.serial.is_some() || self.pairing.is_some()
    }
}

/// A routing decision made without touching a device or reading a PIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// The bound plug-in, the paired key, the YubiKey with the bound serial
    /// (unpaired), or the only device on first use.
    Direct(DeviceIdentity),
    /// Several candidates, or the device of an unpaired binding without a
    /// serial is gone: the user selects by touch.
    Touch,
    /// The security key isn't plugged in: wait for it.
    Wait(Missing),
    /// Several connected devices claim to be the key holding the credential
    /// (its serial, or even its pairing). At most one of them is, so none
    /// gets the PIN.
    Ambiguous {
        /// The serial claimed, if known.
        serial: Option<u32>,
    },
    /// A device reports the serial of the paired key but can't prove the
    /// pairing: a fake, or the key was reset.
    Unrecognized {
        /// The serial.
        serial: u32,
    },
}

/// What a request waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    /// Nothing is plugged in.
    Nothing {
        /// The YubiKey holding the credential, if known.
        serial: Option<u32>,
    },
    /// Other security keys are plugged in, not the one holding the
    /// credential.
    Elsewhere {
        /// The YubiKey holding the credential, if known.
        serial: Option<u32>,
        /// One of the others, if it reports a serial.
        other: Option<u32>,
    },
}

impl Missing {
    /// The YubiKey waited for, if known.
    #[must_use]
    pub fn serial(self) -> Option<u32> {
        match self {
            Self::Nothing { serial } | Self::Elsewhere { serial, .. } => serial,
        }
    }
}

/// Where a key's security key is right now, as far as skagent can tell.
/// Listing keys puts the ones on a plugged-in security key first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Presence {
    /// Its security key is plugged in.
    Present,
    /// Not known: never used, or nothing tells the devices apart.
    Unknown,
    /// Its security key isn't plugged in.
    Absent,
}

/// `items` reordered by their `presence`: present first, then unknown, then
/// absent, each group in its order. Items without a presence count as
/// unknown.
#[must_use]
pub fn present_first<T>(items: Vec<T>, presence: &[Presence]) -> Vec<T> {
    let mut placed: Vec<(Presence, T)> = presence
        .iter()
        .copied()
        .chain(std::iter::repeat(Presence::Unknown))
        .zip(items)
        .collect();
    // Stable: equals keep their order.
    placed.sort_by_key(|(presence, _)| *presence);
    placed.into_iter().map(|(_, item)| item).collect()
}

/// A request gave up waiting for its security key to be plugged in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotPluggedIn {
    /// The YubiKey it waited for, if known.
    pub serial: Option<u32>,
}

impl fmt::Display for NotPluggedIn {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.serial {
            Some(serial) => write!(
                formatter,
                "the YubiKey with serial {serial} wasn't plugged in"
            ),
            None => formatter.write_str("no security key was plugged in"),
        }
    }
}

impl std::error::Error for NotPluggedIn {}

/// How long a wait for a security key that ran out keeps requests for the
/// same one from waiting again: as long as the popup says that it wasn't
/// plugged in.
pub const RAN_OUT_FOR: Duration = skagent_popup::LONGEST_LINGER;

/// Stable identity of an absent device, independent of how it is named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WaitTarget {
    /// A binding known from its pairing credential.
    Paired([u8; 32]),
    /// An unpaired device with a serial number.
    Serial(u32),
    /// No stable identity, including requests to load any device.
    Any,
}

impl From<Option<u32>> for WaitTarget {
    fn from(serial: Option<u32>) -> Self {
        serial.map_or(Self::Any, Self::Serial)
    }
}

/// The waits for a security key that ran out a moment ago
/// ([`RAN_OUT_FOR`]), by binding. A request that would wait for the same
/// one fails at once instead ([`RanOutAMomentAgo`]): a client tries its next
/// key right after a refusal (ssh does), and a wait behind the screen that
/// says it was too late would ask for the security key once the user
/// plugged it in, for a request they took for over. Time comes in as an
/// argument.
#[derive(Debug, Default)]
pub struct RanOut(Mutex<Vec<(WaitTarget, Instant)>>);

impl RanOut {
    /// A wait for `target` ran out at `now`.
    pub fn note(&self, target: impl Into<WaitTarget>, now: Instant) {
        let target = target.into();
        let mut ran_out = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        ran_out.retain(|&(other, at)| other != target && within(at, now));
        ran_out.push((target, now));
    }

    /// Whether a wait for `target` ran out a moment before `now`.
    #[must_use]
    pub fn recently(&self, target: impl Into<WaitTarget>, now: Instant) -> bool {
        let target = target.into();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|&(other, at)| other == target && within(at, now))
    }

    /// Whether any wait ran out a moment before `now`: nothing else needs
    /// looking at otherwise.
    #[must_use]
    pub fn any(&self, now: Instant) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|&(_, at)| within(at, now))
    }
}

/// Whether `now` is within [`RAN_OUT_FOR`] after `at`.
fn within(at: Instant, now: Instant) -> bool {
    now.checked_duration_since(at)
        .is_some_and(|since| since < RAN_OUT_FOR)
}

/// A login's request for a key whose security key isn't plugged in ended
/// at once, or while it waited, because the security key of a key ssh
/// offers after it on the same connection is plugged in: ssh goes on to
/// that one. Nothing of it is said: a popup it waited in shows that key
/// being looked for, and the next request takes the popup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GaveWay {
    /// The YubiKey it waited for, if known.
    pub serial: Option<u32>,
    /// The YubiKey plugged in instead, if known.
    pub other: Option<u32>,
    /// The key ssh offers next whose security key is plugged in.
    pub next: CredentialKey,
}

impl fmt::Display for GaveWay {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("not waiting for ")?;
        match self.serial {
            Some(serial) => write!(formatter, "the YubiKey with serial {serial}")?,
            None => formatter.write_str("its security key")?,
        }
        formatter.write_str(": ")?;
        match self.other {
            Some(other) => write!(formatter, "the YubiKey with serial {other}")?,
            None => formatter.write_str("a security key")?,
        }
        formatter.write_str(" holds a key ssh offers after this one, and is plugged in")
    }
}

impl std::error::Error for GaveWay {}

/// A request didn't wait for its security key: a wait for the same one ran
/// out a moment ago ([`RanOut`]) and it still isn't plugged in. What the
/// user was shown for that wait stands for this request too: it shows
/// nothing of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RanOutAMomentAgo {
    /// The YubiKey it would have waited for, if known.
    pub serial: Option<u32>,
}

impl fmt::Display for RanOutAMomentAgo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a wait for ")?;
        match self.serial {
            Some(serial) => write!(formatter, "the YubiKey with serial {serial}")?,
            None => formatter.write_str("a security key")?,
        }
        formatter
            .write_str(" ran out a moment ago and it still isn't plugged in: not waiting again")
    }
}

impl std::error::Error for RanOutAMomentAgo {}

/// Several security keys claimed to be the one holding a credential; the
/// request was refused rather than guessing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerialClaimedTwice {
    /// The serial claimed, if known.
    pub serial: Option<u32>,
}

impl fmt::Display for SerialClaimedTwice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.serial {
            Some(serial) => write!(
                formatter,
                "several security keys report serial {serial}, so one of them pretends to be that \
                 YubiKey; not sending the PIN to any"
            ),
            None => formatter.write_str(
                "several security keys claim to be the one holding the key; not sending the PIN \
                 to any",
            ),
        }
    }
}

impl std::error::Error for SerialClaimedTwice {}

/// A device claimed the serial of a paired key but couldn't prove the
/// pairing; the request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unrecognized {
    /// The serial it claimed.
    pub serial: u32,
}

impl fmt::Display for Unrecognized {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the security key reporting serial {} can't prove skagent's pairing: it isn't the \
             YubiKey skagent paired (a fake, or it was reset); not sending the PIN",
            self.serial
        )
    }
}

impl std::error::Error for Unrecognized {}

/// Credential-to-device associations, independent of cached PINs.
#[derive(Debug, Default)]
pub struct Bindings {
    entries: HashMap<[u8; 32], Binding>,
    /// Where bindings with a serial or a pairing are remembered, if anywhere.
    file: state_files::Snapshot,
}

impl Bindings {
    /// The bindings remembered in `file`, remembering further ones there. A
    /// missing file holds none; one that can't be read is ignored with a
    /// warning and left untouched for the rest of the session.
    #[must_use]
    pub fn remembered_in(file: PathBuf) -> Self {
        let entries = match read_remembered(&file) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!(file = %file.display(), error = %format!("{error:#}"), "leaving unreadable bindings untouched");
                return Self {
                    file: state_files::Snapshot::unreadable(),
                    ..Self::default()
                };
            }
        };
        tracing::debug!(
            file = %file.display(),
            remembered = entries.len(),
            "read the remembered bindings"
        );
        Self {
            entries,
            file: state_files::Snapshot::at(file),
        }
    }

    /// Binds a credential after a successful assertion or PIN-authenticated
    /// enumeration on `device`. A credential lives on one device only, so a
    /// serial or pairing known from before stays when this time there is
    /// none.
    pub fn bind(
        &mut self,
        key: &CredentialKey,
        device: DeviceIdentity,
        serial: Option<u32>,
        pairing: Option<PairingCredential>,
    ) {
        let changed = self.observe(key, device, serial, pairing);
        self.save(changed);
    }

    /// Commits the credentials observed together in one file replacement.
    pub fn bind_many<'a>(
        &mut self,
        keys: impl IntoIterator<Item = &'a CredentialKey>,
        device: &DeviceIdentity,
        serial: Option<u32>,
        pairing: Option<&PairingCredential>,
    ) {
        let mut changed = false;
        for key in keys {
            changed |= self.observe(key, device.clone(), serial, pairing.cloned());
        }
        self.save(changed);
    }

    fn observe(
        &mut self,
        key: &CredentialKey,
        device: DeviceIdentity,
        serial: Option<u32>,
        pairing: Option<PairingCredential>,
    ) -> bool {
        let digest = key.digest();
        let before = self.entries.get(&digest).cloned();
        let binding = Binding {
            device: Some(device),
            serial: serial.or(before.as_ref().and_then(|before| before.serial)),
            pairing: pairing.or_else(|| before.as_ref().and_then(|before| before.pairing.clone())),
        };
        let changed = binding.remembered()
            && before.is_none_or(|before| {
                before.serial != binding.serial || before.pairing != binding.pairing
            });
        self.entries.insert(digest, binding);
        changed
    }

    /// Removes an identity's binding, not merely its PIN.
    pub fn forget(&mut self, key: &CredentialKey) {
        self.forget_many(std::slice::from_ref(key));
    }

    /// Removes only the named credentials, writing at most once.
    pub fn forget_many(&mut self, keys: &[CredentialKey]) {
        let mut changed = false;
        for key in keys {
            changed |= self
                .entries
                .remove(&key.digest())
                .is_some_and(|binding| binding.remembered());
        }
        self.save(changed);
    }

    /// Removes all associations when the agent unloads all identities.
    pub fn clear(&mut self) {
        let remembered = self.entries.values().any(Binding::remembered);
        self.entries.clear();
        self.save(remembered);
    }

    /// Identity a wait can recognize after the original plug-in is gone.
    #[must_use]
    pub fn wait_target(&self, key: &CredentialKey) -> WaitTarget {
        self.pairing_of(key).map_or_else(
            || self.serial_of(key).into(),
            |pairing| WaitTarget::Paired(pairing.public_key),
        )
    }

    /// The serial of the YubiKey `key` is bound to, if it reported one.
    #[must_use]
    pub fn serial_of(&self, key: &CredentialKey) -> Option<u32> {
        self.entries
            .get(&key.digest())
            .and_then(|binding| binding.serial)
    }

    /// Whether skagent knows where `key` lives.
    #[must_use]
    pub fn knows(&self, key: &CredentialKey) -> bool {
        self.entries.contains_key(&key.digest())
    }

    /// Where `key`'s security key is among `devices`, decided like
    /// [`Bindings::resolve`] would route it.
    #[must_use]
    pub fn presence(
        &self,
        key: &CredentialKey,
        devices: &[DeviceIdentity],
        serial_of: impl Fn(&DeviceIdentity) -> Option<u32>,
        proof_of: impl Fn(&DeviceIdentity) -> Proof,
    ) -> Presence {
        if !self.knows(key) {
            return Presence::Unknown;
        }
        match self.resolve(Some(key), devices, serial_of, proof_of) {
            Resolution::Direct(_) => Presence::Present,
            Resolution::Touch => Presence::Unknown,
            Resolution::Wait(_)
            | Resolution::Ambiguous { .. }
            | Resolution::Unrecognized { .. } => Presence::Absent,
        }
    }

    /// The pairing of `key`'s security key, once paired.
    #[must_use]
    pub fn pairing_of(&self, key: &CredentialKey) -> Option<&PairingCredential> {
        self.entries
            .get(&key.digest())
            .and_then(|binding| binding.pairing.as_ref())
    }

    /// The plug-in `key` was last used on, if this run of the agent used it.
    #[must_use]
    pub fn device_of(&self, key: &CredentialKey) -> Option<&DeviceIdentity> {
        self.entries
            .get(&key.digest())
            .and_then(|binding| binding.device.as_ref())
    }

    /// The pairing of a binding made on the plug-in `device`: what it holds,
    /// since a plug-in can't become another device.
    #[must_use]
    pub fn pairing_on(&self, device: &DeviceIdentity) -> Option<&PairingCredential> {
        self.entries
            .values()
            .filter(|binding| binding.device.as_ref() == Some(device))
            .find_map(|binding| binding.pairing.as_ref())
    }

    /// The proof required before a PIN attempt. A serial may require a proof
    /// even during discovery, but cannot supply it. Neither an unbound request
    /// nor a cached placement proof can waive an existing pairing.
    ///
    /// # Errors
    /// Refuses conflicting expectations rather than choosing a pairing.
    pub fn expected_pairing(
        &self,
        key: Option<&CredentialKey>,
        device: &DeviceIdentity,
        serial: Option<u32>,
        placed: Option<[u8; 32]>,
    ) -> Result<Option<&PairingCredential>> {
        let mut expected = key.and_then(|key| self.pairing_of(key));
        for binding in self.entries.values() {
            let Some(pairing) = binding.pairing.as_ref() else {
                continue;
            };
            if binding.device.as_ref() == Some(device)
                || serial.is_some_and(|id| binding.serial == Some(id))
                || placed == Some(pairing.public_key)
            {
                ensure!(
                    expected.is_none_or(|p| p == pairing),
                    "conflicting pairings for this security key; refusing the PIN"
                );
                expected = Some(pairing);
            }
        }
        Ok(expected)
    }

    /// Whether resolving `key` needs the serials of `devices`: its YubiKey
    /// is known, but its plug-in isn't among them.
    #[must_use]
    pub fn needs_serials(&self, key: Option<&CredentialKey>, devices: &[DeviceIdentity]) -> bool {
        self.away(key, devices)
            .is_some_and(|binding| binding.serial.is_some())
    }

    /// The pairing the devices must prove to resolve `key`: it is paired,
    /// but its plug-in isn't among `devices`.
    #[must_use]
    pub fn needs_proof(
        &self,
        key: Option<&CredentialKey>,
        devices: &[DeviceIdentity],
    ) -> Option<&PairingCredential> {
        self.away(key, devices)
            .and_then(|binding| binding.pairing.as_ref())
    }

    /// What `devices` have to answer for every bound key to be placed or
    /// routed: whether YubiKey serials are needed, and the pairings to
    /// prove, each once, for the bound keys whose plug-in isn't among them.
    #[must_use]
    pub fn needed_by_all(&self, devices: &[DeviceIdentity]) -> (bool, Vec<PairingCredential>) {
        let away: Vec<&Binding> = self
            .entries
            .values()
            .filter(|binding| {
                !binding
                    .device
                    .as_ref()
                    .is_some_and(|device| devices.contains(device))
            })
            .collect();
        let serials = away.iter().any(|binding| binding.serial.is_some());
        let mut pairings: Vec<PairingCredential> = Vec::new();
        for pairing in away.iter().filter_map(|binding| binding.pairing.as_ref()) {
            if !pairings
                .iter()
                .any(|known| known.public_key == pairing.public_key)
            {
                pairings.push(pairing.clone());
            }
        }
        (serials, pairings)
    }

    /// `key`'s binding, if its plug-in isn't among `devices`.
    fn away(&self, key: Option<&CredentialKey>, devices: &[DeviceIdentity]) -> Option<&Binding> {
        key.and_then(|key| self.entries.get(&key.digest()))
            .filter(|binding| {
                !binding
                    .device
                    .as_ref()
                    .is_some_and(|device| devices.contains(device))
            })
    }

    /// Chooses among the connected `devices` for `key` (`None`: loading,
    /// from any device). `serial_of` tells a device's serial, if known;
    /// `proof_of`, what it answered to the challenge of `key`'s pairing.
    ///
    /// Never another device in place of a known one: a paired key is the
    /// device that proves the pairing, and a device claiming its serial
    /// without the proof is refused; an unpaired YubiKey is recognized by its
    /// serial, unless two devices claim it; a lost binding without either
    /// needs a touch; a key that isn't plugged in is waited for. The only
    /// device is used for a credential seen for the first time.
    #[must_use]
    pub fn resolve(
        &self,
        key: Option<&CredentialKey>,
        devices: &[DeviceIdentity],
        serial_of: impl Fn(&DeviceIdentity) -> Option<u32>,
        proof_of: impl Fn(&DeviceIdentity) -> Proof,
    ) -> Resolution {
        let Some(binding) = key.and_then(|key| self.entries.get(&key.digest())) else {
            return match devices {
                [] => Resolution::Wait(Missing::Nothing { serial: None }),
                [only] => Resolution::Direct(only.clone()),
                _ => Resolution::Touch,
            };
        };
        if let Some(device) = binding
            .device
            .as_ref()
            .filter(|device| devices.contains(device))
        {
            return Resolution::Direct(device.clone());
        }
        let serial = binding.serial;
        if binding.pairing.is_some() {
            let mut proven = devices
                .iter()
                .filter(|device| proof_of(device) == Proof::Proven);
            match (proven.next(), proven.next()) {
                (Some(device), None) => return Resolution::Direct(device.clone()),
                (Some(_), Some(_)) => return Resolution::Ambiguous { serial },
                (None, _) => {}
            }
            if let Some(serial) = serial {
                let fake = devices.iter().any(|device| {
                    serial_of(device) == Some(serial) && proof_of(device) == Proof::Disproven
                });
                if fake {
                    return Resolution::Unrecognized { serial };
                }
            }
            return Resolution::Wait(missing(serial, devices, &serial_of));
        }
        let Some(serial) = serial else {
            return if devices.is_empty() {
                Resolution::Wait(Missing::Nothing { serial: None })
            } else {
                Resolution::Touch
            };
        };
        let mut claiming = devices
            .iter()
            .filter(|device| serial_of(device) == Some(serial));
        match (claiming.next(), claiming.next()) {
            (Some(device), None) => Resolution::Direct(device.clone()),
            (Some(_), Some(_)) => Resolution::Ambiguous {
                serial: Some(serial),
            },
            (None, _) => Resolution::Wait(missing(Some(serial), devices, &serial_of)),
        }
    }

    /// Current persistence status; a new observation retries a failed write.
    #[must_use]
    pub const fn health(&self) -> state_files::Health {
        self.file.health
    }

    fn save(&mut self, changed: bool) {
        let _reported = self
            .file
            .save(changed, |file| write_remembered(file, &self.entries));
    }
}

/// What a request for the key with `serial` waits for among `devices`.
fn missing(
    serial: Option<u32>,
    devices: &[DeviceIdentity],
    serial_of: impl Fn(&DeviceIdentity) -> Option<u32>,
) -> Missing {
    if devices.is_empty() {
        Missing::Nothing { serial }
    } else {
        Missing::Elsewhere {
            serial,
            other: devices.iter().find_map(serial_of),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RememberedFile {
    version: u32,
    #[serde(default)]
    binding: Vec<Remembered>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Remembered {
    credential: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    serial: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pairing_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pairing_key: Option<String>,
}

fn read_remembered(file: &Path) -> Result<HashMap<[u8; 32], Binding>> {
    let Some(text) = state_files::read(file)? else {
        return Ok(HashMap::new());
    };
    let parsed: RememberedFile = state_files::parse(file, &text)?;
    parsed
        .binding
        .into_iter()
        .map(|remembered| {
            let pairing = match (remembered.pairing_id, remembered.pairing_key) {
                (Some(id), Some(public_key)) => Some(PairingCredential {
                    id: parse_hex(&id, 1024).context("pairing id")?,
                    public_key: parse_fixed(&public_key).context("pairing key")?,
                }),
                (None, None) => None,
                _ => anyhow::bail!("a pairing needs both pairing-id and pairing-key"),
            };
            ensure!(
                remembered.serial.is_some() || pairing.is_some(),
                "a remembered binding without a serial or a pairing"
            );
            Ok((
                parse_fixed(&remembered.credential).context("credential digest")?,
                Binding {
                    device: None,
                    serial: remembered.serial,
                    pairing,
                },
            ))
        })
        .collect()
}

/// Replaces `file` with the bindings worth remembering.
fn write_remembered(file: &Path, entries: &HashMap<[u8; 32], Binding>) -> Result<()> {
    let mut binding: Vec<Remembered> = entries
        .iter()
        .filter(|(_, binding)| binding.remembered())
        .map(|(digest, binding)| Remembered {
            credential: hex(digest),
            serial: binding.serial,
            pairing_id: binding.pairing.as_ref().map(|pairing| hex(&pairing.id)),
            pairing_key: binding
                .pairing
                .as_ref()
                .map(|pairing| hex(&pairing.public_key)),
        })
        .collect();
    binding.sort_by(|left, right| left.credential.cmp(&right.credential));
    let contents = RememberedFile {
        version: state_files::FORMAT_VERSION,
        binding,
    };
    state_files::write(file, &state_files::text(HEADER, &contents)?)
}
