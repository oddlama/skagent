//! The configuration file: how the user names their SSH keys and security
//! keys.
//!
//! ```toml
//! [keys."SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ"]
//! emoji = "🦊"
//! label = "github-work"
//! # Logins without a touch once the user granted it (`touchless.rs`).
//! touch-logins = "local"
//! # What the popup sounds like for it (`sound.rs`).
//! sound = "/home/me/sounds/fox.oga"
//!
//! # A YubiKey, by its serial.
//! [security-keys.12345678]
//! name = "Desk 5C NFC"
//! emoji = "🦊"
//!
//! # Any security key skagent paired with, by its pairing (the agent logs
//! # it when it pairs).
//! [security-keys.pairing-9f86d081884c7d65]
//! name = "Travel key"
//! emoji = "🐸"
//!
//! [popup]
//! renderer = "gpu"
//! appearance = "dark"
//! scale = 1.25
//!
//! [popup.dark]
//! accent = "#88c0d0"
//!
//! [popup.sounds]
//! default = "/home/me/sounds/ask.oga"
//! failed = "/home/me/sounds/oh-no.oga"
//! ```
//!
//! Everything is optional, and nothing in it is secret. Unknown settings are
//! refused, so a typo can't silently do nothing. The exception is `[popup]`
//! (see `skagent_popup::style`, and [`crate::sound`] for its sounds): how
//! the popup looks and sounds is cosmetic, so a setting there that can't be
//! used is skipped with a warning instead of stopping the agent. What it
//! draws with isn't cosmetic, and is treated the same: an unusable
//! `renderer` leaves the default, `auto`, with which the popup works
//! wherever it can. home-manager generates the file from
//! `services.skagent.keys`, `services.skagent.securityKeys` and
//! `services.skagent.popup`.

pub mod settings;
use settings::Settings;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use serde::Deserialize;
use skagent_popup::style::Style;

use crate::destination::{ConfiguredDestination, MAX_CONFIGURED_DESTINATIONS};
use crate::sound::{Sounds, check_sound};
use skagent_core::touchless::{Forwarded, Touch};

/// File name below `$XDG_CONFIG_HOME/skagent`.
pub const DEFAULT_CONFIG_NAME: &str = "config.toml";

/// Longest label or YubiKey name, in characters.
pub const MAX_NAME_CHARS: usize = 64;

/// Longest emoji, in characters. Emoji sequences (families, flags, skin tones)
/// are made of several characters.
pub const MAX_EMOJI_CHARS: usize = 16;

/// Length of the base64 part of an SSH SHA-256 fingerprint.
const FINGERPRINT_BASE64_CHARS: usize = 43;

/// How a pairing is named in the file: `pairing-` and the first bytes of
/// the SHA-256 digest of its public key, in hex.
const PAIRING_PREFIX: &str = "pairing-";
/// Bytes of the digest in a pairing's name.
const PAIRING_NAME_BYTES: usize = 8;

/// The parsed configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    /// Effective daemon settings.
    pub settings: Settings,
    derived: Vec<ConfiguredDerived>,
    keys: BTreeMap<String, KeyConfig>,
    security_keys: BTreeMap<u32, SecurityKeyConfig>,
    /// By the name of their pairing (`pairing-…`).
    paired: BTreeMap<String, SecurityKeyConfig>,
    /// The destinations of derived keys, read: by the key's fingerprint.
    destinations: BTreeMap<String, Vec<ConfiguredDestination>>,
    style: Style,
    sounds: Sounds,
    warnings: Vec<String>,
}

/// What the agent knows of a security key, to name it by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// A YubiKey's serial.
    pub serial: Option<u32>,
    /// The public key of skagent's pairing credential on it, once paired.
    pub pairing: Option<[u8; 32]>,
    /// A YubiKey's model (`YubiKey 5C NFC`), if it was plugged in while the
    /// agent ran.
    pub model: Option<String>,
    /// What another make's USB product string calls it.
    pub make: Option<String>,
}

/// How an SSH key is shown, and when it may sign without a touch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct KeyConfig {
    /// Shown in the popup's avatar.
    pub emoji: Option<String>,
    /// Shown instead of the key's comment.
    pub label: Option<String>,
    /// When logins may go without a touch, once granted. Unset: what the
    /// key's flags say.
    pub touch_logins: Option<Touch>,
    /// When signatures of data (SSHSIG: git, `ssh-keygen -Y sign`) may go
    /// without a touch, once granted. Unset: never.
    pub touch_signatures: Option<Touch>,
    /// What forwarded requests get. Unset: a touch.
    pub forwarded: Option<Forwarded>,
    /// For an SSH key derived from a security key: its public key line, as
    /// `skagent ssh new` printed it. `skagent load` adds it on a machine
    /// that doesn't know it, and every derivation of it is checked against
    /// it.
    pub derived: Option<String>,
    /// For a derived key: the security key that holds it, by its serial
    /// or skagent's pairing with it (`pairing-…`), as `[security-keys]`
    /// names security keys. `skagent load` adds it only from that one.
    pub security_key: Option<String>,
    /// For a derived key: where it may be used, as `ssh-add -h` takes it
    /// (`host`, `jump>user@host`). Unset: anywhere.
    pub destinations: Option<Vec<String>>,
    /// The popup's sound for this machine's requests with the key, instead
    /// of `[popup.sounds]`' for the PIN, the touch and the plug-in: a
    /// file's absolute path.
    pub sound: Option<PathBuf>,
}

/// How a security key is shown.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityKeyConfig {
    /// E.g. `Desk 5C NFC`.
    pub name: Option<String>,
    /// Shown as its picture in the popup.
    pub emoji: Option<String>,
}

/// A derived SSH key the configuration names ([`KeyConfig::derived`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredDerived {
    /// Its fingerprint, `SHA256:…`.
    pub fingerprint: String,
    /// What derives it.
    pub descriptor: crate::derived::descriptor::Descriptor,
    /// Its public key, of the descriptor's type.
    pub public: ssh_agent_lib::ssh_key::public::KeyData,
    /// The comment after the descriptor, if any.
    pub comment: Option<String>,
    /// The security key that holds it, as the configuration names it: a
    /// serial, or `pairing-…`.
    pub security_key: Option<String>,
}

/// Why a setting of `key`, a derived key of `policy`, can't apply, if one
/// can't: the policy is part of the key and the most it may do. A key that
/// unlocks signs its logins without a touch once unlocked, and batches play
/// no part for it; a key of the policy `touch` goes without a touch only in
/// batches. The settings that say otherwise would be dropped.
#[must_use]
pub fn inapplicable(policy: crate::derived::descriptor::Policy, key: &KeyConfig) -> Option<String> {
    if policy.unlocks() {
        if matches!(key.touch_logins, Some(Touch::Always | Touch::Batch)) {
            return Some(format!(
                "a key of the policy {policy} signs its logins without a touch once unlocked: \
                 touch-logins can only be \"local\" for it"
            ));
        }
        if key.touch_signatures == Some(Touch::Batch) {
            return Some(format!(
                "batches play no part for a key of the policy {policy}: touch-signatures is \
                 \"always\" or \"local\" for it"
            ));
        }
    } else if key.touch_logins == Some(Touch::Local) || key.touch_signatures == Some(Touch::Local) {
        return Some(format!(
            "a key of the policy {policy} goes without a touch only in batches: touch-logins and \
             touch-signatures are \"always\" or \"batch\" for it"
        ));
    }
    None
}

/// The derived key `line` names, if it is one derived key's line as skagent
/// writes it, on `security_key` if named.
fn configured_derived(line: &str, security_key: Option<&str>) -> Result<ConfiguredDerived> {
    crate::derived::descriptor::check_line(line)?;
    let recovery: crate::derived::descriptor::Recovery = line.parse()?;
    let public = recovery
        .public
        .context("a public key line without its key")?;
    Ok(ConfiguredDerived {
        fingerprint: public
            .fingerprint(ssh_agent_lib::ssh_key::HashAlg::Sha256)
            .to_string(),
        descriptor: recovery.descriptor,
        public,
        comment: recovery.comment,
        // A serial as the agent compares it: its number, not its digits.
        security_key: security_key.map(|named| {
            parse_serial(named).map_or_else(|_| named.to_owned(), |serial| serial.to_string())
        }),
    })
}

/// The file as written, before validation.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawConfig {
    #[serde(default)]
    cache: settings::Cache,
    #[serde(default)]
    batch: settings::Batch,
    #[serde(default)]
    age: settings::Age,
    #[serde(default)]
    agent: settings::Agent,
    #[serde(default)]
    keys: BTreeMap<String, KeyConfig>,
    #[serde(default)]
    security_keys: BTreeMap<String, SecurityKeyConfig>,
    /// Checked setting by setting, see the module documentation.
    #[serde(default)]
    popup: toml::Table,
}

impl Config {
    /// Parses and validates the contents of a configuration file.
    ///
    /// # Errors
    ///
    /// Returns an error naming the first setting that is malformed, unknown
    /// or out of range.
    pub fn parse(text: &str) -> Result<Self> {
        let raw: RawConfig = toml::from_str(text).context("parsing the configuration")?;
        let settings = Settings::from_tables(raw.cache, &raw.batch, &raw.age, raw.agent)?;
        let mut derived: Vec<ConfiguredDerived> = Vec::new();
        let mut destinations = BTreeMap::new();
        for (fingerprint, key) in &raw.keys {
            check_fingerprint(fingerprint)?;
            Self::check_key_shown(fingerprint, key)?;
            if let Some(line) = &key.derived {
                let named = configured_derived(line, key.security_key.as_deref())
                    .with_context(|| format!("the derived key of {fingerprint}"))?;
                ensure!(
                    named.fingerprint == *fingerprint,
                    "the derived key of {fingerprint} is another key, {}",
                    named.fingerprint
                );
                ensure!(
                    !derived
                        .iter()
                        .any(|entry| entry.descriptor == named.descriptor),
                    "two derived keys are derived by {}",
                    named.descriptor
                );
                if let Some(problem) = inapplicable(named.descriptor.policy, key) {
                    bail!("key {fingerprint}: {problem}");
                }
                derived.push(named);
            }
            if let Some(named) = &key.destinations {
                ensure!(
                    key.derived.is_some(),
                    "key {fingerprint} names destinations, which only a derived key does \
                     (ssh-add -h constrains other keys)"
                );
                ensure!(
                    (1..=MAX_CONFIGURED_DESTINATIONS).contains(&named.len()),
                    "key {fingerprint} names 1 to {MAX_CONFIGURED_DESTINATIONS} destinations"
                );
                let read = named
                    .iter()
                    .map(|destination| {
                        destination
                            .parse::<ConfiguredDestination>()
                            .with_context(|| format!("a destination of key {fingerprint}"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                destinations.insert(fingerprint.clone(), read);
            }
            if let Some(security_key) = &key.security_key {
                ensure!(
                    key.derived.is_some(),
                    "key {fingerprint} names a security key, which only a derived key does"
                );
                if security_key.starts_with(PAIRING_PREFIX) {
                    check_pairing_name(security_key)?;
                } else {
                    parse_serial(security_key)?;
                }
            }
        }
        let mut security_keys = BTreeMap::new();
        let mut paired = BTreeMap::new();
        for (id, security_key) in raw.security_keys {
            ensure!(
                security_key.name.is_some() || security_key.emoji.is_some(),
                "security key {id} has neither a name nor an emoji"
            );
            if let Some(name) = &security_key.name {
                check_text(name, MAX_NAME_CHARS)
                    .with_context(|| format!("the name of security key {id}"))?;
            }
            if let Some(emoji) = &security_key.emoji {
                check_text(emoji, MAX_EMOJI_CHARS)
                    .with_context(|| format!("the emoji of security key {id}"))?;
            }
            if id.starts_with(PAIRING_PREFIX) {
                check_pairing_name(&id)?;
                paired.insert(id, security_key);
            } else if security_keys
                .insert(parse_serial(&id)?, security_key)
                .is_some()
            {
                bail!("security key {id} is configured twice");
            }
        }
        let (style, mut warnings) = Style::from_table(&raw.popup);
        let (sounds, skipped) = Self::sounds_of(&raw.popup, &raw.keys);
        warnings.extend(skipped);
        Ok(Self {
            settings,
            derived,
            keys: raw.keys,
            security_keys,
            paired,
            destinations,
            style,
            sounds,
            warnings,
        })
    }

    /// The sounds the `[popup]` table and the keys name, and a warning for
    /// each setting of the table that was skipped.
    fn sounds_of(popup: &toml::Table, keys: &BTreeMap<String, KeyConfig>) -> (Sounds, Vec<String>) {
        let (sounds, warnings) = popup
            .get("sounds")
            .map(Sounds::from_value)
            .unwrap_or_default();
        let sounds = keys
            .iter()
            .filter_map(|(fingerprint, key)| Some((fingerprint, key.sound.as_ref()?)))
            .fold(sounds, |sounds, (fingerprint, sound)| {
                sounds.with_key(fingerprint.clone(), sound.clone())
            });
        (sounds, warnings)
    }

    fn check_key_shown(fingerprint: &str, key: &KeyConfig) -> Result<()> {
        if let Some(emoji) = &key.emoji {
            check_text(emoji, MAX_EMOJI_CHARS)
                .with_context(|| format!("the emoji of key {fingerprint}"))?;
        }
        if let Some(label) = &key.label {
            check_text(label, MAX_NAME_CHARS)
                .with_context(|| format!("the label of key {fingerprint}"))?;
        }
        if let Some(sound) = &key.sound {
            check_sound(sound).with_context(|| format!("the sound of key {fingerprint}"))?;
        }
        Ok(())
    }

    /// How the popup looks.
    #[must_use]
    pub const fn style(&self) -> &Style {
        &self.style
    }

    /// What the popup sounds like, each key's own included.
    #[must_use]
    pub const fn sounds(&self) -> &Sounds {
        &self.sounds
    }

    /// The settings that were skipped, one line each: `popup.dark.acent: no
    /// such colour …`.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Reads `path`. With `required` false a missing file is an empty
    /// configuration.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be read (or is missing and
    /// `required`), or doesn't parse.
    pub fn load(path: &Path, required: bool) -> Result<Self> {
        Ok(Self::read(path, required)?.unwrap_or_default())
    }

    /// Reads once, distinguishing absence of an optional file from an I/O error.
    ///
    /// # Errors
    /// Fails for missing required files, unreadable files and invalid settings.
    pub fn read(path: &Path, required: bool) -> Result<Option<Self>> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound && !required => {
                return Ok(None);
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("reading the configuration {}", path.display()));
            }
        };
        Self::parse(&text)
            .map(Some)
            .with_context(|| format!("in the configuration {}", path.display()))
    }

    /// How the key with `fingerprint` (`SHA256:…`) is shown, if configured.
    #[must_use]
    pub fn key(&self, fingerprint: &str) -> Option<&KeyConfig> {
        self.keys.get(fingerprint)
    }

    /// The derived SSH keys the configuration names, in the order of their
    /// fingerprints. Each was checked when the file was read.
    #[must_use]
    pub fn derived_keys(&self) -> Vec<ConfiguredDerived> {
        self.derived.clone()
    }

    /// The destinations of the derived keys the configuration constrains,
    /// by their fingerprints: at least one for each.
    #[must_use]
    pub fn derived_destinations(&self) -> &BTreeMap<String, Vec<ConfiguredDestination>> {
        &self.destinations
    }

    /// The derived key the configuration names with `descriptor`, if any.
    #[must_use]
    pub fn derived_key(
        &self,
        descriptor: &crate::derived::descriptor::Descriptor,
    ) -> Option<ConfiguredDerived> {
        self.derived
            .iter()
            .find(|named| named.descriptor == *descriptor)
            .cloned()
    }

    /// The label of the key with `fingerprint`, if configured.
    #[must_use]
    pub fn label(&self, fingerprint: &str) -> Option<&str> {
        self.key(fingerprint)?.label.as_deref()
    }

    /// How the YubiKey with `serial` is named: its configured name, else
    /// `YubiKey 12 345 678`, the serial as `ykman list --serials` shows it,
    /// in groups of three digits.
    #[must_use]
    pub fn yubikey_name(&self, serial: u32) -> String {
        self.security_key_name(serial).map_or_else(
            || format!("YubiKey {}", grouped_digits(serial)),
            ToOwned::to_owned,
        )
    }

    /// The name of the YubiKey with `serial`, if configured.
    #[must_use]
    pub fn security_key_name(&self, serial: u32) -> Option<&str> {
        self.security_keys
            .get(&serial)
            .and_then(|security_key| security_key.name.as_deref())
    }

    /// The emoji of the YubiKey with `serial`, if configured.
    #[must_use]
    pub fn security_key_emoji(&self, serial: u32) -> Option<&str> {
        self.security_keys
            .get(&serial)
            .and_then(|security_key| security_key.emoji.as_deref())
    }

    /// The YubiKey with `serial` as the popup shows it: its configured name
    /// and emoji, else `YubiKey 12 345 678`, its serial, and its model if
    /// known.
    #[must_use]
    pub fn yubikey(&self, serial: u32, model: Option<String>) -> skagent_popup::SecurityKey {
        let seen = Seen {
            serial: Some(serial),
            model,
            ..Seen::default()
        };
        self.shown(seen, || format!("YubiKey {}", grouped_digits(serial)))
    }

    /// The security key `seen` as the popup shows it. Its name and emoji
    /// from the configuration, by its serial and then by its pairing, each
    /// on its own; else a YubiKey as `YubiKey 12 345 678` with its serial
    /// and model, another make by its product string. `None` if nothing
    /// names it.
    #[must_use]
    pub fn security_key(&self, seen: Seen) -> Option<skagent_popup::SecurityKey> {
        let configured = self.configured(&seen);
        let named = configured
            .iter()
            .any(|security_key| security_key.name.is_some() || security_key.emoji.is_some());
        let fallback = match (seen.serial, &seen.make) {
            (Some(serial), _) => format!("YubiKey {}", grouped_digits(serial)),
            (None, Some(make)) => make.clone(),
            (None, None) if named => "Security key".to_owned(),
            (None, None) => return None,
        };
        Some(self.shown(seen, || fallback))
    }

    /// The configuration of `seen`: by its serial, then by its pairing.
    fn configured(&self, seen: &Seen) -> Vec<&SecurityKeyConfig> {
        let by_serial = seen
            .serial
            .and_then(|serial| self.security_keys.get(&serial));
        let by_pairing = seen
            .pairing
            .and_then(|pairing| self.paired.get(&pairing_name(&pairing)));
        by_serial.into_iter().chain(by_pairing).collect()
    }

    fn shown(&self, seen: Seen, fallback: impl FnOnce() -> String) -> skagent_popup::SecurityKey {
        let configured = self.configured(&seen);
        let name = configured
            .iter()
            .find_map(|security_key| security_key.name.clone());
        let emoji = configured
            .iter()
            .find_map(|security_key| security_key.emoji.clone());
        skagent_popup::SecurityKey {
            own_name: name.is_some(),
            name: name.unwrap_or_else(fallback),
            model: seen.model,
            serial: seen.serial,
            emoji,
        }
    }
}

/// `12345678` as `12 345 678`: groups of three digits from the right, to read
/// a serial at a glance.
#[must_use]
pub fn grouped_digits(number: u32) -> String {
    let digits = number.to_string();
    let mut grouped = String::with_capacity(digits.len().saturating_mul(2));
    for (index, digit) in digits.chars().enumerate() {
        let left = digits.len().saturating_sub(index);
        if index > 0 && left.is_multiple_of(3) {
            grouped.push(' ');
        }
        grouped.push(digit);
    }
    grouped
}

/// Where the configuration is read from without `--config`:
/// `$XDG_CONFIG_HOME/skagent/config.toml`, else `$HOME/.config/…`.
///
/// # Errors
///
/// Returns an error if neither variable gives an absolute path.
pub fn default_config_path(
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf> {
    let absolute = |value: Option<&OsStr>| {
        value
            .map(Path::new)
            .filter(|path| path.is_absolute())
            .map(Path::to_path_buf)
    };
    let base = absolute(xdg_config_home)
        .or_else(|| absolute(home).map(|home| home.join(".config")))
        .context("neither XDG_CONFIG_HOME nor HOME is an absolute path; pass --config")?;
    Ok(base.join("skagent").join(DEFAULT_CONFIG_NAME))
}

pub(crate) fn check_fingerprint(fingerprint: &str) -> Result<()> {
    let base64 = fingerprint
        .strip_prefix("SHA256:")
        .with_context(|| format!("key {fingerprint:?} is not a SHA256:… fingerprint"))?;
    ensure!(
        base64.len() == FINGERPRINT_BASE64_CHARS
            && base64
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/'),
        "key {fingerprint:?} is not a SHA256:… fingerprint as `ssh-add -l` shows it"
    );
    Ok(())
}

/// How skagent's pairing with the public key `pairing` is named in the
/// configuration and the log: `pairing-9f86d081884c7d65`.
#[must_use]
pub fn pairing_name(pairing: &[u8; 32]) -> String {
    use sha2::{Digest as _, Sha256};
    use std::fmt::Write as _;
    let digest = Sha256::digest(pairing);
    let mut name = String::from(PAIRING_PREFIX);
    for byte in digest.iter().take(PAIRING_NAME_BYTES) {
        // Writing to a String can't fail.
        let _ = write!(name, "{byte:02x}");
    }
    name
}

fn check_pairing_name(id: &str) -> Result<()> {
    let hex = id.strip_prefix(PAIRING_PREFIX).unwrap_or_default();
    ensure!(
        hex.len() == PAIRING_NAME_BYTES.saturating_mul(2)
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "security key {id:?} is not a pairing: `pairing-` and {} lower-case hex digits, \
         as skagent's log names it",
        PAIRING_NAME_BYTES.saturating_mul(2)
    );
    Ok(())
}

fn parse_serial(serial: &str) -> Result<u32> {
    ensure!(
        !serial.is_empty() && serial.bytes().all(|byte| byte.is_ascii_digit()),
        "security key {serial:?} is neither a YubiKey's serial number nor a pairing \
         (`pairing-…`)"
    );
    serial
        .parse()
        .with_context(|| format!("security key serial {serial} is out of range"))
}

fn check_text(text: &str, max_chars: usize) -> Result<()> {
    ensure!(!text.trim().is_empty(), "is empty");
    ensure!(
        text.chars().count() <= max_chars,
        "is longer than {max_chars} characters"
    );
    ensure!(
        !text.chars().any(char::is_control),
        "contains control characters"
    );
    Ok(())
}
