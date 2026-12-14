//! `skagent list`: the keys the agent holds, under the security keys that
//! hold them.
//!
//! The agent answers `list@skagent` on its socket for age requests, which
//! only skagent's own command line may ask, with a [`Listing`] as JSON. The
//! command line prints it as text ([`render`]) or passes the JSON on
//! (`--json`): the same structure, so what scripts read is what the agent
//! said. Times are Unix seconds: when a cached PIN is dropped, when a key
//! with a lifetime is removed.
//!
//! Nothing is cut short. An age identity's recipient, about 2000
//! characters long, is printed as its hash (the one an identity line names
//! a key by with `skagent age identity --short`) unless asked for in full.
//!
//! What a security key is grouped by: the plug-in a key was last used on,
//! a YubiKey's serial, skagent's pairing with it ([`group`]). Keys whose
//! security key isn't known yet (never used on this machine, or used on a
//! plug-in that is gone and told nothing else) are listed apart.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use colored::Colorize as _;
use serde::{Deserialize, Serialize};

use crate::config::{Config, Seen, grouped_digits, pairing_name};
use crate::display;

/// The extension `skagent list` asks the agent with, on the socket for age
/// requests.
pub const EXTENSION: &str = "list@skagent";

/// What the agent holds, by security key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    /// The security keys plugged in or holding a key, plugged-in ones
    /// first.
    pub security_keys: Vec<SecurityKey>,
    /// Keys whose security key isn't known yet: found on their first use.
    pub unbound: Keys,
}

/// A security key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityKey {
    /// As the popup names it: its configured name, a YubiKey as
    /// `YubiKey 12 345 678`, another by its product string.
    pub name: String,
    /// Whether `name` is the user's own, from the configuration.
    pub named: bool,
    /// Its configured emoji.
    pub emoji: Option<String>,
    /// A YubiKey's model, if it was plugged in while the agent ran.
    pub model: Option<String>,
    /// Another make's USB product string, while plugged in.
    pub make: Option<String>,
    /// A YubiKey's serial.
    pub serial: Option<u32>,
    /// skagent's pairing with it, as the configuration names it
    /// (`pairing-…`).
    pub pairing: Option<String>,
    /// Whether it is plugged in.
    pub plugged_in: bool,
    /// The keys it holds.
    #[serde(flatten)]
    pub keys: Keys,
}

/// SSH keys and age identities.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keys {
    /// SSH keys, in the agent's order.
    pub ssh_keys: Vec<SshKey>,
    /// age identities, in the agent's order.
    pub age_identities: Vec<AgeIdentity>,
}

impl Keys {
    fn is_empty(&self) -> bool {
        self.ssh_keys.is_empty() && self.age_identities.is_empty()
    }
}

/// An SSH key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKey {
    /// Its configured label, else its comment.
    pub label: String,
    /// Its configured emoji.
    pub emoji: Option<String>,
    /// Its comment.
    pub comment: String,
    /// `SHA256:…`.
    pub fingerprint: String,
    /// When its cached PIN is dropped, if one is cached: Unix seconds.
    pub pin_kept_until: Option<u64>,
    /// When the key is removed, if it was added with a lifetime: Unix
    /// seconds.
    pub expires_at: Option<u64>,
    /// Where it may be used, if it was added with destinations, as
    /// `ssh-add -h` takes them (`jump`, `jump>alice@target`).
    pub destinations: Vec<String>,
}

/// An age identity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgeIdentity {
    /// Its recipient (`age1pq1…`), once derived on this machine.
    pub recipient: Option<String>,
    /// The recipient's hash in hex (`skagent_age::RecipientHash`): what an
    /// identity line written with `skagent age identity --short` names it
    /// by.
    #[serde(default)]
    pub recipient_hash: Option<String>,
    /// When its cached PIN is dropped, if one is cached: Unix seconds.
    pub pin_kept_until: Option<u64>,
}

/// A plugged-in security key, as far as it says what it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plugged {
    /// Its YubiKey serial.
    pub serial: Option<u32>,
    /// A YubiKey's model, another make's product string.
    pub make: Option<String>,
    /// The public key of skagent's pairing it is known to hold.
    pub pairing: Option<[u8; 32]>,
}

/// Where a key is, as far as its binding knows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Holder {
    /// The plugged-in security key it was last used on: an index into the
    /// plugged-in ones.
    pub plugged: Option<usize>,
    /// Its security key's serial.
    pub serial: Option<u32>,
    /// The public key of skagent's pairing with its security key.
    pub pairing: Option<[u8; 32]>,
}

/// A key to list, and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// An SSH key.
    Ssh(Holder, SshKey),
    /// An age identity.
    Age(Holder, AgeIdentity),
}

impl Held {
    /// The same key, where its binding says it is.
    #[must_use]
    pub fn held_by(self, holder: Holder) -> Self {
        match self {
            Self::Ssh(_, key) => Self::Ssh(holder, key),
            Self::Age(_, identity) => Self::Age(holder, identity),
        }
    }

    /// The same key, with its cached PIN kept until `until`.
    #[must_use]
    pub fn pin_kept_until(self, until: Option<u64>) -> Self {
        match self {
            Self::Ssh(holder, key) => Self::Ssh(
                holder,
                SshKey {
                    pin_kept_until: until,
                    ..key
                },
            ),
            Self::Age(holder, identity) => Self::Age(
                holder,
                AgeIdentity {
                    pin_kept_until: until,
                    ..identity
                },
            ),
        }
    }
}

/// The Unix time `after` from `wall`, in seconds.
#[must_use]
pub fn unix_at(wall: SystemTime, after: Duration) -> u64 {
    wall.checked_add(after)
        .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |since| since.as_secs())
}

/// A security key while grouping.
struct Group {
    plugged: Option<usize>,
    serial: Option<u32>,
    pairing: Option<[u8; 32]>,
    /// A YubiKey's model, another make's product string, while plugged in.
    make: Option<String>,
    keys: Keys,
}

impl Group {
    fn holds(&self, holder: &Holder) -> bool {
        match (holder.plugged, holder.serial, holder.pairing) {
            (Some(plugged), _, _) if self.plugged == Some(plugged) => true,
            (_, Some(serial), _) if self.serial == Some(serial) => true,
            (_, _, Some(pairing)) => self.pairing == Some(pairing),
            _ => false,
        }
    }
}

/// `held` under the security keys holding them: every plugged-in one (in
/// `plugged`'s order), then those that aren't plugged in, in the order of
/// their first key. A key is a security key's if it was last used on its
/// plug-in, or its binding names the security key's serial or pairing.
/// Named by `config`; `model_of`: the model of the YubiKey with a serial,
/// if known.
#[must_use]
pub fn group(
    config: &Config,
    plugged: &[Plugged],
    held: Vec<Held>,
    model_of: impl Fn(u32) -> Option<String>,
) -> Listing {
    let mut groups: Vec<Group> = plugged
        .iter()
        .enumerate()
        .map(|(index, plugged)| Group {
            plugged: Some(index),
            serial: plugged.serial,
            pairing: plugged.pairing,
            make: plugged.make.clone(),
            keys: Keys::default(),
        })
        .collect();
    let mut unbound = Keys::default();
    for held in held {
        let holder = match &held {
            Held::Ssh(holder, _) | Held::Age(holder, _) => *holder,
        };
        let keys = if let Some(group) = groups.iter_mut().find(|group| group.holds(&holder)) {
            group.serial = group.serial.or(holder.serial);
            group.pairing = group.pairing.or(holder.pairing);
            &mut group.keys
        } else if holder.serial.is_some() || holder.pairing.is_some() {
            groups.push(Group {
                plugged: None,
                serial: holder.serial,
                pairing: holder.pairing,
                make: None,
                keys: Keys::default(),
            });
            match groups.last_mut() {
                Some(group) => &mut group.keys,
                None => &mut unbound,
            }
        } else {
            &mut unbound
        };
        match held {
            Held::Ssh(_, key) => keys.ssh_keys.push(key),
            Held::Age(_, identity) => keys.age_identities.push(identity),
        }
    }
    let security_keys = groups
        .into_iter()
        .map(|group| named(config, group, &model_of))
        .collect();
    Listing {
        security_keys,
        unbound,
    }
}

/// A group as the listing shows it, named as the popup names it.
fn named(config: &Config, group: Group, model_of: impl Fn(u32) -> Option<String>) -> SecurityKey {
    // A YubiKey's make is its model; one not plugged in has the model it
    // had when it was.
    let (model, make) = match group.serial {
        Some(serial) => (group.make.or_else(|| model_of(serial)), None),
        None => (None, group.make),
    };
    let shown = config.security_key(Seen {
        serial: group.serial,
        pairing: group.pairing,
        model: model.clone(),
        make: make.clone(),
    });
    SecurityKey {
        name: shown
            .as_ref()
            .map_or_else(|| "Security key".to_owned(), |shown| shown.name.clone()),
        named: shown.as_ref().is_some_and(|shown| shown.own_name),
        emoji: shown.and_then(|shown| shown.emoji),
        model,
        make,
        serial: group.serial,
        pairing: group.pairing.as_ref().map(pairing_name),
        plugged_in: group.plugged.is_some(),
        keys: group.keys,
    }
}

/// `listing` as text, at Unix time `now`: each security key under its name
/// in bold, one fact a line, then its keys, each with its facts a line
/// each, nothing cut short. An age identity by its recipient's hash, or
/// with `all` by its recipient. Everything that came from elsewhere
/// (comments, product strings, host names) is made safe to show.
#[must_use]
pub fn render(listing: &Listing, now: u64, all: bool) -> String {
    let mut text = String::new();
    for security_key in &listing.security_keys {
        if !text.is_empty() {
            text.push('\n');
        }
        render_security_key(&mut text, security_key, now, all);
    }
    if !listing.unbound.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        let _ = writeln!(text, "{}", "Not on a known security key yet".bold());
        let _ = writeln!(text, "  skagent learns which one when a key is first used");
        render_keys(&mut text, &listing.unbound, now, all);
    }
    text
}

fn render_security_key(text: &mut String, security_key: &SecurityKey, now: u64, all: bool) {
    // A name of its own, else what it is; its serial is a fact below.
    let heading = match (security_key.named, &security_key.model, &security_key.make) {
        (false, Some(model), _) | (false, None, Some(model)) => safe(model),
        (false, None, None) if security_key.serial.is_some() => "YubiKey".to_owned(),
        _ => safe(&security_key.name),
    };
    let emoji = security_key
        .emoji
        .as_deref()
        .map(|emoji| format!("{} ", safe(emoji)))
        .unwrap_or_default();
    let _ = writeln!(text, "{emoji}{}", heading.bold());
    let mut facts = vec![(
        "plugged in",
        vec![if security_key.plugged_in { "yes" } else { "no" }.to_owned()],
    )];
    if security_key.named {
        facts.extend(
            security_key
                .model
                .as_deref()
                .map(|model| ("model", vec![safe(model)])),
        );
        facts.extend(
            security_key
                .make
                .as_deref()
                .map(|make| ("make", vec![safe(make)])),
        );
    }
    facts.extend(
        security_key
            .serial
            .map(|serial| ("serial", vec![grouped_digits(serial)])),
    );
    facts.extend(
        security_key
            .pairing
            .as_deref()
            .map(|pairing| ("pairing", vec![safe(pairing)])),
    );
    if security_key.keys.is_empty() {
        facts.push(("keys", vec!["none known".to_owned()]));
    }
    render_facts(text, "  ", &facts);
    render_keys(text, &security_key.keys, now, all);
}

fn render_keys(text: &mut String, keys: &Keys, now: u64, all: bool) {
    for key in &keys.ssh_keys {
        let emoji = key.emoji.as_deref().map_or_else(|| "🔑".to_owned(), safe);
        let _ = writeln!(text, "\n  {emoji} {}", safe(&key.label));
        let mut facts = vec![
            ("fingerprint", vec![safe(&key.fingerprint)]),
            ("PIN", vec![pin_kept(key.pin_kept_until, now)]),
        ];
        facts.extend(key.expires_at.map(|expires_at| {
            (
                "lifetime",
                vec![format!("removed in {}", lasting(expires_at, now))],
            )
        }));
        if !key.destinations.is_empty() {
            facts.push((
                "only for",
                key.destinations
                    .iter()
                    .map(|destination| safe(destination))
                    .collect(),
            ));
        }
        render_facts(text, "    ", &facts);
    }
    for identity in &keys.age_identities {
        let _ = writeln!(text, "\n  age identity");
        let named = match (&identity.recipient, &identity.recipient_hash, all) {
            (Some(recipient), _, true) | (Some(recipient), None, false) => {
                ("recipient", safe(recipient))
            }
            (_, Some(hash), _) => ("recipient hash", safe(hash)),
            (None, None, _) => ("recipient", "not derived on this machine yet".to_owned()),
        };
        let facts = [
            (named.0, vec![named.1]),
            ("PIN", vec![pin_kept(identity.pin_kept_until, now)]),
        ];
        render_facts(text, "    ", &facts);
    }
}

/// `facts` a line each after `indent`: `label: value`, the values lined up,
/// a fact of several values on a line each.
fn render_facts(text: &mut String, indent: &str, facts: &[(&str, Vec<String>)]) {
    let width = facts
        .iter()
        .map(|(label, _)| label.len().saturating_add(1))
        .max()
        .unwrap_or(0);
    for (label, values) in facts {
        for (index, value) in values.iter().enumerate() {
            let label = if index == 0 {
                format!("{label}:")
            } else {
                String::new()
            };
            let _ = writeln!(text, "{indent}{label:<width$}  {value}");
        }
    }
}

fn pin_kept(until: Option<u64>, now: u64) -> String {
    until.map_or_else(
        || "not cached".to_owned(),
        |until| format!("cached for {}", lasting(until, now)),
    )
}

/// How long from `now` until `until`, in a few words: "45 s", "12 min",
/// "2 h 10 min". Never less than it is.
#[must_use]
pub fn lasting(until: u64, now: u64) -> String {
    let seconds = until.saturating_sub(now);
    if seconds < 60 {
        return format!("{seconds} s");
    }
    let minutes = seconds.div_ceil(60);
    if minutes < 60 {
        return format!("{minutes} min");
    }
    match (minutes / 60, minutes % 60) {
        (hours, 0) => format!("{hours} h"),
        (hours, minutes) => format!("{hours} h {minutes} min"),
    }
}

/// `text` safe to show on a terminal, whole.
fn safe(text: &str) -> String {
    display::plain(text, usize::MAX)
}

/// `bytes` in lower-case hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}
