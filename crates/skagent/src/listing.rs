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
//! What a security key is grouped by: the plug-in a key was last used on,
//! a YubiKey's serial, skagent's pairing with it ([`group`]). Keys whose
//! security key isn't known yet (never used on this machine, or used on a
//! plug-in that is gone and told nothing else) are listed apart.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use colored::Colorize as _;
use serde::{Deserialize, Serialize};

use crate::config::{Config, Seen, grouped_digits, pairing_name};
use crate::display::{self, MAX_COMMENT_CHARS, MAX_NAME_CHARS};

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

/// `listing` as text, at Unix time `now`: a security key's name in bold,
/// what tells it apart under it, then its keys. Everything that came from
/// elsewhere (comments, product strings, host names) is made safe to show.
#[must_use]
pub fn render(listing: &Listing, now: u64) -> String {
    let mut text = String::new();
    for security_key in &listing.security_keys {
        if !text.is_empty() {
            text.push('\n');
        }
        render_security_key(&mut text, security_key, now);
    }
    if !listing.unbound.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        let _ = writeln!(text, "{}", "Not known which security key holds them".bold());
        render_keys(&mut text, &listing.unbound, now);
        let _ = writeln!(text, "   found on their first use");
    }
    text
}

fn render_security_key(text: &mut String, security_key: &SecurityKey, now: u64) {
    let shown = |value: &str| display::plain(value, MAX_NAME_CHARS);
    // An unnamed YubiKey by its model, its serial under it.
    let heading = match (&security_key.model, security_key.named) {
        (Some(model), false) => shown(model),
        _ => shown(&security_key.name),
    };
    let emoji = security_key
        .emoji
        .as_deref()
        .map(|emoji| format!("{} ", shown(emoji)))
        .unwrap_or_default();
    let plugged = if security_key.plugged_in {
        "plugged in"
    } else {
        "not plugged in"
    };
    let _ = writeln!(text, "{emoji}{} · {plugged}", heading.bold());
    // What the heading doesn't say already: a named key's model or make,
    // a serial unless the heading is `YubiKey 12 345 678`.
    let mut details: Vec<String> = Vec::new();
    if security_key.named {
        details.extend(security_key.model.as_deref().map(shown));
        details.extend(security_key.make.as_deref().map(shown));
    }
    if security_key.named || security_key.model.is_some() {
        details.extend(security_key.serial.map(grouped_digits));
    }
    details.extend(security_key.pairing.as_deref().map(shown));
    if !details.is_empty() {
        let _ = writeln!(text, "   {}", details.join(" · "));
    }
    if security_key.keys.is_empty() {
        let _ = writeln!(text, "   no keys of skagent's known on it");
    }
    render_keys(text, &security_key.keys, now);
}

fn render_keys(text: &mut String, keys: &Keys, now: u64) {
    for key in &keys.ssh_keys {
        let emoji = key.emoji.as_deref().map_or_else(
            || "🔑".to_owned(),
            |emoji| display::plain(emoji, MAX_NAME_CHARS),
        );
        let mut parts = vec![
            format!("{emoji} {}", display::plain(&key.label, MAX_COMMENT_CHARS)),
            short_fingerprint(&key.fingerprint),
        ];
        parts.extend(pin_kept(key.pin_kept_until, now));
        if let Some(expires_at) = key.expires_at {
            parts.push(format!("removed in {}", lasting(expires_at, now)));
        }
        if !key.destinations.is_empty() {
            let destinations: Vec<String> = key
                .destinations
                .iter()
                .map(|destination| display::plain(destination, MAX_COMMENT_CHARS))
                .collect();
            parts.push(format!("only for {}", destinations.join(", ")));
        }
        let _ = writeln!(text, "   {}", parts.join(" · "));
    }
    for identity in &keys.age_identities {
        let mut parts = vec![
            "age identity".to_owned(),
            identity.recipient.as_deref().map_or_else(
                || "recipient not derived on this machine yet".to_owned(),
                short_recipient,
            ),
        ];
        parts.extend(pin_kept(identity.pin_kept_until, now));
        let _ = writeln!(text, "   {}", parts.join(" · "));
    }
}

fn pin_kept(until: Option<u64>, now: u64) -> Option<String> {
    until.map(|until| format!("PIN kept for {}", lasting(until, now)))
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

/// `SHA256:4NU8jDPe…`.
fn short_fingerprint(fingerprint: &str) -> String {
    /// Base64 characters kept.
    const KEPT: usize = 8;
    let (algorithm, hash) = fingerprint.split_once(':').unwrap_or(("", fingerprint));
    let head: String = hash.chars().take(KEPT).collect();
    let cut = if hash.chars().count() > KEPT {
        "…"
    } else {
        ""
    };
    display::plain(&format!("{algorithm}:{head}{cut}"), MAX_COMMENT_CHARS)
}

/// `age1pq1x34nzs…fzv49zc0k`.
fn short_recipient(recipient: &str) -> String {
    /// Characters kept at either end.
    const HEAD: usize = 13;
    const TAIL: usize = 9;
    let count = recipient.chars().count();
    if count <= HEAD.saturating_add(TAIL).saturating_add(1) {
        return display::plain(recipient, MAX_COMMENT_CHARS);
    }
    let head: String = recipient.chars().take(HEAD).collect();
    let tail: String = recipient.chars().skip(count.saturating_sub(TAIL)).collect();
    display::plain(&format!("{head}…{tail}"), MAX_COMMENT_CHARS)
}
