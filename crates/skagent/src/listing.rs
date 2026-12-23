//! `skagent status`: the keys the agent holds, under the security keys that
//! hold them.
//!
//! The agent answers the status operation on the control socket, which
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
use skagent_core::display;

use crate::state_files::Health;

/// Persistence of the four independent inventories. A disabled age store is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stores {
    /// Resident SSH inventory.
    pub keys: Health,
    /// Recovery records, including removed keys.
    pub ssh: Health,
    /// Known age identities, unless disabled.
    pub age: Option<Health>,
    /// Placement information for the inventories.
    pub bindings: Health,
}

/// What the agent holds, by security key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    /// The security keys plugged in or holding a key, plugged-in ones
    /// first.
    pub security_keys: Vec<SecurityKey>,
    /// Keys whose security key isn't known yet: found on their first use.
    pub unbound: Keys,
    /// Derived SSH keys that were removed (`ssh-add -d`, `-D`), kept to
    /// recover them with `skagent ssh recover`.
    pub removed: Vec<DerivedKey>,
    /// Recovery records share one limit across active and removed keys.
    pub capacity: Capacity,
    /// Report failures separately from empty inventories.
    pub stores: Stores,
    /// Live batches. No command lines or file names.
    pub batches: Vec<Batch>,
}

/// Derived SSH inventory counts, not a promise that every key fits an SSH listing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capacity {
    /// Active records.
    pub active: usize,
    /// Records retained for recovery.
    pub removed: usize,
    /// Free slots before the historical limit.
    pub remaining: usize,
}

impl Capacity {
    /// Both sets count against the same recovery budget.
    #[must_use]
    pub fn new(active: usize, removed: usize) -> Self {
        Self {
            active,
            removed,
            remaining: crate::derived::store::MAX_KEYS
                .saturating_sub(active)
                .saturating_sub(removed),
        }
    }
}

/// A grant lives on the PIN, whose `pin_kept_until` includes idle expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// Which requests the user agreed to.
    pub logins: bool,
    /// Whether signed data is included.
    pub data: bool,
    /// Whether those requests can be forwarded.
    pub forwarded: bool,
    /// Completed logins.
    pub login_count: u64,
    /// Completed data signatures.
    pub data_count: u64,
}

/// A running batch, including each requested limit. When only one limit is
/// set the other operation is outside the batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Batch {
    /// Latest end, in Unix seconds.
    pub ends_at: u64,
    /// Decryptions counted so far.
    pub files: u64,
    /// Signatures counted so far.
    pub signatures: u64,
    /// Requested number of files.
    pub file_limit: Option<u64>,
    /// Requested number of signatures.
    pub signature_limit: Option<u64>,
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

/// SSH keys, derived SSH keys and age identities.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keys {
    /// SSH keys, in the agent's order.
    pub ssh_keys: Vec<SshKey>,
    /// SSH keys derived from the security key, in the order they were
    /// made.
    pub derived_keys: Vec<DerivedKey>,
    /// age identities, in the agent's order.
    pub age_identities: Vec<AgeIdentity>,
}

impl Keys {
    fn is_empty(&self) -> bool {
        self.ssh_keys.is_empty() && self.derived_keys.is_empty() && self.age_identities.is_empty()
    }
}

/// An SSH key derived from a security key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerivedKey {
    /// Its configured label, else its comment, else what it is.
    pub label: String,
    /// Its configured emoji.
    pub emoji: Option<String>,
    /// `SHA256:…`.
    pub fingerprint: String,
    /// Its policy: `touch`, `unlocked`, `unlocked-detached`.
    pub policy: String,
    /// What recovers it: `skagent:v1:…`.
    pub descriptor: String,
    /// Its public key line, for `authorized_keys`.
    pub line: String,
    /// When its credential's cached PIN is dropped, if one is cached: Unix
    /// seconds.
    pub pin_kept_until: Option<u64>,
    /// When its unlock ends at the latest, if it is unlocked: Unix seconds.
    #[serde(default)]
    pub unlocked_until: Option<u64>,
    /// Added from the configuration by a load, and not derived yet: only
    /// its first use shows that its security key holds it.
    #[serde(default)]
    pub unchecked: bool,
    /// Where it may be used, if the configuration names destinations for
    /// it, as `ssh-add -h` takes them (`jump`, `jump>alice@target`).
    #[serde(default)]
    pub destinations: Vec<String>,
}

/// An SSH key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKey {
    /// The current no-touch grant, if any, expiring with the cached PIN.
    pub grant: Option<Grant>,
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
    /// A derived SSH key.
    Derived(Holder, DerivedKey),
    /// An age identity.
    Age(Holder, AgeIdentity),
}

impl Held {
    /// The same key, where its binding says it is.
    #[must_use]
    pub fn held_by(self, holder: Holder) -> Self {
        match self {
            Self::Ssh(_, key) => Self::Ssh(holder, key),
            Self::Derived(_, key) => Self::Derived(holder, key),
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
            Self::Derived(holder, key) => Self::Derived(
                holder,
                DerivedKey {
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
            Held::Ssh(holder, _) | Held::Derived(holder, _) | Held::Age(holder, _) => *holder,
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
            Held::Derived(_, key) => keys.derived_keys.push(key),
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
        removed: Vec::new(),
        capacity: Capacity::new(0, 0),
        stores: Stores::default(),
        batches: Vec::new(),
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

/// `listing` as text, at Unix time `now`, laid out like systemd's status
/// commands: each security key a section under its name, underlined, its
/// keys under it in bold, and every fact `Label: value` with the labels
/// right-aligned to one column, a fact of several values as a tree. Nothing
/// is cut short. An age identity by its recipient's hash, or with `all` by
/// its recipient. Colour only where it says something, and only where
/// `colored` is told to: a green dot for a security key plugged in, a green
/// tick for a cached PIN, dimmed what is idle or merely there. Everything
/// that came from elsewhere (comments, product strings, host names) is made
/// safe to show.
#[must_use]
pub fn render(listing: &Listing, now: u64, all: bool) -> String {
    let mut entries = Vec::new();
    for security_key in &listing.security_keys {
        if !entries.is_empty() {
            entries.push(Entry::Gap);
        }
        security_key_entries(&mut entries, security_key, now, all);
    }
    if !listing.unbound.is_empty() {
        if !entries.is_empty() {
            entries.push(Entry::Gap);
        }
        entries.push(Entry::Section(
            "Not on a known security key yet:".underline().to_string(),
        ));
        entries.push(Entry::Note(
            "skagent learns which one when a key is first used".to_owned(),
        ));
        key_entries(&mut entries, &listing.unbound, now, all);
    }
    if !listing.removed.is_empty() {
        if !entries.is_empty() {
            entries.push(Entry::Gap);
        }
        entries.push(Entry::Section("Removed:".underline().to_string()));
        entries.push(Entry::Note(
            "`skagent ssh recover` with its descriptor brings a key back".to_owned(),
        ));
        for key in &listing.removed {
            entries.push(Entry::Gap);
            entries.push(Entry::Key(format!(
                "{} {}",
                "🗝".dimmed(),
                format!("{}:", safe(&key.label)).bold()
            )));
            entries.push(Entry::Fact(
                "Fingerprint",
                vec![fingerprint(&key.fingerprint)],
            ));
            entries.push(Entry::Fact("Descriptor", vec![safe(&key.descriptor)]));
        }
    }
    activity(&mut entries, listing, now);
    lay_out(&entries)
}

fn activity(entries: &mut Vec<Entry>, listing: &Listing, now: u64) {
    if !entries.is_empty() {
        entries.push(Entry::Gap);
    }
    entries.push(Entry::Section("Agent:".underline().to_string()));
    let stores = &listing.stores;
    for (name, health) in [
        ("keys.toml", Some(stores.keys)),
        ("ssh.toml", Some(stores.ssh)),
        ("age.toml", stores.age),
        ("bindings.toml", Some(stores.bindings)),
    ] {
        if let Some(message) = health.and_then(Health::warning) {
            entries.push(Entry::Fact(name, vec![message.yellow().to_string()]));
        }
    }
    if stores.ssh == Health::Ready {
        let capacity = &listing.capacity;
        entries.push(Entry::Fact(
            "Derived SSH",
            vec![format!(
                "{} active, {} removed, {} slots remaining",
                capacity.active, capacity.removed, capacity.remaining
            )],
        ));
    }
    for batch in &listing.batches {
        let count = |used: u64, limit: Option<u64>, other: Option<u64>| match (limit, other) {
            (Some(max), _) => format!("{used}/{max}"),
            (None, Some(_)) => "off".to_owned(),
            (None, None) => used.to_string(),
        };
        entries.push(Entry::Fact(
            "Batch",
            vec![format!(
                "files {}, signatures {}, ends in {} at most",
                count(batch.files, batch.file_limit, batch.signature_limit),
                count(batch.signatures, batch.signature_limit, batch.file_limit),
                lasting(batch.ends_at, now)
            )],
        ));
    }
    entries.push(Entry::Note(
        "`skagent forget` drops PINs and ends grants, unlocks and batches".to_owned(),
    ));
}

/// A line of the listing, before its labels are lined up.
enum Entry {
    /// A security key, or the keys skagent can't place yet.
    Section(String),
    /// A key under it.
    Key(String),
    /// A fact: its label, and its values, one a line.
    Fact(&'static str, Vec<String>),
    /// Words in the column of the values, dimmed.
    Note(String),
    /// An empty line.
    Gap,
}

/// Spaces in front of the longest label: facts sit further in than the
/// keys they are of.
const MARGIN: usize = 4;

/// The entries as lines: the labels right-aligned to the longest of them
/// all, so every value starts in one column.
fn lay_out(entries: &[Entry]) -> String {
    let width = entries
        .iter()
        .filter_map(|entry| match entry {
            Entry::Fact(label, _) => Some(label.chars().count()),
            _ => None,
        })
        .max()
        .unwrap_or(0)
        .saturating_add(MARGIN);
    let mut text = String::new();
    for entry in entries {
        match entry {
            Entry::Section(heading) => {
                let _ = writeln!(text, "{heading}");
            }
            Entry::Key(heading) => {
                let _ = writeln!(text, "  {heading}");
            }
            Entry::Fact(label, values) => {
                let several = values.len() > 1;
                for (index, value) in values.iter().enumerate() {
                    let label = if index == 0 {
                        format!("{label}:")
                    } else {
                        String::new()
                    };
                    let branch = match (several, index.saturating_add(1) == values.len()) {
                        (false, _) => String::new(),
                        (true, false) => format!("{} ", "├─".dimmed()),
                        (true, true) => format!("{} ", "└─".dimmed()),
                    };
                    let _ = writeln!(
                        text,
                        "{label:>column$} {branch}{value}",
                        column = width.saturating_add(1)
                    );
                }
            }
            Entry::Note(words) => {
                let _ = writeln!(
                    text,
                    "{:column$} {}",
                    "",
                    words.dimmed(),
                    column = width.saturating_add(1)
                );
            }
            Entry::Gap => text.push('\n'),
        }
    }
    text
}

fn security_key_entries(entries: &mut Vec<Entry>, security_key: &SecurityKey, now: u64, all: bool) {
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
    entries.push(Entry::Section(format!(
        "{emoji}{}",
        format!("{heading}:").underline()
    )));
    let status = if security_key.plugged_in {
        format!("{} plugged in", "●".green())
    } else {
        "○ not plugged in".dimmed().to_string()
    };
    entries.push(Entry::Fact("Status", vec![status]));
    if security_key.named {
        if let Some(model) = &security_key.model {
            entries.push(Entry::Fact("Model", vec![safe(model)]));
        }
        if let Some(make) = &security_key.make {
            entries.push(Entry::Fact("Make", vec![safe(make)]));
        }
    }
    if let Some(serial) = security_key.serial {
        entries.push(Entry::Fact("Serial", vec![grouped_digits(serial)]));
    }
    if let Some(pairing) = &security_key.pairing {
        entries.push(Entry::Fact("Pairing", vec![safe(pairing)]));
    }
    if security_key.keys.is_empty() {
        entries.push(Entry::Fact("Keys", vec!["none known".dimmed().to_string()]));
    }
    key_entries(entries, &security_key.keys, now, all);
}

fn grant_text(grant: &Grant) -> String {
    let mut scope = Vec::new();
    if grant.logins {
        scope.push(format!("logins ({})", grant.login_count));
    }
    if grant.data {
        scope.push(format!("signed data ({})", grant.data_count));
    }
    let reach = if grant.forwarded {
        "including forwarded"
    } else {
        "local only"
    };
    format!("{}, {reach}, until PIN expiry", scope.join(", "))
}

fn key_entries(entries: &mut Vec<Entry>, keys: &Keys, now: u64, all: bool) {
    for key in &keys.ssh_keys {
        let emoji = key.emoji.as_deref().map_or_else(|| "🔑".to_owned(), safe);
        entries.push(Entry::Gap);
        entries.push(Entry::Key(format!(
            "{emoji} {}",
            format!("{}:", safe(&key.label)).bold()
        )));
        entries.push(Entry::Fact(
            "Fingerprint",
            vec![fingerprint(&key.fingerprint)],
        ));
        entries.push(Entry::Fact("PIN", vec![pin_kept(key.pin_kept_until, now)]));
        if let Some(grant) = &key.grant {
            entries.push(Entry::Fact("No touch", vec![grant_text(grant)]));
        }
        if let Some(expires_at) = key.expires_at {
            entries.push(Entry::Fact(
                "Lifetime",
                vec![format!("removed in {}", lasting(expires_at, now))],
            ));
        }
        if !key.destinations.is_empty() {
            entries.push(Entry::Fact(
                "Only for",
                key.destinations
                    .iter()
                    .map(|destination| safe(destination))
                    .collect(),
            ));
        }
    }
    for key in &keys.derived_keys {
        let emoji = key.emoji.as_deref().map_or_else(|| "🗝".to_owned(), safe);
        entries.push(Entry::Gap);
        entries.push(Entry::Key(format!(
            "{emoji} {}",
            format!("{}:", safe(&key.label)).bold()
        )));
        entries.push(Entry::Fact(
            "Fingerprint",
            vec![fingerprint(&key.fingerprint)],
        ));
        entries.push(Entry::Fact("Derived", vec![safe(&key.descriptor)]));
        if key.unchecked {
            entries.push(Entry::Fact(
                "Checked",
                vec!["not yet: from the configuration, its first use checks it".to_owned()],
            ));
        }
        entries.push(Entry::Fact("PIN", vec![pin_kept(key.pin_kept_until, now)]));
        if !key.destinations.is_empty() {
            entries.push(Entry::Fact(
                "Only for",
                key.destinations
                    .iter()
                    .map(|destination| safe(destination))
                    .collect(),
            ));
        }
        if key.policy != "touch" {
            let unlocked = key.unlocked_until.map_or_else(
                || "locked: its next use asks".dimmed().to_string(),
                |until| format!("{} unlocked for {}", "✓".green(), lasting(until, now)),
            );
            entries.push(Entry::Fact("Unlock", vec![unlocked]));
        }
    }
    for identity in &keys.age_identities {
        entries.push(Entry::Gap);
        entries.push(Entry::Key("age identity:".bold().to_string()));
        let (label, value) = match (&identity.recipient, &identity.recipient_hash, all) {
            (Some(recipient), _, true) | (Some(recipient), None, false) => {
                ("Recipient", safe(recipient))
            }
            (_, Some(hash), _) => ("Recipient hash", safe(hash)),
            (None, None, _) => (
                "Recipient",
                "not derived on this machine yet".dimmed().to_string(),
            ),
        };
        entries.push(Entry::Fact(label, vec![value]));
        entries.push(Entry::Fact(
            "PIN",
            vec![pin_kept(identity.pin_kept_until, now)],
        ));
    }
}

/// A key's fingerprint, its algorithm dimmed.
fn fingerprint(fingerprint: &str) -> String {
    match fingerprint.split_once(':') {
        Some((algorithm, hash)) => {
            format!("{}{}", format!("{}:", safe(algorithm)).dimmed(), safe(hash))
        }
        None => safe(fingerprint),
    }
}

/// Whether a PIN is cached, and for how long.
fn pin_kept(until: Option<u64>, now: u64) -> String {
    until.map_or_else(
        || "not cached".dimmed().to_string(),
        |until| format!("{} cached for {}", "✓".green(), lasting(until, now)),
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
