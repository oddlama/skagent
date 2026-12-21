//! The PIN cache, as a state machine over explicit time.
//!
//! Rules (see `docs/design.md`):
//! - Only PINs the device just accepted are stored, together with the
//!   identity of that device and its PIN retry counter right after.
//! - A cached PIN is only handed out for the same device identity and an
//!   unchanged retry counter. A lower counter means someone entered a wrong
//!   PIN since; a different identity means a replug or another device. Both
//!   drop the entry, so the caller asks the user instead.
//! - Entries end at a hard lifetime after creation, and optionally after an
//!   idle period. A lifetime of zero disables caching.
//! - Dropped entries are zeroized right away (`SecretBuffer`).
//! - What the user granted to sign without a touch (`crate::touchless`)
//!   lives on the entry: whatever ends the PIN ends it, and a new PIN starts
//!   without it. What a grant signs is counted for its standing
//!   notification ([`GrantProgress`]), which hears of its end however the
//!   PIN goes.
//! - A credential several keys share (keys derived from one) keeps its PIN
//!   under the strictest of their policies: [`PinCache::limit`], applied to
//!   the PIN cached when it is set and to every PIN stored after, whatever
//!   policy the request that stores it came with.

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use sha2::{Digest as _, Sha256};
use skagent_secret::SecretBuffer;
use tokio::sync::watch;

use crate::device::DeviceIdentity;
use crate::touchless::{Kind, Scope};

/// What a grant to sign without a touch did, for its standing
/// notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantProgress {
    /// What it covers.
    pub covers: Scope,
    /// Logins signed without a touch.
    pub logins: u64,
    /// Data signed without a touch.
    pub data: u64,
    /// When it ends at the latest: its PIN's lifetime.
    pub ends_at: Instant,
    /// Why it ended, once it did.
    pub ended: Option<GrantEnded>,
}

/// Why a grant ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantEnded {
    /// The user stopped it in its notification. The PIN stays.
    Stopped,
    /// Its PIN was forgotten: a lock, sleep, unplugging the security key,
    /// `skagent forget`, its lifetime, its idle time.
    Forgotten,
}

impl fmt::Display for GrantEnded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Stopped => "stopped in its notification",
            Self::Forgotten => "skagent forgot the PIN",
        })
    }
}

/// What [`PinCache::grant`] did.
#[derive(Debug)]
pub enum Granting {
    /// Nothing: no usable PIN on that device.
    Refused,
    /// Added to a grant that runs already.
    Widened,
    /// Started a grant: what it does comes through here, closed when it
    /// ends.
    Started(watch::Receiver<GrantProgress>),
}

impl Granting {
    /// Whether anything is granted.
    #[must_use]
    pub fn granted(&self) -> bool {
        !matches!(self, Self::Refused)
    }
}

/// Which credential a PIN belongs to.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CredentialKey {
    rp_id: String,
    key_handle: Vec<u8>,
}

impl CredentialKey {
    /// The credential `key_handle` of relying party `rp_id`.
    #[must_use]
    pub fn new(rp_id: &str, key_handle: &[u8]) -> Self {
        Self {
            rp_id: rp_id.to_owned(),
            key_handle: key_handle.to_vec(),
        }
    }

    /// A SHA-256 digest of the credential, to remember it by without
    /// writing down its key handle (for non-resident keys, the wrapped
    /// private key).
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let rp_id_len = u64::try_from(self.rp_id.len()).unwrap_or(u64::MAX);
        Sha256::new()
            .chain_update(b"skagent credential v1\0")
            .chain_update(rp_id_len.to_be_bytes())
            .chain_update(self.rp_id.as_bytes())
            .chain_update(&self.key_handle)
            .finalize()
            .into()
    }
}

impl fmt::Debug for CredentialKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialKey")
            .field("rp_id", &self.rp_id)
            .field("key_handle_len", &self.key_handle.len())
            .finish()
    }
}

/// Which key a request is for. A credential on a security key can hold
/// several: the keys derived from it (`docs/ssh-derived.md`, a credential
/// and a key). What goes with the credential (routing, bindings, the PIN, the
/// device's lock) is [`CredentialKey`]'s; what goes with one key (its
/// tickets, a batch's seed for it, its removal) is this. Every key today is
/// its credential's own, but for derived SSH keys, which come with their
/// derivation's id.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KeyId {
    credential: CredentialKey,
    /// For a derived key, a digest of its whole descriptor: the same id
    /// with another policy is another key.
    derivation: Option<[u8; 32]>,
}

impl KeyId {
    /// The key a credential is by itself: an sk key, an age identity.
    #[must_use]
    pub fn of(credential: CredentialKey) -> Self {
        Self {
            credential,
            derivation: None,
        }
    }

    /// One of the keys derived from `credential`, by a digest of its
    /// descriptor (`crate::derived::Descriptor::digest`).
    #[must_use]
    pub fn derived(credential: CredentialKey, derivation: [u8; 32]) -> Self {
        Self {
            credential,
            derivation: Some(derivation),
        }
    }

    /// The credential the key is on.
    #[must_use]
    pub fn credential(&self) -> &CredentialKey {
        &self.credential
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyId")
            .field("credential", &self.credential)
            .field("derived", &self.derivation.is_some())
            .finish()
    }
}

/// How long PINs are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachePolicy {
    /// Hard limit since the PIN was entered. Zero disables caching.
    pub lifetime: Duration,
    /// Drop the PIN if it wasn't used for this long. `None` or zero: no
    /// idle timeout (like `idle=0` in a `--pin-policy` rule).
    pub idle_timeout: Option<Duration>,
}

impl CachePolicy {
    /// Default lifetime: a working day.
    pub const DEFAULT_LIFETIME: Duration = Duration::from_hours(8);

    /// Whether PINs are cached at all.
    #[must_use]
    pub fn caches(self) -> bool {
        !self.lifetime.is_zero()
    }

    /// The idle timeout, if there is one: zero means none.
    #[must_use]
    pub fn idle(self) -> Option<Duration> {
        self.idle_timeout.filter(|idle| !idle.is_zero())
    }

    /// The stricter of the two: the shorter lifetime, and the shorter idle
    /// timeout where either has one. What a PIN shared by several keys is
    /// kept under.
    #[must_use]
    pub fn stricter(self, other: Self) -> Self {
        Self {
            lifetime: self.lifetime.min(other.lifetime),
            idle_timeout: match (self.idle(), other.idle()) {
                (Some(mine), Some(theirs)) => Some(mine.min(theirs)),
                (idle, None) | (None, idle) => idle,
            },
        }
    }
}

impl Default for CachePolicy {
    fn default() -> Self {
        Self {
            lifetime: Self::DEFAULT_LIFETIME,
            idle_timeout: None,
        }
    }
}

/// Which keys a [`KeyPinPolicy`] applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySelector {
    /// Keys of this FIDO application (relying party), e.g. `ssh:personal`.
    Application(String),
    /// The key with this fingerprint, e.g. `SHA256:…` as `ssh-add -l` shows.
    Fingerprint(String),
}

/// Overrides of the default cache policy for some keys (`--pin-policy`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPinPolicy {
    /// Which keys.
    pub selector: KeySelector,
    /// Their lifetime; `None` keeps the default, zero disables caching.
    pub lifetime: Option<Duration>,
    /// Their idle timeout; `None` keeps the default, zero switches it off.
    pub idle: Option<Duration>,
}

impl KeyPinPolicy {
    /// Whether this rule covers the key with `application` and `fingerprint`.
    #[must_use]
    pub fn matches(&self, application: &str, fingerprint: &str) -> bool {
        match &self.selector {
            KeySelector::Application(wanted) => wanted == application,
            KeySelector::Fingerprint(wanted) => wanted == fingerprint,
        }
    }

    /// `default` with this rule's overrides.
    #[must_use]
    pub fn applied_to(&self, default: CachePolicy) -> CachePolicy {
        CachePolicy {
            lifetime: self.lifetime.unwrap_or(default.lifetime),
            idle_timeout: match self.idle {
                None => default.idle_timeout,
                Some(idle) if idle.is_zero() => None,
                Some(idle) => Some(idle),
            },
        }
    }
}

/// The policy for the key with `application` and `fingerprint`: the first
/// matching rule applied to `default`, or `default`.
#[must_use]
pub fn policy_for(
    default: CachePolicy,
    rules: &[KeyPinPolicy],
    application: &str,
    fingerprint: &str,
) -> CachePolicy {
    rules
        .iter()
        .find(|rule| rule.matches(application, fingerprint))
        .map_or(default, |rule| rule.applied_to(default))
}

/// Why no cached PIN was handed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Miss {
    /// Nothing cached for this credential.
    NotCached,
    /// The lifetime ended.
    Expired,
    /// Not used within the idle timeout.
    Idle,
    /// The device was replugged or is a different one.
    DeviceChanged,
    /// The retry counter changed since the PIN was stored: someone entered a
    /// wrong PIN in between (or the PIN was reset).
    RetriesChanged {
        /// Counter when the PIN was stored.
        stored: u32,
        /// Counter now.
        current: u32,
    },
}

impl fmt::Display for Miss {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotCached => formatter.write_str("no PIN cached"),
            Self::Expired => formatter.write_str("the cached PIN reached its lifetime"),
            Self::Idle => formatter.write_str("the cached PIN was idle for too long"),
            Self::DeviceChanged => {
                formatter.write_str("the security key was replugged or replaced")
            }
            Self::RetriesChanged { stored, current } => write!(
                formatter,
                "the PIN retry counter changed from {stored} to {current} since the PIN was cached"
            ),
        }
    }
}

/// Result of a lookup.
#[derive(Debug)]
pub enum Lookup {
    /// A copy of the cached PIN, in its own locked buffer.
    Hit(SecretBuffer),
    /// No PIN; the entry, if there was one, is gone.
    Miss(Miss),
}

#[derive(Debug)]
struct Entry {
    pin: SecretBuffer,
    device: DeviceIdentity,
    retries: u32,
    created_at: Instant,
    last_used: Instant,
    /// The policy the PIN was stored under; keys can differ.
    policy: CachePolicy,
    /// What the user granted to sign without a touch while the PIN lasts.
    granted: Scope,
    /// What the grant did, for whoever shows it; none without a grant.
    grant: Option<watch::Sender<GrantProgress>>,
}

impl Drop for Entry {
    /// Whatever drops the PIN ends its grant: its notification hears why.
    fn drop(&mut self) {
        if let Some(progress) = self.grant.take() {
            end_grant(&progress, GrantEnded::Forgotten);
        }
    }
}

/// Tells whoever follows `progress` that the grant ended for `reason`,
/// unless it did already.
fn end_grant(progress: &watch::Sender<GrantProgress>, reason: GrantEnded) {
    progress.send_if_modified(|now| {
        let ends = now.ended.is_none();
        if ends {
            now.ended = Some(reason);
        }
        ends
    });
}

impl Entry {
    /// When its lifetime ends.
    fn lifetime_ends(&self) -> Option<Instant> {
        self.created_at.checked_add(self.policy.lifetime)
    }

    fn ended(&self, now: Instant) -> Option<Miss> {
        let policy = self.policy;
        let expired = self
            .created_at
            .checked_add(policy.lifetime)
            .is_none_or(|end| now >= end);
        if expired {
            return Some(Miss::Expired);
        }
        let idle = policy.idle().is_some_and(|idle| {
            self.last_used
                .checked_add(idle)
                .is_none_or(|end| now >= end)
        });
        idle.then_some(Miss::Idle)
    }
}

/// Cached PINs, one per credential.
#[derive(Debug, Default)]
pub struct PinCache {
    policy: CachePolicy,
    entries: HashMap<CredentialKey, Entry>,
    /// Policies a credential's PINs are kept under besides the one each
    /// comes with ([`PinCache::limit`]).
    limits: HashMap<CredentialKey, CachePolicy>,
}

impl PinCache {
    /// A snapshot of a live no-touch grant. Does not refresh the idle timeout.
    #[must_use]
    pub fn activity(&self, key: &CredentialKey, now: Instant) -> Option<GrantProgress> {
        let entry = self.entries.get(key)?;
        let progress = *entry.grant.as_ref()?.borrow();
        (entry.ended(now).is_none() && progress.ended.is_none()).then_some(progress)
    }

    /// An empty cache; `policy` is the default for keys without their own.
    #[must_use]
    pub fn new(policy: CachePolicy) -> Self {
        Self {
            policy,
            entries: HashMap::new(),
            limits: HashMap::new(),
        }
    }

    /// The default policy.
    #[must_use]
    pub fn policy(&self) -> CachePolicy {
        self.policy
    }

    /// Number of cached PINs (expired ones included until [`PinCache::expire`]).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The cached PIN for `key`, if it may be used on `device` whose retry
    /// counter reads `retries` at `now`. Any reason not to use it drops it.
    ///
    /// # Errors
    ///
    /// Returns an error if the copy of the PIN can't be allocated.
    pub fn lookup(
        &mut self,
        key: &CredentialKey,
        device: &DeviceIdentity,
        retries: u32,
        now: Instant,
    ) -> Result<Lookup> {
        let Some(entry) = self.entries.get(key) else {
            return Ok(Lookup::Miss(Miss::NotCached));
        };
        let miss = entry.ended(now).or_else(|| {
            if entry.device != *device {
                Some(Miss::DeviceChanged)
            } else if entry.retries != retries {
                Some(Miss::RetriesChanged {
                    stored: entry.retries,
                    current: retries,
                })
            } else {
                None
            }
        });
        if let Some(miss) = miss {
            self.entries.remove(key);
            return Ok(Lookup::Miss(miss));
        }
        let pin = SecretBuffer::from_slice(entry.pin.expose()).context("copying the cached PIN")?;
        Ok(Lookup::Hit(pin))
    }

    /// How long the PIN cached for `key` stays from `now`, if one is cached
    /// and still usable: until its lifetime ends or, unused, its idle time.
    /// Looks, uses nothing.
    #[must_use]
    pub fn kept(&self, key: &CredentialKey, now: Instant) -> Option<Duration> {
        let entry = self.entries.get(key)?;
        if entry.ended(now).is_some() {
            return None;
        }
        let lifetime = entry.created_at.checked_add(entry.policy.lifetime)?;
        let end = match entry
            .policy
            .idle()
            .and_then(|idle| entry.last_used.checked_add(idle))
        {
            Some(idle) => lifetime.min(idle),
            None => lifetime,
        };
        Some(end.saturating_duration_since(now))
    }

    /// The policy a PIN of `key` that comes with `policy` is kept under:
    /// the stricter of it and the limit set for `key`, if any.
    #[must_use]
    pub fn effective(&self, key: &CredentialKey, policy: CachePolicy) -> CachePolicy {
        self.limits
            .get(key)
            .map_or(policy, |limit| policy.stricter(*limit))
    }

    /// Keeps every PIN of `key` under `limit` too, from `now` until it is
    /// set again: the PIN cached now is tightened ([`PinCache::tighten`]),
    /// every one stored later is kept under the stricter of its own policy
    /// and `limit`. `None` lifts the limit for PINs stored later. Returns
    /// whether a PIN is still cached for `key`.
    pub fn limit(&mut self, key: &CredentialKey, limit: Option<CachePolicy>, now: Instant) -> bool {
        if let Some(limit) = limit {
            self.limits.insert(key.clone(), limit);
            self.tighten(key, limit, now)
        } else {
            self.limits.remove(key);
            self.entries.contains_key(key)
        }
    }

    /// Stores `pin` for `key` after `device` accepted it at `now` and its
    /// retry counter read `retries` afterwards. Replaces an existing entry and
    /// restarts its lifetime, which with idle timeout comes from `policy`
    /// under the limit set for `key` ([`PinCache::effective`]). Does nothing
    /// but drop an existing entry if that disables caching.
    pub fn store(
        &mut self,
        key: CredentialKey,
        pin: SecretBuffer,
        device: DeviceIdentity,
        retries: u32,
        now: Instant,
        policy: CachePolicy,
    ) {
        let policy = self.effective(&key, policy);
        if !policy.caches() {
            self.entries.remove(&key);
            return;
        }
        self.entries.insert(
            key,
            Entry {
                pin,
                device,
                retries,
                created_at: now,
                last_used: now,
                policy,
                granted: Scope::default(),
                grant: None,
            },
        );
    }

    /// The security key the PIN cached for `key` was verified on, if one is
    /// cached and usable at `now`.
    #[must_use]
    pub fn device_for(&self, key: &CredentialKey, now: Instant) -> Option<&DeviceIdentity> {
        self.entries
            .get(key)
            .filter(|entry| entry.ended(now).is_none())
            .map(|entry| &entry.device)
    }

    /// How long the PIN cached for `key` lasts at most from `now`: its
    /// lifetime, whether or not it is used. `None` without a usable one.
    #[must_use]
    pub fn lasts(&self, key: &CredentialKey, now: Instant) -> Option<Duration> {
        let entry = self.entries.get(key)?;
        if entry.ended(now).is_some() {
            return None;
        }
        Some(entry.lifetime_ends()?.saturating_duration_since(now))
    }

    /// What the user granted to sign without a touch for `key`: nothing
    /// unless a PIN is cached for it and still usable at `now`.
    #[must_use]
    pub fn granted(&self, key: &CredentialKey, now: Instant) -> Scope {
        self.entries
            .get(key)
            .filter(|entry| entry.ended(now).is_none())
            .map(|entry| entry.granted)
            .unwrap_or_default()
    }

    /// Adds `scope` to what is granted for `key`, on the PIN cached for it
    /// on `device` if that is still usable at `now`. A grant lives and ends
    /// with its PIN, so without one nothing is granted.
    pub fn grant(
        &mut self,
        key: &CredentialKey,
        device: &DeviceIdentity,
        scope: Scope,
        now: Instant,
    ) -> Granting {
        let Some(entry) = self
            .entries
            .get_mut(key)
            .filter(|entry| entry.device == *device && entry.ended(now).is_none())
        else {
            return Granting::Refused;
        };
        entry.granted = entry.granted.and(scope);
        let covers = entry.granted;
        if let Some(progress) = &entry.grant {
            progress.send_modify(|now| now.covers = covers);
            return Granting::Widened;
        }
        let (progress, watching) = watch::channel(GrantProgress {
            covers,
            logins: 0,
            data: 0,
            ends_at: entry.lifetime_ends().unwrap_or(now),
            ended: None,
        });
        entry.grant = Some(progress);
        Granting::Started(watching)
    }

    /// Counts a signature of `kind` that `key`'s grant let go without a
    /// touch.
    pub fn signed_touchless(&mut self, key: &CredentialKey, kind: Kind) {
        if let Some(progress) = self.entries.get(key).and_then(|entry| entry.grant.as_ref()) {
            progress.send_modify(|now| match kind {
                Kind::Login => now.logins = now.logins.saturating_add(1),
                Kind::Data | Kind::Other => now.data = now.data.saturating_add(1),
            });
        }
    }

    /// Ends what is granted for `key`: the user stopped it. The PIN stays,
    /// and the next signature takes a touch. Returns whether anything was
    /// granted.
    pub fn stop_grant(&mut self, key: &CredentialKey) -> bool {
        let Some(entry) = self.entries.get_mut(key) else {
            return false;
        };
        let granted = entry.granted != Scope::default();
        entry.granted = Scope::default();
        if let Some(progress) = entry.grant.take() {
            end_grant(&progress, GrantEnded::Stopped);
        }
        granted
    }

    /// Keeps the PIN cached for `key` under `policy` too, from `now` on: the
    /// stricter of its own and `policy`, counted from when it was stored and
    /// last used. A deadline only ever moves earlier this way, and one that
    /// is up already ends the PIN at once (and what was granted on it).
    /// Nothing makes it later: a key that goes leaves its stricter policy
    /// behind. Returns whether a PIN is still cached for `key`.
    pub fn tighten(&mut self, key: &CredentialKey, policy: CachePolicy, now: Instant) -> bool {
        let Some(entry) = self.entries.get_mut(key) else {
            return false;
        };
        entry.policy = entry.policy.stricter(policy);
        if entry.ended(now).is_some() {
            self.entries.remove(key);
            return false;
        }
        true
    }

    /// Records that the cached PIN for `key` was used successfully at `now`.
    /// The lifetime is not extended. A PIN that ended by `now` stays ended,
    /// whether or not [`PinCache::expire`] came by since: it is dropped, and
    /// what was granted on it with it.
    pub fn mark_used(&mut self, key: &CredentialKey, now: Instant) {
        match self.entries.get_mut(key) {
            Some(entry) if entry.ended(now).is_none() => entry.last_used = now,
            Some(_) => {
                self.entries.remove(key);
            }
            None => {}
        }
    }

    /// Drops the PIN for `key`. Returns whether there was one.
    pub fn evict(&mut self, key: &CredentialKey) -> bool {
        self.entries.remove(key).is_some()
    }

    /// Drops the PINs whose device fails `present`, e.g. because it was
    /// unplugged. Each device is asked once. Returns how many PINs went.
    pub fn evict_absent(&mut self, present: impl Fn(&DeviceIdentity) -> bool) -> usize {
        let mut answers: HashMap<DeviceIdentity, bool> = HashMap::new();
        let before = self.entries.len();
        self.entries.retain(|_, entry| {
            *answers
                .entry(entry.device.clone())
                .or_insert_with(|| present(&entry.device))
        });
        before.saturating_sub(self.entries.len())
    }

    /// Drops every PIN tied to a device that rejected a loading PIN.
    pub fn evict_device(&mut self, device: &DeviceIdentity) {
        self.entries.retain(|_, entry| entry.device != *device);
    }

    /// Drops all PINs. Returns how many there were.
    pub fn clear(&mut self) -> usize {
        let count = self.entries.len();
        self.entries.clear();
        count
    }

    /// Drops the PINs whose lifetime or idle timeout ended at `now`. Returns how many.
    pub fn expire(&mut self, now: Instant) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.ended(now).is_none());
        before.saturating_sub(self.entries.len())
    }
}
