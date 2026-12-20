//! Derived SSH keys that are unlocked (`docs/ssh-derived.md`, policies), as
//! a state machine over explicit time and plug-ins.
//!
//! Rules:
//! - An unlock is one key's ([`KeyId`]), never its credential's: siblings on
//!   one credential are unlocked or not each by itself.
//! - It holds the key's seed in `memfd_secret(2)` memory where the kernel
//!   has it, and signs with it where it lies: the seed is never handed out.
//! - It signs, without a touch, only what its grant covers ([`Scope`]): what
//!   the prompt that unlocked the key named.
//! - It lasts the key's own lifetime from the moment it was unlocked, and
//!   ends sooner when it isn't used within the key's idle time. A stricter
//!   sibling shortens the PIN they share, not the unlock.
//! - It ends for good: with whatever ends PINs (a lock, sleep, losing
//!   logind, `skagent forget`, `ssh-add -D` and `-x`), with the key's
//!   removal, when the user stops it, and when the security key it came
//!   from is unplugged, unless the key is `unlocked-detached`. The seed is
//!   wiped right then (`SecretBuffer`), and nothing is signed with it after.

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use skagent_secret::strongest_backend;
use ssh_agent_lib::ssh_key::Signature;
use tokio::sync::watch;

use crate::derived::DerivedSeed;
use crate::device::DeviceIdentity;
use crate::display;
use crate::pin_cache::{CachePolicy, CredentialKey, KeyId};
use crate::touchless::Scope;

/// Why an unlock is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The user stopped it.
    Stopped,
    /// The key's lifetime since the unlock is up.
    TimeUp,
    /// It wasn't used within the key's idle time.
    Idle,
    /// The security key it came from was unplugged.
    Unplugged,
    /// PINs were evicted: a lock, sleep, losing logind, `skagent forget`,
    /// `ssh-add -D` or `-x`.
    PinsEvicted,
    /// The key was removed.
    Removed,
    /// A key on its credential keeps no PIN (`--pin-policy`): one that
    /// joined it, the strictest rule of its keys deciding.
    NotKept,
}

impl fmt::Display for Ended {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Stopped => "stopped by the user",
            Self::TimeUp => "its time is up",
            Self::Idle => "it wasn't used for a while",
            Self::Unplugged => "the security key was unplugged",
            Self::PinsEvicted => "PINs were dropped (lock, sleep or a request to forget them)",
            Self::Removed => "the key was removed",
            Self::NotKept => "a key on its credential keeps no PIN",
        })
    }
}

/// What a signature asks of an unlock: what its grant has to cover.
pub type Needs = Scope;

/// What an unlock tells whoever shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Progress {
    /// Logins it signed.
    pub logins: u64,
    /// Data it signed (SSHSIG).
    pub data: u64,
    /// When it ends at the latest, unless used: its lifetime, or its idle
    /// time from the last use, whichever comes first.
    pub ends_at: Option<Instant>,
    /// Set once it is over.
    pub ended: Option<Ended>,
}

/// What the notification of an unlocked key says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The headline.
    pub summary: String,
    /// The text below it.
    pub body: String,
}

impl Notice {
    fn summary(name: &str) -> String {
        format!("{name} is unlocked")
    }

    /// "3 logins and 1 signature", "Nothing yet".
    fn signed(progress: Progress) -> String {
        let count = |number: u64, one: &str, many: &str| match number {
            1 => format!("1 {one}"),
            number => format!("{number} {many}"),
        };
        match (progress.logins, progress.data) {
            (0, 0) => "Nothing".to_owned(),
            (logins, 0) => count(logins, "login", "logins"),
            (0, data) => count(data, "signature", "signatures"),
            (logins, data) => format!(
                "{} and {}",
                count(logins, "login", "logins"),
                count(data, "signature", "signatures")
            ),
        }
    }

    /// For the key `name`, unlocked with `progress` at `now`; `detached`:
    /// unplugging its security key doesn't end it.
    #[must_use]
    pub fn running(name: &str, progress: Progress, detached: bool, now: Instant) -> Self {
        let left = progress
            .ends_at
            .map_or(Duration::ZERO, |end| end.saturating_duration_since(now));
        // Never less than what is left.
        let seconds = left
            .as_secs()
            .saturating_add(u64::from(left.subsec_nanos() > 0));
        let ends = if detached {
            "or at a lock, sleep or skagent forget; not when the security key is unplugged"
        } else {
            "at a lock, sleep or skagent forget, or when the security key is unplugged"
        };
        Self {
            summary: Self::summary(name),
            body: format!(
                "{} signed without a touch. Ends in {} at most, {ends}.",
                Self::signed(progress),
                display::about(seconds)
            ),
        }
    }

    /// For the key `name`, whose unlock ended for `reason` with `progress`.
    #[must_use]
    pub fn ended(name: &str, progress: Progress, reason: Ended) -> Self {
        Self {
            summary: format!("{name} is locked again"),
            body: format!(
                "Ended: {reason}. {} signed without a touch; the next signature takes a touch.",
                Self::signed(progress)
            ),
        }
    }
}

/// An unlock that just began.
#[derive(Debug)]
pub struct Unlocked {
    /// The key.
    pub key: KeyId,
    /// Unplugging its security key doesn't end it.
    pub detached: bool,
    /// What happens to it. Closed when it ends.
    pub progress: watch::Receiver<Progress>,
}

/// What an unlock did with a request.
#[derive(Debug)]
pub enum Signed {
    /// Signed with the held seed, without a touch.
    Signature(Signature),
    /// The key isn't unlocked, or not any more: the request is an ordinary
    /// one.
    NotHeld,
    /// The key is unlocked, but its grant doesn't cover this request: an
    /// ordinary one, which leaves the unlock as it is.
    NotCovered,
}

/// What unlocking a key takes: its seed, the plug-in of the security key it
/// was derived on, and the policy it is held under.
#[derive(Debug)]
pub struct Unlocking<'a> {
    /// The key's seed; the unlock keeps a copy of it.
    pub seed: &'a DerivedSeed,
    /// The plug-in it was derived on: unplugging it ends the unlock, unless
    /// `detached`.
    pub device: DeviceIdentity,
    /// The key's policy is `unlocked-detached`: an unplug doesn't end it.
    pub detached: bool,
    /// How long it is held (lifetime, idle time), as its PIN would be.
    pub policy: CachePolicy,
    /// What it signs without a touch.
    pub covers: Scope,
}

/// What the unlock of one key holds.
struct Held {
    seed: DerivedSeed,
    /// The plug-in of the security key the seed was derived on.
    device: DeviceIdentity,
    detached: bool,
    covers: Scope,
    /// When its lifetime is up.
    deadline: Instant,
    idle: Option<Duration>,
    last_used: Instant,
    shown: Progress,
    progress: watch::Sender<Progress>,
}

impl Held {
    /// When it ends at the latest, unless it is used.
    fn ends_at(&self) -> Instant {
        self.idle
            .and_then(|idle| self.last_used.checked_add(idle))
            .map_or(self.deadline, |idle| idle.min(self.deadline))
    }

    /// Why it has to end at `now`, if it has to.
    fn overdue(&self, now: Instant, present: &impl Fn(&DeviceIdentity) -> bool) -> Option<Ended> {
        let idle_up = self
            .idle
            .and_then(|idle| self.last_used.checked_add(idle))
            .is_some_and(|end| now >= end);
        if now >= self.deadline {
            Some(Ended::TimeUp)
        } else if idle_up {
            Some(Ended::Idle)
        } else if !self.detached && !present(&self.device) {
            Some(Ended::Unplugged)
        } else {
            None
        }
    }

    fn tell(&mut self) {
        self.shown.ends_at = Some(self.ends_at());
        self.progress.send_replace(self.shown);
    }
}

/// The unlocked keys of an agent.
#[derive(Default)]
pub struct UnlockedKeys {
    by_key: HashMap<KeyId, Held>,
}

impl fmt::Debug for UnlockedKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnlockedKeys")
            .field("held", &self.by_key.len())
            .finish_non_exhaustive()
    }
}

impl UnlockedKeys {
    /// Holds `seed`, which a request just derived on `device` for `key` and
    /// whose prompt said that it unlocks the key, from `now`: for the key's
    /// own `policy` (its lifetime, its idle time), signing what `covers`
    /// names without a touch. `detached`: unplugging the security key
    /// doesn't end it. Nothing for a policy that keeps no PIN, or a key that
    /// is unlocked already, which stays as it is.
    ///
    /// # Errors
    ///
    /// Returns an error if there's no memory to keep the seed in, or the
    /// lifetime is too large.
    pub fn hold(
        &mut self,
        key: KeyId,
        unlocking: Unlocking<'_>,
        now: Instant,
    ) -> Result<Option<Unlocked>> {
        let Unlocking {
            seed,
            device,
            detached,
            policy,
            covers,
        } = unlocking;
        if !policy.caches() || self.by_key.contains_key(&key) {
            return Ok(None);
        }
        let deadline = now
            .checked_add(policy.lifetime)
            .context("the key's lifetime is too large")?;
        let seed = seed
            .copy_in(strongest_backend())
            .context("keeping an unlocked key")?;
        let (progress, shown) = watch::channel(Progress::default());
        let mut held = Held {
            seed,
            device,
            detached,
            covers,
            deadline,
            idle: policy.idle(),
            last_used: now,
            shown: Progress::default(),
            progress,
        };
        held.tell();
        self.by_key.insert(key.clone(), held);
        Ok(Some(Unlocked {
            key,
            detached,
            progress: shown,
        }))
    }

    /// Signs `data` with the seed held for `key`, if it is held, may still
    /// be used at `now` (its time, its idle time, its security key
    /// `present` unless detached), and its grant covers what the request
    /// `needs`. An unlock that has to end ends here. A signature counts as a
    /// use.
    ///
    /// # Errors
    ///
    /// Returns an error if signing itself fails.
    pub fn sign(
        &mut self,
        key: &KeyId,
        needs: Needs,
        data: &[u8],
        now: Instant,
        present: impl Fn(&DeviceIdentity) -> bool,
    ) -> Result<Signed> {
        let Some(held) = self.by_key.get_mut(key) else {
            return Ok(Signed::NotHeld);
        };
        if let Some(reason) = held.overdue(now, &present) {
            self.end(key, reason);
            return Ok(Signed::NotHeld);
        }
        if !held.covers.covers(needs) {
            return Ok(Signed::NotCovered);
        }
        let signature = held.seed.sign(data)?;
        held.last_used = now;
        if needs.data {
            held.shown.data = held.shown.data.saturating_add(1);
        } else {
            held.shown.logins = held.shown.logins.saturating_add(1);
        }
        held.tell();
        Ok(Signed::Signature(signature))
    }

    /// Signs `data` with the seed held for `key` for a request a confirming
    /// touch vouched for, if it is held and may still be used at `now`
    /// (its time, its idle time, its security key `present` unless
    /// detached), whatever its grant covers. A use, not counted as a
    /// signature without a touch.
    ///
    /// # Errors
    ///
    /// Returns an error if signing itself fails.
    pub fn sign_confirmed(
        &mut self,
        key: &KeyId,
        data: &[u8],
        now: Instant,
        present: impl Fn(&DeviceIdentity) -> bool,
    ) -> Result<Signed> {
        let Some(held) = self.by_key.get_mut(key) else {
            return Ok(Signed::NotHeld);
        };
        if let Some(reason) = held.overdue(now, &present) {
            self.end(key, reason);
            return Ok(Signed::NotHeld);
        }
        let signature = held.seed.sign(data)?;
        held.last_used = now;
        held.tell();
        Ok(Signed::Signature(signature))
    }

    /// Whether `key` is unlocked at `now` and its grant covers what a
    /// request `needs`: for the order keys are listed in. Looks, ends
    /// nothing.
    #[must_use]
    pub fn serves(
        &self,
        key: &KeyId,
        needs: Needs,
        now: Instant,
        present: impl Fn(&DeviceIdentity) -> bool,
    ) -> bool {
        self.by_key
            .get(key)
            .is_some_and(|held| held.overdue(now, &present).is_none() && held.covers.covers(needs))
    }

    /// Whether `key` is unlocked at `now`, and may sign: for the order keys
    /// are listed in. Looks, ends nothing.
    #[must_use]
    pub fn is_held(
        &self,
        key: &KeyId,
        now: Instant,
        present: impl Fn(&DeviceIdentity) -> bool,
    ) -> bool {
        self.by_key
            .get(key)
            .is_some_and(|held| held.overdue(now, &present).is_none())
    }

    /// Ends the unlock of `key` for `reason`, wiping its seed. Returns
    /// whether it was unlocked.
    pub fn end(&mut self, key: &KeyId, reason: Ended) -> bool {
        let Some(mut held) = self.by_key.remove(key) else {
            return false;
        };
        held.shown.ended = Some(reason);
        held.tell();
        // Dropped: the seed is wiped, and the sender closes the channel.
        true
    }

    /// Ends the unlocks of the keys derived from `credential` for `reason`.
    /// Returns how many there were.
    pub fn end_credential(&mut self, credential: &CredentialKey, reason: Ended) -> usize {
        let keys: Vec<KeyId> = self
            .by_key
            .keys()
            .filter(|key| key.credential() == credential)
            .cloned()
            .collect();
        keys.iter().filter(|key| self.end(key, reason)).count()
    }

    /// Ends every unlock for `reason`. Returns how many there were.
    pub fn end_all(&mut self, reason: Ended) -> usize {
        let keys: Vec<KeyId> = self.by_key.keys().cloned().collect();
        keys.iter().filter(|key| self.end(key, reason)).count()
    }

    /// Ends the unlocks whose time or idle time is up at `now`, or whose
    /// security key isn't `present` any more (unless detached). Returns
    /// them.
    pub fn sweep(
        &mut self,
        now: Instant,
        present: impl Fn(&DeviceIdentity) -> bool,
    ) -> Vec<(KeyId, Ended)> {
        let overdue: Vec<(KeyId, Ended)> = self
            .by_key
            .iter()
            .filter_map(|(key, held)| Some((key.clone(), held.overdue(now, &present)?)))
            .collect();
        for (key, reason) in &overdue {
            self.end(key, *reason);
        }
        overdue
    }

    /// When `key`'s unlock ends at the latest, unless it is used, if it is
    /// unlocked.
    #[must_use]
    pub fn ends_at(&self, key: &KeyId) -> Option<Instant> {
        self.by_key.get(key).map(Held::ends_at)
    }

    /// When the next unlock ends at the latest, unless it is used: for a
    /// timer that sweeps then.
    #[must_use]
    pub fn next_end(&self) -> Option<Instant> {
        self.by_key.values().map(Held::ends_at).min()
    }

    /// How many keys are unlocked, ended ones not yet swept included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    /// Whether no key is unlocked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}
