//! Batches of decryptions (`skagent batch`), as a state machine over
//! explicit time and processes.
//!
//! Rules (see `docs/age.md`):
//! - A batch belongs to the process that asked for it, the tool, and never
//!   outlasts it, its connection or its time limit.
//! - Its members are the tool's descendants, proven anew for every request
//!   ([`crate::ancestry`]). Nothing else is served from it.
//! - The first decryption with an identity is an ordinary one: the PIN and a
//!   touch. Only then is the identity's seed kept, in `memfd_secret(2)`
//!   memory where the kernel has it, and further files of members need
//!   neither.
//! - A batch ends for good: once its time is up, its tool is gone, the
//!   security key a seed came from is unplugged, PINs are evicted, the user
//!   stops it, or it decrypted the files it was started for
//!   (`skagent batch --files`), it serves nothing and keeps nothing any
//!   more. Its seeds are wiped right then (`SecretBuffer`).
//! - A batch with a number of files counts every file it hands a member,
//!   the first one (which took the touch) included, under the same lock
//!   that serves them, so files asked for at once can't go past it. After
//!   the last one its members are refused, also what would take a touch,
//!   until its tool is gone.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use skagent_age::{FileKey, Identity, Recipient, Seed, Stanza};
use skagent_secret::strongest_backend;
use tokio::sync::watch;

use crate::ancestry::{NotProven, Pinned, Processes, descends};
use crate::device::DeviceIdentity;
use crate::display;
use crate::pin_cache::KeyId;

/// How many batches there can be at once. Each is a running `skagent batch`.
pub const MAX_BATCHES: usize = 16;

/// Names a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BatchId(u64);

impl fmt::Display for BatchId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Why a batch is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The user stopped it.
    Stopped,
    /// Its time is up.
    TimeUp,
    /// The security key one of its seeds came from was unplugged.
    Unplugged,
    /// PINs were evicted: a lock, sleep, `skagent forget`, `ssh-add -D`.
    PinsEvicted,
    /// Its tool is gone.
    ToolGone,
    /// It decrypted the files it was started for. Its members are refused
    /// from then on.
    UsedUp,
}

impl fmt::Display for Ended {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Stopped => "stopped by the user",
            Self::TimeUp => "its time is up",
            Self::Unplugged => "the security key was unplugged",
            Self::PinsEvicted => "PINs were dropped (lock, sleep or a request to forget them)",
            Self::ToolGone => "its command is gone",
            Self::UsedUp => "it decrypted the files it was started for",
        })
    }
}

/// What a batch tells whoever shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Progress {
    /// Files decrypted for it so far.
    pub files: u64,
    /// How many it decrypts at most, if it was started with a number.
    pub allowed: Option<u64>,
    /// It keeps a seed: files are decrypted without a touch.
    pub keeps: bool,
    /// Set once it is over.
    pub ended: Option<Ended>,
}

/// What the notification of a batch says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// The headline.
    pub summary: String,
    /// The text below it.
    pub body: String,
}

impl Notice {
    fn summary(command: &str) -> String {
        format!("skagent batch: {command}")
    }

    fn files(files: u64) -> String {
        match files {
            0 => "No file".to_owned(),
            1 => "1 file".to_owned(),
            files => format!("{files} files"),
        }
    }

    /// "3 files", or "3 of 30 files" for a batch of `allowed` files.
    fn count(files: u64, allowed: Option<u64>) -> String {
        match allowed {
            Some(1) => format!("{files} of 1 file"),
            Some(allowed) => format!("{files} of {allowed} files"),
            None => Self::files(files),
        }
    }

    /// For a batch that decrypts for `command` without a touch, has
    /// `remaining` left at most, and `allowed` files if it was started with
    /// a number.
    #[must_use]
    pub fn running(
        command: &str,
        (files, allowed): (u64, Option<u64>),
        remaining: Duration,
    ) -> Self {
        // Never less than what is left.
        let seconds = remaining
            .as_secs()
            .saturating_add(u64::from(remaining.subsec_nanos() > 0));
        let ends = match allowed {
            Some(_) => "with the command, after its last file",
            None => "with the command",
        };
        Self {
            summary: Self::summary(command),
            body: format!(
                "{} decrypted without a touch. Ends {ends}, or in {} at most.",
                Self::count(files, allowed),
                display::about(seconds)
            ),
        }
    }

    /// For a batch that ended for `reason` before its command was done.
    #[must_use]
    pub fn ended(command: &str, (files, allowed): (u64, Option<u64>), reason: Ended) -> Self {
        let body = match reason {
            Ended::UsedUp => format!(
                "Ended: {} decrypted. The command's further ones are refused.",
                Self::count(files, allowed)
            ),
            reason => format!(
                "Ended: {reason}. {} decrypted; the command's further ones take a touch each.",
                Self::count(files, allowed)
            ),
        };
        Self {
            summary: Self::summary(command),
            body,
        }
    }
}

/// What a batch is for, as the user is shown it: its command, and where
/// that runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Command {
    /// The command's words, as shown.
    pub words: String,
    /// The directory it runs in, the home directory as `~`, if known. A
    /// hint, like who asks for a signature: read from the process list.
    pub directory: Option<String>,
}

impl From<String> for Command {
    fn from(words: String) -> Self {
        Self {
            words,
            directory: None,
        }
    }
}

/// A batch that was just opened.
#[derive(Debug)]
pub struct Opened {
    /// Its name.
    pub id: BatchId,
    /// How long it lasts at most.
    pub lasts: Duration,
    /// How many files it decrypts at most, if it was started with a number.
    pub allowed: Option<u64>,
    /// When that is.
    pub deadline: Instant,
    /// The command it is for, as shown.
    pub command: String,
    /// Where the command runs, if known.
    pub directory: Option<String>,
    /// What happens to it. Closed when the batch is.
    pub progress: watch::Receiver<Progress>,
}

/// What a request of a batch's member needs to know.
#[derive(Debug, Clone)]
pub struct Member {
    /// The batch.
    pub id: BatchId,
    /// The command the batch is for, as shown.
    pub command: String,
    /// Where the command runs, if known.
    pub directory: Option<String>,
    /// How long the batch still lasts at most.
    pub remaining: Duration,
    /// How many files it decrypts at most, if it was started with a number.
    pub allowed: Option<u64>,
    /// Held while a member derives a seed for the batch, so the others wait
    /// for it instead of asking for touches of their own.
    pub turn: Arc<tokio::sync::Mutex<()>>,
}

/// Which batch a process belongs to.
#[derive(Debug, Clone)]
pub enum Membership {
    /// A running batch.
    Running(Member),
    /// A batch that decrypted the files it was started for: the request is
    /// refused.
    UsedUp {
        /// The batch.
        id: BatchId,
        /// How many files it was for.
        files: u64,
    },
}

/// A batch decrypted the files it was started for: whatever its members ask
/// is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsedUp;

impl fmt::Display for UsedUp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the batch decrypted the files it was started for")
    }
}

impl std::error::Error for UsedUp {}

/// What a batch did with a member's request.
#[derive(Debug)]
pub enum Served {
    /// Unwrapped with the kept seed: the file key, or none if no stanza is
    /// for the identity.
    FileKey(Option<FileKey>),
    /// The request names another identity than the one the seed is of.
    AnotherIdentity,
    /// Nothing is kept for the identity, yet or any more: the request is an
    /// ordinary one.
    NotKept,
    /// The batch decrypted the files it was started for: the request is
    /// refused.
    UsedUp,
}

/// The seed of one identity, kept by one batch.
struct Kept {
    seed: Seed,
    recipient: Recipient,
    /// The plug-in of the security key the seed was derived on.
    device: DeviceIdentity,
}

struct Batch<P> {
    tool_pid: u32,
    tool: P,
    command: Command,
    deadline: Instant,
    ended: Option<Ended>,
    /// By key: one key's seed is no other's, also on the same credential.
    seeds: HashMap<KeyId, Kept>,
    files: u64,
    allowed: Option<u64>,
    turn: Arc<tokio::sync::Mutex<()>>,
    progress: watch::Sender<Progress>,
}

impl<P> Batch<P> {
    /// Ends the batch and wipes its seeds. Returns whether it was running.
    fn end(&mut self, reason: Ended) -> bool {
        if self.ended.is_some() {
            return false;
        }
        self.ended = Some(reason);
        // Dropped seeds are wiped.
        self.seeds.clear();
        self.tell();
        true
    }

    fn tell(&self) {
        self.progress.send_replace(Progress {
            files: self.files,
            allowed: self.allowed,
            keeps: !self.seeds.is_empty(),
            ended: self.ended,
        });
    }

    /// Counts one more file handed out, ending the batch with its last.
    fn counted(&mut self) {
        self.files = self.files.saturating_add(1);
        if self.allowed.is_some_and(|allowed| self.files >= allowed) {
            self.end(Ended::UsedUp);
        } else {
            self.tell();
        }
    }
}

/// The batches of an agent.
pub struct Batches<T: Processes> {
    processes: T,
    /// The longest a batch may last. Zero: there are no batches.
    limit: Duration,
    next: u64,
    by_id: BTreeMap<BatchId, Batch<T::Pinned>>,
}

impl<T: Processes> fmt::Debug for Batches<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Batches")
            .field("limit", &self.limit)
            .field("batches", &self.by_id.len())
            .field("seeds", &self.seeds())
            .finish_non_exhaustive()
    }
}

impl<T: Processes> Batches<T> {
    /// No batches, each lasting `limit` at most. With a `limit` of zero none
    /// can be opened.
    pub fn new(processes: T, limit: Duration) -> Self {
        Self {
            processes,
            limit,
            next: 1,
            by_id: BTreeMap::new(),
        }
    }

    /// The longest a batch may last.
    pub fn limit(&self) -> Duration {
        self.limit
    }

    /// Changes the longest a batch may last, for batches opened from now on.
    pub fn set_limit(&mut self, limit: Duration) {
        self.limit = limit;
    }

    /// Opens a batch for the process `tool` (its pid, and what pins it), to
    /// last `asked` (zero: as long as allowed) but no longer than the limit,
    /// and to decrypt `allowed` files at most if given.
    ///
    /// # Errors
    ///
    /// Returns an error if there are no batches (a limit of zero) or too
    /// many, the tool is gone, or `allowed` is zero.
    pub fn open(
        &mut self,
        (tool_pid, tool): (u32, T::Pinned),
        command: impl Into<Command>,
        (asked, allowed): (Duration, Option<u64>),
        now: Instant,
    ) -> Result<Opened> {
        let command = command.into();
        ensure!(
            !self.limit.is_zero(),
            "batches are turned off (--batch-lifetime 0)"
        );
        ensure!(allowed != Some(0), "a batch for no files");
        ensure!(
            self.by_id.len() < MAX_BATCHES,
            "{MAX_BATCHES} batches are open already"
        );
        ensure!(
            self.processes.exists(&tool),
            "the process asking for a batch is gone"
        );
        let lasts = if asked.is_zero() {
            self.limit
        } else {
            asked.min(self.limit)
        };
        let deadline = now
            .checked_add(lasts)
            .context("the batch's time limit is too large")?;
        let id = BatchId(self.next);
        self.next = self
            .next
            .checked_add(1)
            .context("no batch numbers are left")?;
        let (progress, shown) = watch::channel(Progress {
            allowed,
            ..Progress::default()
        });
        self.by_id.insert(
            id,
            Batch {
                tool_pid,
                tool,
                command: command.clone(),
                deadline,
                ended: None,
                seeds: HashMap::new(),
                files: 0,
                allowed,
                turn: Arc::default(),
                progress,
            },
        );
        Ok(Opened {
            id,
            lasts,
            allowed,
            deadline,
            command: command.words,
            directory: command.directory,
            progress: shown,
        })
    }

    /// Forgets the batch `id`, whose tool closed its connection. Returns
    /// how many files were decrypted for it and why it was over before, if
    /// it was.
    pub fn close(&mut self, id: BatchId) -> Option<(u64, Option<Ended>)> {
        let batch = self.by_id.remove(&id)?;
        Some((batch.files, batch.ended))
    }

    /// Ends the batch `id` for `reason`. Returns whether it was running.
    pub fn end(&mut self, id: BatchId, reason: Ended) -> bool {
        self.by_id
            .get_mut(&id)
            .is_some_and(|batch| batch.end(reason))
    }

    /// Ends every batch for `reason`. Returns how many were running.
    pub fn end_all(&mut self, reason: Ended) -> usize {
        self.by_id
            .values_mut()
            .map(|batch| batch.end(reason))
            .filter(|ended| *ended)
            .count()
    }

    /// Ends the batches whose time is up at `now`, whose tool is gone, or
    /// that keep a seed from a security key that isn't `present` any more.
    /// Returns them.
    pub fn sweep(
        &mut self,
        now: Instant,
        present: impl Fn(&DeviceIdentity) -> bool,
    ) -> Vec<(BatchId, Ended)> {
        let mut ended = Vec::new();
        for (id, batch) in &mut self.by_id {
            if let Some(reason) = Self::overdue(&self.processes, batch, now, &present)
                && batch.end(reason)
            {
                ended.push((*id, reason));
            }
        }
        ended
    }

    /// Why the running `batch` has to end at `now`, if it has to.
    fn overdue(
        processes: &T,
        batch: &Batch<T::Pinned>,
        now: Instant,
        present: &impl Fn(&DeviceIdentity) -> bool,
    ) -> Option<Ended> {
        if batch.ended.is_some() {
            None
        } else if now >= batch.deadline {
            Some(Ended::TimeUp)
        } else if !processes.exists(&batch.tool) {
            Some(Ended::ToolGone)
        } else if batch.seeds.values().any(|kept| !present(&kept.device)) {
            Some(Ended::Unplugged)
        } else {
            None
        }
    }

    /// The batch `peer` is a member of at `now`: the newest running one, or
    /// used up, whose tool it provably descends from.
    pub fn member(&mut self, peer: Pinned<'_, T::Pinned>, now: Instant) -> Option<Membership> {
        for (id, batch) in self.by_id.iter_mut().rev() {
            let used_up = batch.ended == Some(Ended::UsedUp);
            if batch.ended.is_some() && !used_up {
                continue;
            }
            if !used_up && now >= batch.deadline {
                batch.end(Ended::TimeUp);
                continue;
            }
            let tool = Pinned {
                pid: batch.tool_pid,
                pin: &batch.tool,
            };
            match descends(&self.processes, peer, tool) {
                Ok(()) if used_up => {
                    return Some(Membership::UsedUp {
                        id: *id,
                        files: batch.files,
                    });
                }
                Ok(()) => {
                    return Some(Membership::Running(Member {
                        id: *id,
                        command: batch.command.words.clone(),
                        directory: batch.command.directory.clone(),
                        remaining: batch.deadline.saturating_duration_since(now),
                        allowed: batch.allowed,
                        turn: Arc::clone(&batch.turn),
                    }));
                }
                Err(NotProven::AncestorGone) => {
                    batch.end(Ended::ToolGone);
                }
                Err(reason) => {
                    tracing::debug!(batch = %id, pid = peer.pid, %reason, "not a member of the batch");
                }
            }
        }
        None
    }

    /// Unwraps the file key of `stanzas` with the seed the batch `id` keeps
    /// for the credential `key`, if it does and may still use it at `now`:
    /// the batch runs and the security key the seed came from is `present`.
    /// `named`: the identity the request is for, which may name the keys it
    /// takes.
    ///
    /// # Errors
    ///
    /// Returns an error if unwrapping itself fails.
    pub fn unwrap(
        &mut self,
        id: BatchId,
        key: &KeyId,
        named: &Identity,
        stanzas: &[Stanza],
        now: Instant,
        present: impl Fn(&DeviceIdentity) -> bool,
    ) -> Result<Served> {
        let Some(batch) = self.by_id.get_mut(&id) else {
            return Ok(Served::NotKept);
        };
        if batch.ended == Some(Ended::UsedUp) {
            return Ok(Served::UsedUp);
        }
        if let Some(reason) = Self::overdue(&self.processes, batch, now, &present) {
            batch.end(reason);
            return Ok(Served::NotKept);
        }
        // An ended batch has none: ending wiped them, and it keeps no more.
        let Some(kept) = batch.seeds.get(key) else {
            return Ok(Served::NotKept);
        };
        // The identity named is checked before any stanza is tried.
        if !named.accepts(&kept.recipient) {
            return Ok(Served::AnotherIdentity);
        }
        let file_key = kept
            .seed
            .unwrap(stanzas)
            .context("unwrapping with a batch's seed")?;
        if file_key.is_some() {
            batch.counted();
        }
        Ok(Served::FileKey(file_key))
    }

    /// Counts a file that a member of the batch `id` decrypted with a touch,
    /// before its file key is handed out: the first file of an identity,
    /// whose touch started the batch.
    ///
    /// # Errors
    ///
    /// Returns [`UsedUp`] if the batch decrypted the files it was started
    /// for meanwhile: the file key isn't to be handed out. A batch that is
    /// gone or ended otherwise doesn't count it, and the request was an
    /// ordinary one.
    pub fn count(&mut self, id: BatchId) -> Result<(), UsedUp> {
        let Some(batch) = self.by_id.get_mut(&id) else {
            return Ok(());
        };
        match batch.ended {
            Some(Ended::UsedUp) => Err(UsedUp),
            Some(_) => Ok(()),
            None => {
                batch.counted();
                Ok(())
            }
        }
    }

    /// Keeps `seed`, which a member's request just derived on `device` for
    /// the credential `key`, for the batch `id`'s further requests. Not if
    /// the batch is over at `now`. The file that request decrypted, if any,
    /// was counted before ([`Batches::count`]). Returns whether the seed is
    /// kept.
    ///
    /// # Errors
    ///
    /// Returns an error if there's no memory to keep the seed in.
    pub fn keep(
        &mut self,
        id: BatchId,
        key: KeyId,
        (seed, recipient): (&Seed, Recipient),
        device: DeviceIdentity,
        now: Instant,
    ) -> Result<bool> {
        let Some(batch) = self.by_id.get_mut(&id) else {
            return Ok(false);
        };
        if batch.ended.is_some() {
            return Ok(false);
        }
        if let Some(reason) = Self::overdue(&self.processes, batch, now, &|_| true) {
            batch.end(reason);
            return Ok(false);
        }
        let seed = seed
            .copy_in(strongest_backend())
            .context("keeping an identity's seed for a batch")?;
        batch.seeds.insert(
            key,
            Kept {
                seed,
                recipient,
                device,
            },
        );
        batch.tell();
        Ok(true)
    }

    /// How many batches there are, ended ones whose tool still runs
    /// included.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Whether there is no batch.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// How many batches run.
    pub fn running(&self) -> usize {
        self.by_id
            .values()
            .filter(|batch| batch.ended.is_none())
            .count()
    }

    /// How many seeds are kept.
    pub fn seeds(&self) -> usize {
        self.by_id.values().map(|batch| batch.seeds.len()).sum()
    }
}
