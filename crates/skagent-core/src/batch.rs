//! Batches of decryptions and signatures (`skagent batch`), as a state
//! machine over explicit time and processes.
//!
//! Rules (see `docs/age.md` and `docs/ssh-derived.md`):
//! - A batch belongs to the process that asked for it, the tool, and never
//!   outlasts it, its connection or its time limit.
//! - Its members are the tool's descendants, proven anew for every request
//!   ([`crate::ancestry`]). Nothing else is served from it.
//! - The first decryption with an identity is an ordinary one: the PIN and a
//!   touch. Only then is the identity's seed kept, in `memfd_secret(2)`
//!   memory where the kernel has it, and further files of members need
//!   neither.
//! - The same for SSH keys, each on its own: the first signature with a key
//!   takes a touch, and only then does the batch keep what lets the key sign
//!   without one, for what the key's settings offer (a derived key's seed, a
//!   native key's grant to sign with `up=false`).
//! - A batch serves decryptions and signatures, or, started with numbers
//!   (`--files`, `--signatures`), only what it has a number for.
//! - A batch ends for good: once its time is up, its tool is gone, the
//!   security key a seed came from is unplugged, PINs are evicted, the user
//!   stops it, or it decrypted the files it was started for
//!   (`skagent batch --files`), it serves nothing and keeps nothing any
//!   more. Its seeds are wiped right then (`SecretBuffer`).
//! - A batch with a number of files counts every file it hands a member,
//!   the first one (which took the touch) included, under the same lock
//!   that serves them, so files asked for at once can't go past it. After
//!   the last one its members' decryptions are refused, also what would
//!   take a touch, until its tool is gone. Signatures likewise: a native
//!   key's is counted before the security key is asked, so one that fails
//!   counts too. A batch whose every number is reached is over.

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
use crate::pin_cache::{CredentialKey, KeyId};
use crate::seed::DerivedSeed;
use crate::touchless::Scope;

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

/// What a batch counts and serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counted {
    /// Decryptions: one per file.
    Files,
    /// SSH signatures.
    Signatures,
}

/// How many of each a batch is for at most (`--files`, `--signatures`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Numbers {
    /// Files.
    pub files: Option<u64>,
    /// Signatures.
    pub signatures: Option<u64>,
}

impl Numbers {
    /// The number for `what`, if there is one.
    #[must_use]
    pub fn of(self, what: Counted) -> Option<u64> {
        match what {
            Counted::Files => self.files,
            Counted::Signatures => self.signatures,
        }
    }

    /// Whether a batch with these numbers serves `what`: without numbers,
    /// decryptions and signatures; with any, only what has one.
    #[must_use]
    pub fn serves(self, what: Counted) -> bool {
        match (self.files, self.signatures) {
            (None, None) => true,
            _ => self.of(what).is_some(),
        }
    }
}

/// How far a batch got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Files decrypted for it so far.
    pub files: u64,
    /// Signatures made for it so far.
    pub signatures: u64,
    /// What it was started for, if with numbers.
    pub numbers: Numbers,
}

impl Counts {
    /// How many of `what` there were.
    #[must_use]
    pub fn of(self, what: Counted) -> u64 {
        match what {
            Counted::Files => self.files,
            Counted::Signatures => self.signatures,
        }
    }

    /// Whether `what` reached its number.
    #[must_use]
    pub fn reached(self, what: Counted) -> bool {
        self.numbers
            .of(what)
            .is_some_and(|number| self.of(what) >= number)
    }

    /// Whether everything the batch serves reached its number: it did what
    /// it was started for. Never for a batch without numbers.
    #[must_use]
    pub fn used_up(self) -> bool {
        let served: Vec<Counted> = [Counted::Files, Counted::Signatures]
            .into_iter()
            .filter(|what| self.numbers.of(*what).is_some())
            .collect();
        !served.is_empty() && served.into_iter().all(|what| self.reached(what))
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
    /// It decrypted the files and made the signatures it was started for.
    /// Its members are refused from then on.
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
            Self::UsedUp => "it did what it was started for",
        })
    }
}

/// What a batch tells whoever shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Progress {
    /// What it did so far, and what it is for.
    pub counts: Counts,
    /// It keeps something: files are decrypted or signatures made without
    /// a touch.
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

    /// "3 files", or "3 of 30 files" for a batch of `number` files;
    /// "No file".
    fn count(files: u64, number: Option<u64>) -> String {
        match (number, files) {
            (Some(1), files) => format!("{files} of 1 file"),
            (Some(number), files) => format!("{files} of {number} files"),
            (None, 0) => "No file".to_owned(),
            (None, 1) => "1 file".to_owned(),
            (None, files) => format!("{files} files"),
        }
    }

    /// "2 signatures", "2 of 50 signatures", "no signature".
    fn signatures(signatures: u64, number: Option<u64>) -> String {
        match (number, signatures) {
            (Some(1), signatures) => format!("{signatures} of 1 signature"),
            (Some(number), signatures) => format!("{signatures} of {number} signatures"),
            (None, 0) => "no signature".to_owned(),
            (None, 1) => "1 signature".to_owned(),
            (None, signatures) => format!("{signatures} signatures"),
        }
    }

    /// What the batch did: "3 files decrypted", "3 of 30 files decrypted
    /// and 2 signatures made", "2 signatures made". Files unless the batch
    /// is for signatures alone or made some and decrypted none.
    fn did(counts: Counts) -> String {
        let Counts {
            files,
            signatures,
            numbers,
        } = counts;
        let show_files = numbers.files.is_some()
            || files > 0
            || (signatures == 0 && numbers.signatures.is_none());
        let show_signatures = numbers.signatures.is_some() || signatures > 0;
        let files = format!("{} decrypted", Self::count(files, numbers.files));
        let signatures = format!("{} made", Self::signatures(signatures, numbers.signatures));
        match (show_files, show_signatures) {
            (true, true) => format!("{files} and {signatures}"),
            (false, true) => capitalized(&signatures),
            (_, false) => files,
        }
    }

    /// For a batch that serves its command without a touch, and has
    /// `remaining` left at most.
    #[must_use]
    pub fn running(command: &str, counts: Counts, remaining: Duration) -> Self {
        // Never less than what is left.
        let seconds = remaining
            .as_secs()
            .saturating_add(u64::from(remaining.subsec_nanos() > 0));
        let ends = match (counts.numbers.files, counts.numbers.signatures) {
            (Some(_), Some(_)) => "with the command, after its last file and signature",
            (Some(_), None) => "with the command, after its last file",
            (None, Some(_)) => "with the command, after its last signature",
            (None, None) => "with the command",
        };
        Self {
            summary: Self::summary(command),
            body: format!(
                "{} without a touch. Ends {ends}, or in {} at most.",
                Self::did(counts),
                display::about(seconds)
            ),
        }
    }

    /// For a batch that ended for `reason` before its command was done.
    #[must_use]
    pub fn ended(command: &str, counts: Counts, reason: Ended) -> Self {
        let body = match reason {
            Ended::UsedUp => format!(
                "Ended: {}. The command's further ones are refused.",
                Self::did(counts)
            ),
            reason => format!(
                "Ended: {reason}. {}; the command's further ones take a touch each.",
                Self::did(counts)
            ),
        };
        Self {
            summary: Self::summary(command),
            body,
        }
    }
}

/// `text` with its first letter in upper case.
fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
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
    /// What it is for at most, if it was started with numbers.
    pub numbers: Numbers,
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
    /// How many more of what the member asks for the batch serves at most,
    /// if it was started with a number for that: what a prompt offers.
    pub allowed: Option<u64>,
    /// Held while a member derives a seed or asks for a grant for the
    /// batch, so the others wait for it instead of asking for touches of
    /// their own.
    pub turn: Arc<tokio::sync::Mutex<()>>,
}

/// Which batch a process belongs to, for what it asks.
#[derive(Debug, Clone)]
pub enum Membership {
    /// A running batch.
    Running(Member),
    /// A batch that decrypted the files, or made the signatures, it was
    /// started for: the request is refused.
    UsedUp {
        /// The batch.
        id: BatchId,
        /// How many it was for.
        number: u64,
        /// The command it is for, as shown.
        command: String,
    },
}

/// A batch decrypted the files, or made the signatures, it was started
/// for: what its members ask of that is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsedUp(pub Counted);

impl fmt::Display for UsedUp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self.0 {
            Counted::Files => "the batch decrypted the files it was started for",
            Counted::Signatures => "the batch made the signatures it was started for",
        })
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

/// What a batch did with a member's signature request.
#[derive(Debug)]
pub enum Signed {
    /// Signed with the derived key's kept seed.
    Signature(ssh_key::Signature),
    /// The native key may sign it with `up=false`: the user granted that
    /// for the batch. Counted already.
    Granted,
    /// Nothing is kept for the key, or not for this: the request is an
    /// ordinary one.
    NotKept,
    /// The batch made the signatures it was started for: the request is
    /// refused.
    UsedUp,
}

/// What a batch keeps for one SSH key.
#[derive(Clone, Copy)]
pub enum Keeping<'a> {
    /// A derived key's seed, to sign with.
    Seed(&'a DerivedSeed),
    /// A native key's grant, to sign with `up=false`.
    Grant,
}

/// What a batch holds for one SSH key.
enum Held {
    Seed(DerivedSeed),
    Grant,
}

/// What one batch keeps for one SSH key: what signs, what that covers, and
/// the plug-in of the security key it came from.
struct KeptKey {
    held: Held,
    covers: Scope,
    device: DeviceIdentity,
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
    /// What lets SSH keys sign without a touch, by key.
    keys: HashMap<KeyId, KeptKey>,
    counts: Counts,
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
        self.keys.clear();
        self.tell();
        true
    }

    fn tell(&self) {
        self.progress.send_replace(Progress {
            counts: self.counts,
            keeps: !self.seeds.is_empty() || !self.keys.is_empty(),
            ended: self.ended,
        });
    }

    /// Whether `what` is used up: its number was reached, or the batch did
    /// all it was started for.
    fn used_up(&self, what: Counted) -> bool {
        self.ended == Some(Ended::UsedUp) || self.counts.reached(what)
    }

    /// Counts one more of `what` handed out. With its last, what serves it
    /// goes, and the batch ends once everything it serves is done.
    fn counted(&mut self, what: Counted) {
        match what {
            Counted::Files => self.counts.files = self.counts.files.saturating_add(1),
            Counted::Signatures => {
                self.counts.signatures = self.counts.signatures.saturating_add(1);
            }
        }
        if self.counts.used_up() {
            self.end(Ended::UsedUp);
            return;
        }
        if self.counts.reached(what) {
            match what {
                Counted::Files => self.seeds.clear(),
                Counted::Signatures => self.keys.clear(),
            }
        }
        self.tell();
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
    /// and to serve `numbers` at most if given.
    ///
    /// # Errors
    ///
    /// Returns an error if there are no batches (a limit of zero) or too
    /// many, the tool is gone, or a number is zero.
    pub fn open(
        &mut self,
        tool: (u32, T::Pinned),
        command: impl Into<Command>,
        asked: Duration,
        numbers: Numbers,
        now: Instant,
    ) -> Result<Opened> {
        let (tool_pid, tool) = tool;
        let command = command.into();
        ensure!(
            !self.limit.is_zero(),
            "batches are turned off (--batch-lifetime 0)"
        );
        ensure!(numbers.files != Some(0), "a batch for no files");
        ensure!(numbers.signatures != Some(0), "a batch for no signatures");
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
        let counts = Counts {
            numbers,
            ..Counts::default()
        };
        let (progress, shown) = watch::channel(Progress {
            counts,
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
                keys: HashMap::new(),
                counts,
                turn: Arc::default(),
                progress,
            },
        );
        Ok(Opened {
            id,
            lasts,
            numbers,
            deadline,
            command: command.words,
            directory: command.directory,
            progress: shown,
        })
    }

    /// Forgets the batch `id`, whose tool closed its connection. Returns
    /// what it did and why it was over before, if it was.
    pub fn close(&mut self, id: BatchId) -> Option<(Counts, Option<Ended>)> {
        let batch = self.by_id.remove(&id)?;
        Some((batch.counts, batch.ended))
    }

    /// Lets go of what every batch keeps for `key`, which was removed: its
    /// seed, its grant. The batches go on. Returns how many kept something.
    pub fn forget(&mut self, key: &KeyId) -> usize {
        let mut forgotten = 0_usize;
        for batch in self.by_id.values_mut() {
            let seed = batch.seeds.remove(key).is_some();
            let kept = batch.keys.remove(key).is_some();
            if seed || kept {
                forgotten = forgotten.saturating_add(1);
                batch.tell();
            }
        }
        forgotten
    }

    /// Lets go of what every batch keeps for the SSH keys of `credential`,
    /// whose PIN can't be cached any more: their seeds, their grants. The
    /// batches go on. Returns how many kept something.
    pub fn forget_credential(&mut self, credential: &CredentialKey) -> usize {
        let mut forgotten = 0_usize;
        for batch in self.by_id.values_mut() {
            let kept = batch.keys.len();
            batch.keys.retain(|key, _| key.credential() != credential);
            if batch.keys.len() != kept {
                forgotten = forgotten.saturating_add(1);
                batch.tell();
            }
        }
        forgotten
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
        } else if batch.seeds.values().any(|kept| !present(&kept.device))
            || batch.keys.values().any(|kept| !present(&kept.device))
        {
            Some(Ended::Unplugged)
        } else {
            None
        }
    }

    /// The batch `peer` is a member of at `now` for `what` it asks: the
    /// newest one that serves it, running or used up for it, whose tool it
    /// provably descends from.
    pub fn member(
        &mut self,
        peer: Pinned<'_, T::Pinned>,
        what: Counted,
        now: Instant,
    ) -> Option<Membership> {
        for (id, batch) in self.by_id.iter_mut().rev() {
            if !batch.counts.numbers.serves(what) {
                continue;
            }
            let used_up = batch.used_up(what);
            if batch.ended.is_some() && batch.ended != Some(Ended::UsedUp) {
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
                        number: batch
                            .counts
                            .numbers
                            .of(what)
                            .unwrap_or_else(|| batch.counts.of(what)),
                        command: batch.command.words.clone(),
                    });
                }
                Ok(()) => {
                    return Some(Membership::Running(Member {
                        id: *id,
                        command: batch.command.words.clone(),
                        directory: batch.command.directory.clone(),
                        remaining: batch.deadline.saturating_duration_since(now),
                        allowed: batch
                            .counts
                            .numbers
                            .of(what)
                            .map(|number| number.saturating_sub(batch.counts.of(what))),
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
        if batch.used_up(Counted::Files) {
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
            batch.counted(Counted::Files);
        }
        Ok(Served::FileKey(file_key))
    }

    /// Signs `data` for a member of the batch `id` with what the batch keeps
    /// for the SSH key `key`, if it does, that covers what the request
    /// `needs`, and may still be used at `now`: the batch runs and the
    /// security key it came from is `present`. A derived key's seed signs
    /// here; for a native key's grant the caller asks the security key with
    /// `up=false`. Either is counted here, under the same lock.
    ///
    /// # Errors
    ///
    /// Returns an error if signing itself fails.
    pub fn sign(
        &mut self,
        id: BatchId,
        key: &KeyId,
        needs: Scope,
        data: &[u8],
        now: Instant,
        present: impl Fn(&DeviceIdentity) -> bool,
    ) -> Result<Signed> {
        let Some(batch) = self.by_id.get_mut(&id) else {
            return Ok(Signed::NotKept);
        };
        if batch.used_up(Counted::Signatures) {
            return Ok(Signed::UsedUp);
        }
        if let Some(reason) = Self::overdue(&self.processes, batch, now, &present) {
            batch.end(reason);
            return Ok(Signed::NotKept);
        }
        let Some(kept) = batch.keys.get(key).filter(|kept| kept.covers.covers(needs)) else {
            return Ok(Signed::NotKept);
        };
        let signed = match &kept.held {
            Held::Seed(seed) => Signed::Signature(
                seed.sign(data)
                    .context("signing with a batch's derived key")?,
            ),
            Held::Grant => Signed::Granted,
        };
        batch.counted(Counted::Signatures);
        Ok(signed)
    }

    /// Counts one of `what` that a member of the batch `id` got with a
    /// touch, before it is handed out: the first of an identity or a key,
    /// whose touch started the batch for it.
    ///
    /// # Errors
    ///
    /// Returns [`UsedUp`] if the batch reached its number for `what`
    /// meanwhile: it isn't to be handed out. A batch that is gone or ended
    /// otherwise doesn't count it, and the request was an ordinary one.
    pub fn count(&mut self, id: BatchId, what: Counted) -> Result<(), UsedUp> {
        let Some(batch) = self.by_id.get_mut(&id) else {
            return Ok(());
        };
        if batch.used_up(what) {
            return Err(UsedUp(what));
        }
        if batch.ended.is_none() {
            batch.counted(what);
        }
        Ok(())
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
        seed: &Seed,
        recipient: Recipient,
        device: DeviceIdentity,
        now: Instant,
    ) -> Result<bool> {
        let Some(batch) = self.by_id.get_mut(&id) else {
            return Ok(false);
        };
        if batch.ended.is_some() || batch.used_up(Counted::Files) {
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

    /// Keeps what lets the SSH key `key` sign `covers` without a touch for
    /// the batch `id`'s members: the seed a member's request just derived on
    /// `device`, or the grant its touch gave. Not if the batch is over at
    /// `now` or made its signatures. The signature that request made was
    /// counted before ([`Batches::count`]). Returns whether it is kept.
    ///
    /// # Errors
    ///
    /// Returns an error if there's no memory to keep a seed in.
    pub fn keep_key(
        &mut self,
        id: BatchId,
        key: KeyId,
        keeping: Keeping<'_>,
        covers: Scope,
        device: DeviceIdentity,
        now: Instant,
    ) -> Result<bool> {
        let Some(batch) = self.by_id.get_mut(&id) else {
            return Ok(false);
        };
        if batch.ended.is_some() || batch.used_up(Counted::Signatures) {
            return Ok(false);
        }
        if let Some(reason) = Self::overdue(&self.processes, batch, now, &|_| true) {
            batch.end(reason);
            return Ok(false);
        }
        let held = match keeping {
            Keeping::Seed(seed) => Held::Seed(
                seed.copy_in(strongest_backend())
                    .context("keeping a derived key's seed for a batch")?,
            ),
            Keeping::Grant => Held::Grant,
        };
        batch.keys.insert(
            key,
            KeptKey {
                held,
                covers,
                device,
            },
        );
        batch.tell();
        Ok(true)
    }

    /// Whether what the batch `id` granted may still be handed out at
    /// `now`: it runs, or did all it was started for with what was granted
    /// counted, and either way its time isn't up and its tool still runs.
    /// A batch that did all it was for ended before its time, and nothing
    /// else ends it then: its time and its tool are checked here.
    pub fn still_serves(&self, id: BatchId, now: Instant) -> bool {
        self.by_id.get(&id).is_some_and(|batch| {
            matches!(batch.ended, None | Some(Ended::UsedUp))
                && now < batch.deadline
                && self.processes.exists(&batch.tool)
        })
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

    /// Deadlines and usage after `sweep`, without command lines, PIDs or keys.
    pub fn activity(&self) -> impl Iterator<Item = (Instant, Counts)> + '_ {
        self.by_id
            .values()
            .filter(|batch| batch.ended.is_none())
            .map(|batch| (batch.deadline, batch.counts))
    }

    /// How many batches run.
    pub fn running(&self) -> usize {
        self.by_id
            .values()
            .filter(|batch| batch.ended.is_none())
            .count()
    }

    /// How many seeds are kept, an SSH key's grant counted as one.
    pub fn seeds(&self) -> usize {
        self.by_id
            .values()
            .map(|batch| batch.seeds.len().saturating_add(batch.keys.len()))
            .sum()
    }
}
