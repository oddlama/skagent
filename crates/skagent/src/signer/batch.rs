//! Batches of decryptions as the signer keeps them: next to the PINs, so
//! that whatever evicts PINs ends them under the same lock. The rules are
//! in [`crate::batch`].

use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use skagent_age::{Identity, Recipient, Seed, Stanza};
use tokio::sync::watch;

use super::{Caching, Signer, SigningTicket, still_plugged_in};
use crate::ancestry::Pinned;
use crate::batch::{BatchId, Command, Ended, Membership, Notice, Opened, Progress, Served};
use crate::device::DeviceIdentity;
use crate::notify::{Answer, Notifier, Standing};
use crate::pin_cache::KeyId;

/// The key of the button that stops a batch.
const STOP: &str = "stop";

/// What became of the request whose seed a batch is to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchOutcome {
    /// It decrypted a file, which counts whether the seed is kept or not.
    /// Without that, nothing is kept: the touch opened nothing, and the
    /// popup says it failed.
    pub decrypted: bool,
    /// The user saw that its touch starts the batch before they touched.
    /// Without that, nothing is kept.
    pub granted: bool,
}

/// The least time between two updates of a batch's notification: a
/// command can decrypt hundreds of files a second.
const REFRESH: Duration = Duration::from_millis(500);

/// The notification of one batch: there while the batch decrypts without
/// a touch, counting, with a button to stop it. If the batch ends before
/// its command is done, it says why, and stays for a while.
struct Indicator {
    notifier: Option<Arc<Notifier>>,
    standing: Option<Standing>,
    command: String,
    deadline: Instant,
    /// What it shows.
    shows: Option<Progress>,
    /// Nothing more is shown for this batch: the user closed the
    /// notification, or there is no way to show one.
    gone: bool,
    /// When the count may be shown again.
    refresh_at: tokio::time::Instant,
}

impl Indicator {
    fn new(notifier: Option<Arc<Notifier>>, command: String, deadline: Instant) -> Self {
        Self {
            gone: notifier.is_none(),
            notifier,
            standing: None,
            command,
            deadline,
            shows: None,
            refresh_at: tokio::time::Instant::now(),
        }
    }

    /// Whether `now` is something to show that isn't shown.
    fn outdated(&self, now: Progress) -> bool {
        // A batch that keeps nothing yet has nothing to say, and one that
        // ended without ever keeping anything neither.
        let worth = match now.ended {
            Some(_) => self.shows.is_some(),
            None => now.keeps,
        };
        !self.gone && worth && self.shows != Some(now)
    }

    /// Whether `now` waits to be shown until [`Indicator::refresh_at`].
    fn held_back(&self, now: Progress) -> bool {
        self.outdated(now) && now.ended.is_none() && tokio::time::Instant::now() < self.refresh_at
    }

    /// Shows `now`, unless that is shown, not worth showing, or the count
    /// was updated a moment ago.
    async fn update(&mut self, now: Progress) {
        if !self.outdated(now) || self.held_back(now) {
            return;
        }
        if self.standing.is_none()
            && let Some(notifier) = &self.notifier
        {
            self.standing = notifier.standing(&[(STOP, "Stop")]).await;
        }
        let Some(standing) = &mut self.standing else {
            self.gone = true;
            return;
        };
        let notice = match now.ended {
            Some(reason) => Notice::ended(&self.command, (now.files, now.allowed), reason),
            None => Notice::running(
                &self.command,
                (now.files, now.allowed),
                self.deadline.saturating_duration_since(Instant::now()),
            ),
        };
        if standing
            .show(&notice.summary, &notice.body, now.ended.is_none())
            .await
        {
            self.shows = Some(now);
            self.refresh_at = tokio::time::Instant::now()
                .checked_add(REFRESH)
                .unwrap_or(self.refresh_at);
        } else {
            self.gone = true;
        }
    }

    /// Waits for what the user does with the notification. Doesn't return
    /// while there is none.
    async fn answer(&mut self) -> Answer {
        // Also after it is gone: some services say that a notification is
        // closed before they say which of its buttons was pressed.
        let Some(standing) = &mut self.standing else {
            return std::future::pending().await;
        };
        let answer = standing.answer().await;
        // Whoever pressed a button gets to see what came of it.
        self.gone = answer == Answer::Gone;
        answer
    }

    /// The batch is closed: its command is done. A running batch's
    /// notification goes with it; what says why a batch ended stays for
    /// its while.
    async fn close(self) {
        if let Some(standing) = self.standing
            && self.shows.is_some_and(|shown| shown.ended.is_none())
            && !self.gone
        {
            standing.close().await;
        }
    }
}

impl Signer {
    /// The same signer, with batches of decryptions lasting `lifetime` at
    /// most (`--batch-lifetime`). Zero: no batches.
    #[must_use]
    pub fn with_batch_lifetime(mut self, lifetime: Duration) -> Self {
        self.state.get_mut().batches.set_limit(lifetime);
        self
    }

    /// Opens a batch for the process `tool` (its pid and a pidfd of it), to
    /// last `asked` (zero: as long as allowed) and decrypt `allowed` files
    /// at most if given.
    ///
    /// # Errors
    ///
    /// Returns an error if there are no batches, too many, the tool is gone
    /// or `allowed` is zero.
    pub async fn open_batch(
        &self,
        tool: (u32, OwnedFd),
        command: impl Into<Command>,
        (asked, allowed): (Duration, Option<u64>),
    ) -> Result<Opened> {
        let mut state = self.state.lock().await;
        state
            .batches
            .open(tool, command, (asked, allowed), Instant::now())
    }

    /// Forgets the batch `id`, whose tool closed its connection. Returns
    /// how many files were decrypted for it and why it was over before, if
    /// it was.
    pub async fn close_batch(&self, id: BatchId) -> Option<(u64, Option<Ended>)> {
        self.state.lock().await.batches.close(id)
    }

    /// Ends the batch `id` for `reason`, wiping its seeds. Returns whether
    /// it was running.
    pub async fn end_batch(&self, id: BatchId, reason: Ended) -> bool {
        self.state.lock().await.batches.end(id, reason)
    }

    /// The batch the process `pid`, pinned by `peer`, is a member of. A
    /// running one not while PINs can't be cached: what a batch keeps is
    /// worth more than a PIN, and is kept under the same conditions. One
    /// that decrypted its files refuses its members whatever is cached.
    pub async fn batch_of(&self, pid: u32, peer: &OwnedFd) -> Option<Membership> {
        let mut state = self.state.lock().await;
        if state.batches.is_empty() {
            return None;
        }
        let caching = state.caching;
        match state
            .batches
            .member(Pinned { pid, pin: peer }, Instant::now())?
        {
            Membership::Running(_) if caching != Caching::Available => {
                tracing::info!(
                    "not using a batch: lock and sleep events aren't watched, so nothing is kept"
                );
                None
            }
            membership => Some(membership),
        }
    }

    /// Unwraps the file key of `stanzas` with the seed the batch `id` keeps
    /// for the credential `key`, see [`crate::batch::Batches::unwrap`].
    ///
    /// # Errors
    ///
    /// Returns an error if unwrapping itself fails.
    pub async fn unwrap_in_batch(
        &self,
        id: BatchId,
        key: &KeyId,
        named: &Identity,
        stanzas: &[Stanza],
    ) -> Result<Served> {
        let mut state = self.state.lock().await;
        state
            .batches
            .unwrap(id, key, named, stanzas, Instant::now(), still_plugged_in)
    }

    /// Keeps `seed`, which the request authorized by `ticket` just derived
    /// on `device`, for the batch `id`. Not if the user didn't see that the
    /// touch starts the batch, not after anything evicted PINs since the
    /// request was authorized, not while PINs can't be cached, and not if
    /// the security key was unplugged meanwhile. A file the request
    /// decrypted is counted first, kept or not. Returns whether the seed is
    /// kept.
    ///
    /// # Errors
    ///
    /// Returns an error if the request was revoked, there's no memory to
    /// keep the seed in, or the batch decrypted the files it was started for
    /// meanwhile ([`crate::batch::UsedUp`]): the file key isn't to be handed
    /// out then.
    pub async fn keep_seed(
        &self,
        id: BatchId,
        key: KeyId,
        (seed, recipient): (&Seed, Recipient),
        device: DeviceIdentity,
        ticket: &SigningTicket,
        outcome: BatchOutcome,
    ) -> Result<bool> {
        let mut state = self.state.lock().await;
        // No awaits from here on: nothing evicts between the checks and the
        // keeping.
        ticket.check()?;
        // Counted before it is handed out, and refused past the last one.
        if outcome.decrypted {
            state.batches.count(id).map_err(anyhow::Error::new)?;
        }
        if !outcome.decrypted
            || !outcome.granted
            || state.caching != Caching::Available
            || !still_plugged_in(&device)
        {
            return Ok(false);
        }
        state
            .batches
            .keep(id, key, (seed, recipient), device, Instant::now())
    }

    /// How many seeds batches keep.
    pub async fn kept_seeds(&self) -> usize {
        self.state.lock().await.batches.seeds()
    }

    /// How many batches run.
    pub async fn running_batches(&self) -> usize {
        self.state.lock().await.batches.running()
    }

    /// The same signer, showing running batches in notifications of
    /// `notifier`.
    #[must_use]
    pub fn with_batch_notifier(mut self, notifier: Arc<Notifier>) -> Self {
        self.batch_notifier = Some(notifier);
        self
    }

    /// Follows the batch `opened` until its tool closes it: ends it when its
    /// time is up or the user stops it in its notification, shows how many
    /// files it decrypted, and logs how it ended.
    pub async fn watch_batch(&self, opened: Opened) {
        let Opened {
            id,
            deadline,
            progress,
            command,
            ..
        } = opened;
        // Side by side: the time limit doesn't wait for a notification
        // service that is slow to answer.
        tokio::join!(
            self.limit_batch(id, deadline, progress.clone()),
            self.show_batch(id, deadline, command, progress),
        );
    }

    /// Ends the batch `id` at `deadline`, unless its tool closes it before.
    async fn limit_batch(
        &self,
        id: BatchId,
        deadline: Instant,
        mut progress: watch::Receiver<Progress>,
    ) {
        let closed = async { while progress.changed().await.is_ok() {} };
        tokio::select! {
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                self.end_batch(id, Ended::TimeUp).await;
            }
            () = closed => {}
        }
    }

    /// Logs how the batch `id` ends and keeps its notification, until its
    /// tool closes it.
    async fn show_batch(
        &self,
        id: BatchId,
        deadline: Instant,
        command: String,
        mut progress: watch::Receiver<Progress>,
    ) {
        let mut indicator = Indicator::new(self.batch_notifier.clone(), command.clone(), deadline);
        let mut running = true;
        loop {
            let now = *progress.borrow_and_update();
            if let Some(reason) = now.ended
                && running
            {
                running = false;
                tracing::info!(
                    batch = %id,
                    %command,
                    files = now.files,
                    %reason,
                    "the batch ended; its command's further decryptions take a touch each"
                );
            }
            indicator.update(now).await;
            let (held_back, refresh_at) = (indicator.held_back(now), indicator.refresh_at);
            tokio::select! {
                changed = progress.changed() => {
                    if changed.is_err() {
                        // Closed: the tool is gone.
                        indicator.close().await;
                        return;
                    }
                }
                answer = indicator.answer() => match answer {
                    Answer::Action(key) if key == STOP => {
                        self.end_batch(id, Ended::Stopped).await;
                    }
                    // Not a button of this notification's. The press was
                    // the end of it all the same: it is shown again.
                    Answer::Action(_) => indicator.shows = None,
                    Answer::Gone => {}
                },
                () = tokio::time::sleep_until(refresh_at), if held_back => {}
            }
        }
    }
}
