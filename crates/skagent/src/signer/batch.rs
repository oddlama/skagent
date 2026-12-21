//! Batches of decryptions as the signer keeps them: next to the PINs, so
//! that whatever evicts PINs ends them under the same lock. The rules are
//! in [`skagent_core::batch`].

use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use skagent_age::{Identity, Recipient, Seed, Stanza};
use tokio::sync::{OwnedMutexGuard, watch};

use super::indicator::{Indicator, STOP, Showing, Words};
use super::{Caching, Signer, SigningTicket, still_plugged_in};
use crate::notify::{Answer, Notifier};
use skagent_core::ancestry::Pinned;
use skagent_core::batch::{
    BatchId, Command, Counted, Counts, Ended, Keeping, Member, Membership, Notice, Numbers, Opened,
    Progress, Served, Signed, UsedUp,
};
use skagent_core::device::DeviceIdentity;
use skagent_core::display::{self, MAX_COMMAND_CHARS};
use skagent_core::pin_cache::{CachePolicy, CredentialKey, KeyId};
use skagent_core::touchless::Scope;

/// A seed for a batch of decryptions to keep: the batch and the identity it
/// is kept for, the seed and the recipient it gives, and the plug-in of the
/// security key it was derived on.
#[derive(Debug)]
pub struct SeedForBatch<'a> {
    /// The batch.
    pub batch: BatchId,
    /// The identity's key.
    pub key: KeyId,
    /// The identity's seed; the batch keeps a copy of it.
    pub seed: &'a Seed,
    /// The recipient the seed gives.
    pub recipient: Recipient,
    /// The plug-in it was derived on.
    pub device: DeviceIdentity,
}

/// What a batch is to keep so that an SSH key signs for its members: the
/// batch and the key, a derived key's seed or an sk key's grant and what it
/// covers, the plug-in of the security key it came from, and the
/// credential and cache policy whose PIN it lives with.
pub(crate) struct KeptForBatch<'a> {
    pub(crate) batch: BatchId,
    pub(crate) key: KeyId,
    pub(crate) keeping: Keeping<'a>,
    pub(crate) covers: Scope,
    pub(crate) device: DeviceIdentity,
    pub(crate) credential: &'a CredentialKey,
    pub(crate) policy: CachePolicy,
}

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

impl Showing for Progress {
    fn over(&self) -> bool {
        self.ended.is_some()
    }

    fn worth(&self, shown: bool) -> bool {
        // A batch that keeps nothing yet has nothing to say, and one that
        // ended without ever keeping anything neither.
        match self.ended {
            Some(_) => shown,
            None => self.keeps,
        }
    }
}

/// A batch made the signatures it was started for: the request is refused,
/// and the popup says so with the batch's number and command.
#[derive(Debug)]
pub(crate) struct Spent {
    /// How many it was started for.
    pub number: u64,
    /// Its command, as shown.
    pub command: String,
    /// What it was.
    pub used_up: UsedUp,
}

impl Spent {
    /// What `member`'s batch was started for, now used up.
    pub fn of(member: &Member) -> Self {
        Self {
            number: member.allowed.unwrap_or_default(),
            command: member.command.clone(),
            used_up: UsedUp(Counted::Signatures),
        }
    }

    /// As the popup's failure says it.
    pub fn shown(&self) -> skagent_popup::UsedUp {
        skagent_popup::UsedUp {
            of: match self.used_up.0 {
                Counted::Signatures => skagent_popup::Counted::Signatures,
                Counted::Files => skagent_popup::Counted::Files,
            },
            count: self.number,
            command: skagent_popup::CommandLine {
                wrappers: Vec::new(),
                words: self.command.split_whitespace().map(str::to_owned).collect(),
            },
        }
    }
}

impl std::fmt::Display for Spent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.used_up.fmt(formatter)
    }
}

impl std::error::Error for Spent {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.used_up)
    }
}

/// What the first signature of a batch's member with a key asks the user
/// for besides itself: the key signs what `covers` names for the batch's
/// command from then on without a touch, for a limited time.
#[derive(Debug, Clone)]
pub(crate) struct SshOffer {
    command: String,
    /// How long the batch still lasts at most.
    seconds: u64,
    /// How many signatures it makes at most, if it was started with a
    /// number.
    signatures: Option<u64>,
    /// What the batch's grant covers.
    covers: Scope,
}

impl SshOffer {
    /// What `member`'s batch offers for a key whose grant covers `covers`.
    pub fn of(member: &Member, covers: Scope) -> Self {
        Self {
            command: member.command.clone(),
            // Never less than what is granted.
            seconds: member
                .remaining
                .as_secs()
                .saturating_add(u64::from(member.remaining.subsec_nanos() > 0)),
            signatures: member.allowed,
            covers,
        }
    }

    /// What the batch grants, as the popup's card says it.
    pub fn shown(&self) -> skagent_popup::Grant {
        skagent_popup::Grant {
            what: skagent_popup::Granted::Batch {
                of: skagent_popup::Batched::Signatures {
                    scope: skagent_popup::Scope {
                        logins: self.covers.logins,
                        signatures: self.covers.data,
                        forwarded: self.covers.forwarded,
                    },
                },
                at_most: self.signatures,
                command: skagent_popup::CommandLine {
                    wrappers: Vec::new(),
                    words: self.command.split_whitespace().map(str::to_owned).collect(),
                },
            },
            lasts_ms: self.seconds.saturating_mul(1000),
        }
    }

    /// What a prompt says after the request's own purpose: ", and then sign
    /// the logins \"make deploy\" asks for without a touch, for up to 10
    /// minutes (a batch)".
    pub fn grants(&self) -> String {
        let how_many = match self.signatures {
            Some(1) => "up to 1 of the".to_owned(),
            Some(number) => format!("up to {number} of the"),
            None => "the".to_owned(),
        };
        format!(
            ", and then sign {how_many} {} \"{}\" asks for without a touch, for up to {} (a \
             batch)",
            self.covers,
            display::shown(&self.command, MAX_COMMAND_CHARS),
            display::about(self.seconds)
        )
    }
}

/// What the notification of the batch for `command`, which runs until
/// `deadline`, says of `now`.
fn batch_words(command: &str, deadline: Instant, now: Progress) -> Words {
    let notice = match now.ended {
        Some(reason) => Notice::ended(command, now.counts, reason),
        None => Notice::running(
            command,
            now.counts,
            deadline.saturating_duration_since(Instant::now()),
        ),
    };
    Words {
        summary: notice.summary,
        body: notice.body,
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
    /// last `asked` (zero: as long as allowed) and serve `numbers` at most
    /// if given.
    ///
    /// # Errors
    ///
    /// Returns an error if there are no batches, too many, the tool is gone
    /// or a number is zero.
    pub async fn open_batch(
        &self,
        tool: (u32, OwnedFd),
        command: impl Into<Command>,
        asked: Duration,
        numbers: Numbers,
    ) -> Result<Opened> {
        let mut state = self.state.lock().await;
        state
            .batches
            .open(tool, command, asked, numbers, Instant::now())
    }

    /// Forgets the batch `id`, whose tool closed its connection. Returns
    /// what it did and why it was over before, if it was.
    pub async fn close_batch(&self, id: BatchId) -> Option<(Counts, Option<Ended>)> {
        self.state.lock().await.batches.close(id)
    }

    /// Ends the batch `id` for `reason`, wiping its seeds. Returns whether
    /// it was running.
    pub async fn end_batch(&self, id: BatchId, reason: Ended) -> bool {
        self.state.lock().await.batches.end(id, reason)
    }

    /// The batch the process `pid`, pinned by `peer`, is a member of for
    /// `what` it asks. A running one not while PINs can't be cached, nor
    /// for decryptions whose PIN policy keeps none: what a batch keeps is
    /// worth more than a PIN, and is kept under the same conditions. One
    /// that did what it was started for refuses its members whatever is
    /// cached.
    pub async fn batch_of(&self, pid: u32, peer: &OwnedFd, what: Counted) -> Option<Membership> {
        let mut state = self.state.lock().await;
        if state.batches.is_empty() {
            return None;
        }
        let caching = state.caching;
        let kept = what != Counted::Files || self.age_policy().caches();
        match state
            .batches
            .member(Pinned { pid, pin: peer }, what, Instant::now())?
        {
            Membership::Running(_) if caching != Caching::Available => {
                tracing::info!(
                    "not using a batch: lock and sleep events aren't watched, so nothing is kept"
                );
                None
            }
            Membership::Running(_) if !kept => {
                tracing::info!(
                    "not using a batch: the PIN policy for age identities keeps no PIN, so \
                     nothing is kept"
                );
                None
            }
            membership => Some(membership),
        }
    }

    /// Unwraps the file key of `stanzas` with the seed the batch `id` keeps
    /// for the credential `key`, see [`skagent_core::batch::Batches::unwrap`].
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
    /// meanwhile ([`skagent_core::batch::UsedUp`]): the file key isn't to be handed
    /// out then.
    pub async fn keep_seed(
        &self,
        kept: SeedForBatch<'_>,
        ticket: &SigningTicket,
        outcome: BatchOutcome,
    ) -> Result<bool> {
        let SeedForBatch {
            batch: id,
            key,
            seed,
            recipient,
            device,
        } = kept;
        let mut state = self.state.lock().await;
        // No awaits from here on: nothing evicts between the checks and the
        // keeping.
        ticket.check()?;
        // Counted before it is handed out, and refused past the last one.
        if outcome.decrypted {
            state
                .batches
                .count(id, Counted::Files)
                .map_err(anyhow::Error::new)?;
        }
        if !outcome.decrypted
            || !outcome.granted
            || state.caching != Caching::Available
            || !self.age_policy().caches()
            || !still_plugged_in(&device)
        {
            return Ok(false);
        }
        state
            .batches
            .keep(id, key, seed, recipient, device, Instant::now())
    }

    /// The running batch the client `peer` (its pid, and a pidfd of it)
    /// belongs to for its signatures with a key of `credential`, whose PIN
    /// is cached under `policy`, if any: never for a client the kernel
    /// couldn't pin, and never where that PIN couldn't be cached: what the
    /// batch would keep is kept under the same conditions.
    ///
    /// # Errors
    ///
    /// Returns [`UsedUp`] if that batch made the signatures it was started
    /// for: the request is refused.
    pub(crate) async fn signing_batch(
        &self,
        peer: Option<(u32, &OwnedFd)>,
        credential: &CredentialKey,
        policy: CachePolicy,
    ) -> Result<Option<Member>> {
        let Some((pid, pidfd)) = peer else {
            return Ok(None);
        };
        match self.batch_of(pid, pidfd, Counted::Signatures).await {
            None => Ok(None),
            Some(Membership::Running(member)) => {
                if self.state.lock().await.keeps(credential, policy) {
                    Ok(Some(member))
                } else {
                    tracing::info!(
                        batch = %member.id,
                        "not using the batch: the key's PIN policy keeps no PIN, so nothing is \
                         kept; every signature takes a touch"
                    );
                    Ok(None)
                }
            }
            Some(Membership::UsedUp {
                id,
                number,
                command,
            }) => {
                tracing::warn!(
                    batch = %id,
                    signatures = number,
                    "refused to sign: the batch made the signatures it was started for"
                );
                Err(anyhow::Error::new(Spent {
                    number,
                    command,
                    used_up: UsedUp(Counted::Signatures),
                }))
            }
        }
    }

    /// Waits for `member`'s turn to start the batch for a key: another
    /// member may be at the security key for it right now.
    ///
    /// # Errors
    ///
    /// Returns an error if the request is revoked meanwhile.
    pub(crate) async fn batch_turn(
        member: &Member,
        ticket: &SigningTicket,
    ) -> Result<OwnedMutexGuard<()>> {
        tokio::select! {
            biased;
            () = ticket.revoked() => bail!("the request was cancelled by PIN eviction or key removal while another member started the batch"),
            turn = std::sync::Arc::clone(&member.turn).lock_owned() => Ok(turn),
        }
    }

    /// What the batch `id` does with a signature of `key` that `needs` a
    /// grant to cover it, see [`skagent_core::batch::Batches::sign`].
    ///
    /// # Errors
    ///
    /// Returns an error if signing with a kept seed fails.
    pub(crate) async fn sign_in_batch(
        &self,
        id: BatchId,
        key: &KeyId,
        needs: Scope,
        data: &[u8],
    ) -> Result<Signed> {
        let mut state = self.state.lock().await;
        state
            .batches
            .sign(id, key, needs, data, Instant::now(), still_plugged_in)
    }

    /// After the security key signed what the batch `id` granted without a
    /// touch: whether the signature may be handed out. Not once the batch
    /// ended (stopped, an unplug), its time is up or its tool gone (also
    /// for one that did all it was started for), and not once the request
    /// was revoked.
    ///
    /// # Errors
    ///
    /// Returns an error naming why it may not.
    pub(crate) async fn batch_still_serves(
        &self,
        id: BatchId,
        ticket: &SigningTicket,
    ) -> Result<()> {
        let state = self.state.lock().await;
        ticket.check()?;
        ensure!(
            state.batches.still_serves(id, Instant::now()),
            "the batch ended while the security key signed: the signature isn't handed out"
        );
        Ok(())
    }

    /// After the first signature of a batch's member with `key`, which the
    /// request authorized by `ticket` made on `device`: counts it, and keeps
    /// what lets the key sign `covers` without a touch for the batch
    /// `id`, if the user saw that the touch starts the batch for the key
    /// (`granted`). Not after anything evicted PINs since the request was
    /// authorized, not where the PIN of the key's credential couldn't be
    /// cached under `kept_under` (PINs aren't cached at all, or its policy
    /// keeps none), and not if the security key was unplugged meanwhile.
    /// Returns whether it is kept.
    ///
    /// # Errors
    ///
    /// Returns an error if the request was revoked, there's no memory to
    /// keep a seed in, or the batch made the signatures it was started for
    /// meanwhile ([`UsedUp`]): the signature isn't to be handed out then.
    pub(crate) async fn keep_for_batch(
        &self,
        kept: KeptForBatch<'_>,
        ticket: &SigningTicket,
        granted: bool,
    ) -> Result<bool> {
        let KeptForBatch {
            batch: id,
            key,
            keeping,
            covers,
            device,
            credential,
            policy,
        } = kept;
        let mut state = self.state.lock().await;
        // No awaits from here on: nothing evicts between the checks and the
        // keeping.
        ticket.check()?;
        if !granted {
            return Ok(false);
        }
        // Counted before it is handed out, and refused past the last one.
        state
            .batches
            .count(id, Counted::Signatures)
            .map_err(anyhow::Error::new)?;
        if !state.keeps(credential, policy) || !still_plugged_in(&device) {
            return Ok(false);
        }
        state
            .batches
            .keep_key(id, key, keeping, covers, device, Instant::now())
            .context("keeping what lets a key sign for a batch")
    }

    /// How many seeds batches keep.
    pub async fn kept_seeds(&self) -> usize {
        self.state.lock().await.batches.seeds()
    }

    /// How many batches run.
    pub async fn running_batches(&self) -> usize {
        self.state.lock().await.batches.running()
    }

    /// The same signer, showing running batches and unlocked keys in
    /// standing notifications of `notifier`.
    #[must_use]
    pub fn with_standing_notifier(mut self, notifier: Arc<Notifier>) -> Self {
        self.standing_notifier = Some(notifier);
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
        let mut indicator = Indicator::new(self.standing_notifier.clone());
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
                    files = now.counts.files,
                    signatures = now.counts.signatures,
                    %reason,
                    further = if reason == Ended::UsedUp { "refused" } else { "touch required" },
                    "the batch ended"
                );
            }
            indicator
                .update(now, |now| batch_words(&command, deadline, now))
                .await;
            let (held_back, refresh_at) = (indicator.held_back(now), indicator.refresh_at());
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
                    // Not a button of this notification's.
                    Answer::Action(_) => indicator.shown_again(),
                    Answer::Gone => {}
                },
                () = tokio::time::sleep_until(refresh_at), if held_back => {}
            }
        }
    }
}
