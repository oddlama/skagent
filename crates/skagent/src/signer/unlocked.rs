//! Unlocked derived keys as the signer keeps them: next to the PINs, so
//! that whatever evicts PINs ends them under the same lock. The rules are
//! in [`skagent_core::unlocked`].

use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::sync::watch;

use super::indicator::{Indicator, STOP, Showing, Words};
use super::{Caching, Signer, SigningTicket, State, still_plugged_in};
use crate::derived::store::DerivedKey;
use crate::destination::Reach;
use crate::notify::Answer;
use skagent_core::device::DeviceIdentity;
use skagent_core::display::{self, MAX_COMMENT_CHARS};
use skagent_core::pin_cache::KeyId;
use skagent_core::seed::DerivedSeed;
use skagent_core::touchless::Scope;
use skagent_core::unlocked::{Ended, Needs, Notice, Progress, Signed, Unlocked, Unlocking};

impl Showing for Progress {
    fn over(&self) -> bool {
        self.ended.is_some()
    }

    fn worth(&self, shown: bool) -> bool {
        // While it runs, always: nothing else reminds of a key that signs
        // without a touch. Its end, if its running was shown.
        self.ended.is_none() || shown
    }
}

/// What the notification of the key `name` says of `now`.
fn unlock_words(name: &str, detached: bool, now: Progress) -> Words {
    let notice = match now.ended {
        Some(reason) => Notice::ended(name, now, reason),
        None => Notice::running(name, now, detached, Instant::now()),
    };
    Words {
        summary: notice.summary,
        body: notice.body,
    }
}

impl Signer {
    /// Unlocks `key` with `seed`, which the request authorized by `ticket`
    /// just derived on `device`: the key signs what `covers` names without
    /// a touch from now on, for the key's own lifetime and idle time
    /// ([`Signer::policy_for_derived`]). Not if the user didn't see that
    /// the touch unlocks the key (`granted`), not for a key whose policy
    /// doesn't unlock, not after anything evicted PINs since the request
    /// was authorized, not where its credential's PIN couldn't be cached
    /// (PINs aren't cached at all, or the strictest policy of the keys on
    /// it keeps none, as for a batch), and not if the security key was
    /// unplugged meanwhile. Returns the unlock, for whoever watches it.
    ///
    /// # Errors
    ///
    /// Returns an error if the request was revoked, or there's no memory to
    /// keep the seed in.
    pub async fn keep_unlocked(
        &self,
        key: &DerivedKey,
        seed: &DerivedSeed,
        device: DeviceIdentity,
        covers: Scope,
        granted: bool,
        ticket: &SigningTicket,
    ) -> Result<Option<Unlocked>> {
        let policy = key.descriptor().policy;
        let own = self.policy_for_derived(key);
        let mut state = self.state.lock().await;
        // No awaits from here on: nothing evicts between the checks and the
        // keeping.
        ticket.check()?;
        // Only where its credential's PIN would be kept (`State::keeps`, as
        // for a batch); for as long as its own policy says.
        if !granted
            || !policy.unlocks()
            || !state.keeps(&key.key(), own)
            || !still_plugged_in(&device)
        {
            return Ok(None);
        }
        state.unlocks.hold(
            key.key_id(),
            Unlocking {
                seed,
                device,
                detached: policy.detached(),
                policy: own,
                covers,
            },
            Instant::now(),
        )
    }

    /// Signs `data` with `key`'s held seed, without a touch, if the key is
    /// unlocked and its grant covers what the request `needs`
    /// ([`skagent_core::unlocked::UnlockedKeys::sign`]).
    ///
    /// # Errors
    ///
    /// Returns an error if signing itself fails.
    pub async fn sign_unlocked(
        &self,
        key: &DerivedKey,
        needs: Needs,
        data: &[u8],
    ) -> Result<Signed> {
        let mut state = self.state.lock().await;
        if !self.still_kept(&mut state, key) {
            return Ok(Signed::NotHeld);
        }
        state
            .unlocks
            .sign(&key.key_id(), needs, data, Instant::now(), still_plugged_in)
    }

    /// Whether `key`'s unlock may still sign: PINs are cached, and its
    /// credential's PIN could be, under the strictest rule of its keys now.
    /// An unlock that may not any more ends here, whatever let it stay.
    fn still_kept(&self, state: &mut State, key: &DerivedKey) -> bool {
        if state.caching != Caching::Available {
            return false;
        }
        if state.keeps(&key.key(), self.policy_for_derived(key)) {
            return true;
        }
        if state.unlocks.end(&key.key_id(), Ended::NotKept) {
            tracing::info!(
                key = %self.describe_derived(key),
                "ended the unlock: a key on its credential keeps no PIN"
            );
        }
        false
    }

    /// Signs `data` with `key`'s held seed for a request a confirming touch
    /// vouched for, if the key is still unlocked
    /// ([`skagent_core::unlocked::UnlockedKeys::sign_confirmed`]). The request
    /// `ticket` authorized must still stand.
    ///
    /// # Errors
    ///
    /// Returns an error if the request was revoked, or signing itself
    /// fails.
    pub(crate) async fn sign_confirmed(
        &self,
        key: &DerivedKey,
        data: &[u8],
        ticket: &SigningTicket,
    ) -> Result<Signed> {
        let mut state = self.state.lock().await;
        ticket.check()?;
        if !self.still_kept(&mut state, key) {
            return Ok(Signed::NotHeld);
        }
        state
            .unlocks
            .sign_confirmed(&key.key_id(), data, Instant::now(), still_plugged_in)
    }

    /// Ends `key`'s unlock for `reason`, wiping its seed. Returns whether it
    /// was unlocked.
    pub async fn end_unlock(&self, key: &KeyId, reason: Ended) -> bool {
        self.state.lock().await.unlocks.end(key, reason)
    }

    /// When `key`'s unlock ends at the latest, unless it is used, if `key`
    /// is unlocked and may sign now.
    pub async fn unlock_ends(&self, key: &KeyId) -> Option<Instant> {
        let state = self.state.lock().await;
        state
            .unlocks
            .is_held(key, Instant::now(), still_plugged_in)
            .then(|| state.unlocks.ends_at(key))
            .flatten()
    }

    /// Whether `key` is unlocked and may sign now.
    pub async fn is_unlocked(&self, key: &KeyId) -> bool {
        self.state
            .lock()
            .await
            .unlocks
            .is_held(key, Instant::now(), still_plugged_in)
    }

    /// Which of `keys` are unlocked and would sign a login now for a
    /// connection that `reach`es this far: from this machine, or through a
    /// forwarded agent where the unlock covers that. None for a connection
    /// nobody vouches for, which an unlock never serves.
    pub async fn unlocked_among(
        &self,
        keys: &[DerivedKey],
        reach: Reach,
    ) -> std::collections::HashSet<KeyId> {
        if reach == Reach::Unverified {
            return std::collections::HashSet::new();
        }
        let needs = Scope {
            logins: true,
            data: false,
            forwarded: reach == Reach::Forwarded,
        };
        let state = self.state.lock().await;
        let now = Instant::now();
        keys.iter()
            .map(DerivedKey::key_id)
            .filter(|id| state.unlocks.serves(id, needs, now, still_plugged_in))
            .collect()
    }

    /// How many keys are unlocked.
    pub async fn unlocked_keys(&self) -> usize {
        self.state.lock().await.unlocks.len()
    }

    /// Follows the unlock `unlocked` of `key` until it ends: ends it when
    /// its time or idle time is up (at that moment, not at the next sweep)
    /// and when the user stops it in its notification, shows what it signed
    /// there, and logs how it ended.
    pub async fn watch_unlock(&self, unlocked: Unlocked, key: DerivedKey) {
        let Unlocked {
            key: id,
            detached,
            progress,
        } = unlocked;
        let name = display::plain(&self.derived_name(&key), MAX_COMMENT_CHARS);
        // Side by side: the time limit doesn't wait for a notification
        // service that is slow to answer.
        tokio::join!(
            self.limit_unlock(progress.clone()),
            self.show_unlock(&id, &name, detached, progress),
        );
    }

    /// Ends the unlock `progress` tells of when its time or idle time is up.
    async fn limit_unlock(&self, mut progress: watch::Receiver<Progress>) {
        loop {
            let now = *progress.borrow_and_update();
            let (None, Some(ends_at)) = (now.ended, now.ends_at) else {
                return;
            };
            tokio::select! {
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(ends_at)) => {
                    let ended = self
                        .state
                        .lock()
                        .await
                        .unlocks
                        .sweep(Instant::now(), still_plugged_in);
                    if ended.is_empty() {
                        // Not quite up by the other clock: soon.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
                changed = progress.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// Shows the unlock `progress` tells of in a standing notification
    /// until it ends, stops it when the user says so, and logs its end.
    async fn show_unlock(
        &self,
        id: &KeyId,
        name: &str,
        detached: bool,
        mut progress: watch::Receiver<Progress>,
    ) {
        let mut indicator = Indicator::new(self.standing_notifier.clone());
        loop {
            let now = *progress.borrow_and_update();
            indicator
                .update(now, |now| unlock_words(name, detached, now))
                .await;
            if let Some(reason) = now.ended {
                tracing::info!(
                    key = name,
                    logins = now.logins,
                    data = now.data,
                    %reason,
                    "the unlock ended; the key's next signature takes a touch"
                );
                indicator.close().await;
                return;
            }
            let (held_back, refresh_at) = (indicator.held_back(now), indicator.refresh_at());
            tokio::select! {
                changed = progress.changed() => {
                    if changed.is_err() {
                        // Gone without a word: the agent ends.
                        indicator.close().await;
                        return;
                    }
                }
                answer = indicator.answer() => match answer {
                    Answer::Action(key) if key == STOP => {
                        self.end_unlock(id, Ended::Stopped).await;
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
