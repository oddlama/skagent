//! Unlocked derived keys as the signer keeps them: next to the PINs, so
//! that whatever evicts PINs ends them under the same lock. The rules are
//! in [`crate::unlocked`].

use std::time::Instant;

use anyhow::Result;

use super::{Caching, Signer, SigningTicket, still_plugged_in};
use crate::derived::{DerivedKey, Ed25519Seed};
use crate::device::DeviceIdentity;
use crate::pin_cache::KeyId;
use crate::touchless::Scope;
use crate::unlocked::{Ended, Needs, Signed, Unlocked};

impl Signer {
    /// Unlocks `key` with `seed`, which the request authorized by `ticket`
    /// just derived on `device`: the key signs what `covers` names without
    /// a touch from now on, for the key's own lifetime and idle time
    /// ([`Signer::policy_for_derived`]). Not if the user didn't see that
    /// the touch unlocks the key (`granted`), not for a key whose policy
    /// doesn't unlock, not after anything evicted PINs since the request
    /// was authorized, not while PINs can't be cached, and not if the
    /// security key was unplugged meanwhile. Returns the unlock, for
    /// whoever watches it.
    ///
    /// # Errors
    ///
    /// Returns an error if the request was revoked, or there's no memory to
    /// keep the seed in.
    pub async fn keep_unlocked(
        &self,
        key: &DerivedKey,
        (seed, device): (&Ed25519Seed, DeviceIdentity),
        (covers, granted): (Scope, bool),
        ticket: &SigningTicket,
    ) -> Result<Option<Unlocked>> {
        let policy = key.descriptor().policy;
        let mut state = self.state.lock().await;
        // No awaits from here on: nothing evicts between the checks and the
        // keeping.
        ticket.check()?;
        if !granted
            || !policy.unlocks()
            || state.caching != Caching::Available
            || !still_plugged_in(&device)
        {
            return Ok(None);
        }
        state.unlocks.hold(
            key.key_id(),
            seed,
            (device, policy.detached()),
            (self.policy_for_derived(key), covers),
            Instant::now(),
        )
    }

    /// Signs `data` with `key`'s held seed, without a touch, if the key is
    /// unlocked and its grant covers what the request `needs`
    /// ([`crate::unlocked::UnlockedKeys::sign`]).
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
        if state.caching != Caching::Available {
            return Ok(Signed::NotHeld);
        }
        state
            .unlocks
            .sign(&key.key_id(), needs, data, Instant::now(), still_plugged_in)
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

    /// How many keys are unlocked.
    pub async fn unlocked_keys(&self) -> usize {
        self.state.lock().await.unlocks.len()
    }
}
