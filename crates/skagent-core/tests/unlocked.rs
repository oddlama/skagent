//! Unlocked derived keys, as a state machine over explicit time: what an
//! unlock signs, every way it ends, and that each key's is its own.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use signature::Verifier as _;
use skagent_core::device::DeviceIdentity;
use skagent_core::pin_cache::{CachePolicy, CredentialKey, KeyId};
use skagent_core::seed::{DerivedSeed, KeyType};
use skagent_core::touchless::Scope;
use skagent_core::unlocked::{Ended, Notice, Progress, Signed, Unlocked, UnlockedKeys, Unlocking};
use skagent_secret::SecretBuffer;

const LOGIN: Scope = Scope {
    logins: true,
    data: false,
    forwarded: false,
};

const DATA: Scope = Scope {
    logins: false,
    data: true,
    forwarded: false,
};

const FORWARDED_LOGIN: Scope = Scope {
    logins: true,
    data: false,
    forwarded: true,
};

fn device() -> DeviceIdentity {
    DeviceIdentity::new("/dev/hidraw3", 0xf302, 1234, (1_700_000_000, 5))
}

fn credential() -> CredentialKey {
    CredentialKey::new("skagent:ssh", &[9; 32])
}

/// One of the keys derived from [`credential`].
fn key(byte: u8) -> KeyId {
    KeyId::derived(credential(), [byte; 32])
}

fn seed(byte: u8) -> Result<DerivedSeed> {
    DerivedSeed::from_device_output(KeyType::Ed25519, &SecretBuffer::from_slice(&[byte; 32])?)
}

fn at(start: Instant, seconds: u64) -> Result<Instant> {
    start
        .checked_add(Duration::from_secs(seconds))
        .context("instant overflow in test")
}

fn policy(lifetime: u64, idle: Option<u64>) -> CachePolicy {
    CachePolicy {
        lifetime: Duration::from_secs(lifetime),
        idle_timeout: idle.map(Duration::from_secs),
    }
}

fn plugged_in(_: &DeviceIdentity) -> bool {
    true
}

fn unplugged(_: &DeviceIdentity) -> bool {
    false
}

/// Unlocks `key(byte)` with its seed at `now`, for an hour, covering logins.
fn unlocked(keys: &mut UnlockedKeys, byte: u8, now: Instant) -> Result<Unlocked> {
    unlocked_with(keys, byte, (policy(3600, None), LOGIN), false, now)
}

fn unlocked_with(
    keys: &mut UnlockedKeys,
    byte: u8,
    (policy, covers): (CachePolicy, Scope),
    detached: bool,
    now: Instant,
) -> Result<Unlocked> {
    keys.hold(
        key(byte),
        Unlocking {
            seed: &seed(byte)?,
            device: device(),
            detached,
            policy,
            covers,
        },
        now,
    )?
    .context("not unlocked")
}

/// Whether `key(byte)` signs `data` at `now`, checked with its public key.
fn signs(
    keys: &mut UnlockedKeys,
    byte: u8,
    needs: Scope,
    now: Instant,
    present: impl Fn(&DeviceIdentity) -> bool,
) -> Result<bool> {
    match keys.sign(&key(byte), needs, b"data to sign", now, present)? {
        Signed::Signature(signature) => {
            let public = seed(byte)?.public_key()?;
            ensure!(
                public.verify(b"data to sign", &signature).is_ok(),
                "signed with another key"
            );
            Ok(true)
        }
        Signed::NotHeld | Signed::NotCovered => Ok(false),
    }
}

/// The last progress `unlock` told, and whether it is over for good: its
/// channel closed.
fn last(unlock: &mut Unlocked) -> (Progress, bool) {
    let progress = *unlock.progress.borrow_and_update();
    (progress, unlock.progress.has_changed().is_err())
}

#[test]
fn an_unlocked_key_signs_what_its_grant_covers_and_nothing_else() -> Result<()> {
    let start = Instant::now();
    let mut keys = UnlockedKeys::default();
    ensure!(
        !signs(&mut keys, 1, LOGIN, start, plugged_in)?,
        "signed locked"
    );
    let mut unlock = unlocked(&mut keys, 1, start)?;
    ensure!(keys.is_held(&key(1), start, plugged_in));
    ensure!(signs(&mut keys, 1, LOGIN, at(start, 1)?, plugged_in)?);
    ensure!(signs(&mut keys, 1, LOGIN, at(start, 2)?, plugged_in)?);
    // Signed data and forwarded requests weren't granted: an ordinary
    // request each, which leaves the unlock as it is.
    for needs in [DATA, FORWARDED_LOGIN] {
        ensure!(matches!(
            keys.sign(&key(1), needs, b"x", at(start, 3)?, plugged_in)?,
            Signed::NotCovered
        ));
    }
    ensure!(keys.is_held(&key(1), at(start, 3)?, plugged_in));
    let (progress, over) = last(&mut unlock);
    ensure!(
        progress.logins == 2 && progress.data == 0 && !over,
        "{progress:?}"
    );
    // Granted for data too.
    let both = Scope {
        logins: true,
        data: true,
        forwarded: false,
    };
    let mut unlock = unlocked_with(&mut keys, 2, (policy(3600, None), both), false, start)?;
    ensure!(signs(&mut keys, 2, DATA, at(start, 1)?, plugged_in)?);
    ensure!(last(&mut unlock).0.data == 1);
    Ok(())
}

#[test]
fn an_unlock_ends_with_its_lifetime_counted_from_the_unlock() -> Result<()> {
    let start = Instant::now();
    let mut keys = UnlockedKeys::default();
    let mut unlock = unlocked_with(&mut keys, 1, (policy(60, None), LOGIN), false, start)?;
    ensure!(keys.next_end() == Some(at(start, 60)?));
    // Use doesn't lengthen it.
    ensure!(signs(&mut keys, 1, LOGIN, at(start, 59)?, plugged_in)?);
    ensure!(!signs(&mut keys, 1, LOGIN, at(start, 60)?, plugged_in)?);
    let (progress, over) = last(&mut unlock);
    ensure!(
        progress.ended == Some(Ended::TimeUp) && over,
        "{progress:?}"
    );
    ensure!(keys.is_empty(), "the seed is still held");
    Ok(())
}

#[test]
fn an_unlock_ends_when_it_isnt_used_within_the_idle_time() -> Result<()> {
    let start = Instant::now();
    let mut keys = UnlockedKeys::default();
    let mut unlock = unlocked_with(&mut keys, 1, (policy(3600, Some(10)), LOGIN), false, start)?;
    // Each use starts the idle time again.
    ensure!(signs(&mut keys, 1, LOGIN, at(start, 9)?, plugged_in)?);
    ensure!(keys.next_end() == Some(at(start, 19)?));
    ensure!(signs(&mut keys, 1, LOGIN, at(start, 18)?, plugged_in)?);
    ensure!(keys.sweep(at(start, 27)?, plugged_in).is_empty());
    ensure!(keys.sweep(at(start, 28)?, plugged_in) == [(key(1), Ended::Idle)]);
    let (progress, over) = last(&mut unlock);
    ensure!(progress.ended == Some(Ended::Idle) && over, "{progress:?}");
    ensure!(!signs(&mut keys, 1, LOGIN, at(start, 29)?, plugged_in)?);
    // A request that the grant doesn't cover isn't a use.
    let _unlock = unlocked_with(&mut keys, 2, (policy(3600, Some(10)), LOGIN), false, start)?;
    ensure!(!signs(&mut keys, 2, DATA, at(start, 9)?, plugged_in)?);
    ensure!(!signs(&mut keys, 2, LOGIN, at(start, 10)?, plugged_in)?);
    Ok(())
}

#[test]
fn unplugging_the_security_key_ends_an_unlock_unless_it_is_detached() -> Result<()> {
    let start = Instant::now();
    let mut keys = UnlockedKeys::default();
    let mut attached = unlocked(&mut keys, 1, start)?;
    let mut detached = unlocked_with(&mut keys, 2, (policy(3600, None), LOGIN), true, start)?;
    ensure!(!keys.is_held(&key(1), start, unplugged) && keys.is_held(&key(2), start, unplugged));
    ensure!(keys.sweep(at(start, 1)?, unplugged) == [(key(1), Ended::Unplugged)]);
    ensure!(last(&mut attached).0.ended == Some(Ended::Unplugged));
    // The detached key signs on, away from its security key.
    ensure!(signs(&mut keys, 2, LOGIN, at(start, 2)?, unplugged)?);
    ensure!(last(&mut detached).0.ended.is_none());
    // Noticed by a signature too, not only by a sweep.
    let _again = unlocked(&mut keys, 3, start)?;
    ensure!(!signs(&mut keys, 3, LOGIN, at(start, 3)?, unplugged)?);
    ensure!(!keys.is_held(&key(3), at(start, 3)?, plugged_in));
    // Whatever ends PINs ends a detached one too.
    ensure!(keys.end_all(Ended::PinsEvicted) == 1);
    let (progress, over) = last(&mut detached);
    ensure!(
        progress.ended == Some(Ended::PinsEvicted) && over,
        "{progress:?}"
    );
    ensure!(keys.is_empty());
    Ok(())
}

#[test]
fn every_end_wipes_the_seed_and_signs_nothing_after() -> Result<()> {
    let start = Instant::now();
    for reason in [
        Ended::Stopped,
        Ended::PinsEvicted,
        Ended::Removed,
        Ended::TimeUp,
        Ended::Idle,
        Ended::Unplugged,
    ] {
        let mut keys = UnlockedKeys::default();
        let mut unlock = unlocked(&mut keys, 1, start)?;
        ensure!(keys.end(&key(1), reason));
        ensure!(!keys.end(&key(1), reason), "ended twice");
        let (progress, over) = last(&mut unlock);
        ensure!(
            progress.ended == Some(reason) && over,
            "{reason}: {progress:?}"
        );
        ensure!(keys.is_empty() && keys.next_end().is_none());
        ensure!(
            !signs(&mut keys, 1, LOGIN, start, plugged_in)?,
            "signed after {reason}"
        );
    }
    Ok(())
}

/// Keys of one credential are unlocked each by itself: one's unlock signs
/// for no other, and ends alone.
#[test]
fn each_key_of_a_credential_has_its_own_unlock() -> Result<()> {
    let start = Instant::now();
    let mut keys = UnlockedKeys::default();
    let _one = unlocked(&mut keys, 1, start)?;
    ensure!(key(1).credential() == key(2).credential());
    ensure!(
        !signs(&mut keys, 2, LOGIN, start, plugged_in)?,
        "a sibling signed"
    );
    let _two = unlocked_with(&mut keys, 2, (policy(60, None), LOGIN), false, start)?;
    ensure!(keys.len() == 2);
    ensure!(keys.end(&key(1), Ended::Removed));
    ensure!(signs(&mut keys, 2, LOGIN, start, plugged_in)?);
    // The sibling's shorter lifetime is its own.
    ensure!(keys.next_end() == Some(at(start, 60)?));
    Ok(())
}

#[test]
fn an_unlock_needs_a_policy_that_keeps_a_pin_and_isnt_taken_twice() -> Result<()> {
    let start = Instant::now();
    let mut keys = UnlockedKeys::default();
    ensure!(
        keys.hold(
            key(1),
            Unlocking {
                seed: &seed(1)?,
                device: device(),
                detached: false,
                policy: policy(0, None),
                covers: LOGIN,
            },
            start
        )?
        .is_none(),
        "unlocked for no time"
    );
    let mut first = unlocked(&mut keys, 1, start)?;
    ensure!(signs(&mut keys, 1, LOGIN, start, plugged_in)?);
    // Unlocked again meanwhile: the first unlock stays, with its count and
    // its time.
    ensure!(
        keys.hold(
            key(1),
            Unlocking {
                seed: &seed(1)?,
                device: device(),
                detached: false,
                policy: policy(7200, None),
                covers: LOGIN,
            },
            at(start, 10)?
        )?
        .is_none()
    );
    let (progress, over) = last(&mut first);
    ensure!(progress.logins == 1 && !over, "{progress:?}");
    ensure!(keys.next_end() == Some(at(start, 3600)?));
    Ok(())
}

#[test]
fn the_notification_says_what_was_signed_and_why_it_ended() -> Result<()> {
    let start = Instant::now();
    let progress = Progress {
        logins: 3,
        data: 1,
        ends_at: Some(at(start, 600)?),
        ended: None,
    };
    let running = Notice::running("work laptop", progress, false, start);
    ensure!(running.summary == "work laptop is unlocked", "{running:?}");
    ensure!(
        running.body
            == "3 logins and 1 signature signed without a touch. Ends in 10 minutes at most, \
                at a lock, sleep or skagent forget, or when the security key is unplugged.",
        "{running:?}"
    );
    let detached = Notice::running("work laptop", Progress::default(), true, start);
    ensure!(
        detached.body.starts_with("Nothing signed without a touch.")
            && detached
                .body
                .ends_with("; not when the security key is unplugged."),
        "{detached:?}"
    );
    let ended = Notice::ended("work laptop", progress, Ended::Unplugged);
    if ended.summary != "work laptop is locked again"
        || !ended
            .body
            .starts_with("Ended: the security key was unplugged.")
    {
        bail!("{ended:?}");
    }
    Ok(())
}

/// What a confirming touch vouched for, the held seed signs whatever the
/// grant covers: a use, which keeps the unlock from going idle, and no
/// signature without a touch in its count. Not once the unlock ended.
#[test]
fn a_confirmed_request_signs_with_the_held_seed_whatever_the_grant_covers() -> Result<()> {
    let start = Instant::now();
    let mut keys = UnlockedKeys::default();
    let confirmed = |keys: &mut UnlockedKeys, now: Instant| -> Result<bool> {
        match keys.sign_confirmed(&key(1), b"data to sign", now, plugged_in)? {
            Signed::Signature(signature) => {
                let public = seed(1)?.public_key()?;
                ensure!(public.verify(b"data to sign", &signature).is_ok());
                Ok(true)
            }
            Signed::NotHeld | Signed::NotCovered => Ok(false),
        }
    };
    ensure!(!confirmed(&mut keys, start)?, "signed locked");
    let mut unlock = unlocked_with(&mut keys, 1, (policy(3600, Some(60)), LOGIN), false, start)?;
    // A forwarded login and signed data, which the grant doesn't cover.
    ensure!(confirmed(&mut keys, at(start, 50)?)?);
    ensure!(
        confirmed(&mut keys, at(start, 100)?)?,
        "went idle though used"
    );
    let (progress, over) = last(&mut unlock);
    ensure!(
        progress.logins == 0 && progress.data == 0 && !over,
        "{progress:?}"
    );
    // Idle since its last use: over.
    ensure!(!confirmed(&mut keys, at(start, 161)?)?);
    ensure!(last(&mut unlock).0.ended == Some(Ended::Idle));
    Ok(())
}
