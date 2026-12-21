//! The PIN cache rules, with fabricated devices and explicit time.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use skagent_core::device::DeviceIdentity;
use skagent_core::pin_cache::{
    CachePolicy, CredentialKey, GrantEnded, Granting, Lookup, Miss, PinCache,
};
use skagent_core::touchless::Kind;
use skagent_core::touchless::Scope;
use skagent_secret::SecretBuffer;

const PIN: &[u8] = b"246810";

fn device() -> DeviceIdentity {
    DeviceIdentity::new("/dev/hidraw3", 0xf302, 1234, (1_700_000_000, 5))
}

fn replugged() -> DeviceIdentity {
    DeviceIdentity::new("/dev/hidraw3", 0xf302, 1299, (1_700_000_100, 7))
}

fn work() -> CredentialKey {
    CredentialKey::new("ssh:example", &[1; 64])
}

fn personal() -> CredentialKey {
    CredentialKey::new("ssh:", &[2; 64])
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

fn cache_with_work_pin(policy: CachePolicy, start: Instant) -> Result<PinCache> {
    let mut cache = PinCache::new(policy);
    cache.store(
        work(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        start,
        cache.policy(),
    );
    Ok(cache)
}

fn expect_hit(lookup: Lookup) -> Result<()> {
    match lookup {
        Lookup::Hit(pin) => {
            ensure!(pin.expose() == PIN, "wrong PIN handed out");
            Ok(())
        }
        Lookup::Miss(miss) => bail!("expected a hit, got {miss:?}"),
    }
}

fn expect_miss(lookup: &Lookup, expected: Miss) -> Result<()> {
    match lookup {
        Lookup::Hit(_) => bail!("expected {expected:?}, got a hit"),
        Lookup::Miss(miss) => {
            ensure!(*miss == expected, "expected {expected:?}, got {miss:?}");
            Ok(())
        }
    }
}

#[test]
fn a_stored_pin_is_handed_out_for_the_same_device_and_counter() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(CachePolicy::default(), start)?;
    expect_hit(cache.lookup(&work(), &device(), 8, at(start, 60)?)?)?;
    expect_hit(cache.lookup(&work(), &device(), 8, at(start, 120)?)?)?;
    expect_miss(
        &cache.lookup(&personal(), &device(), 8, start)?,
        Miss::NotCached,
    )
}

#[test]
fn another_device_or_a_replug_drops_the_pin() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(CachePolicy::default(), start)?;
    expect_miss(
        &cache.lookup(&work(), &replugged(), 8, start)?,
        Miss::DeviceChanged,
    )?;
    // Gone for good, not just refused for that device.
    expect_miss(
        &cache.lookup(&work(), &device(), 8, start)?,
        Miss::NotCached,
    )
}

#[test]
fn a_changed_retry_counter_drops_the_pin() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(CachePolicy::default(), start)?;
    expect_miss(
        &cache.lookup(&work(), &device(), 7, start)?,
        Miss::RetriesChanged {
            stored: 8,
            current: 7,
        },
    )?;
    ensure!(cache.is_empty());
    Ok(())
}

#[test]
fn the_lifetime_is_hard_and_not_extended_by_use() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(policy(3600, None), start)?;
    cache.mark_used(&work(), at(start, 3000)?);
    expect_hit(cache.lookup(&work(), &device(), 8, at(start, 3599)?)?)?;
    expect_miss(
        &cache.lookup(&work(), &device(), 8, at(start, 3600)?)?,
        Miss::Expired,
    )
}

/// `--pin-idle 0` used to expire every PIN at once while the log said the
/// agent caches; zero means no idle timeout, like `idle=0` in a rule.
#[test]
fn a_zero_idle_timeout_is_no_idle_timeout() -> Result<()> {
    let start = Instant::now();
    let zero = policy(3600, Some(0));
    ensure!(zero.idle().is_none());
    let mut cache = cache_with_work_pin(zero, start)?;
    ensure!(
        cache.expire(at(start, 600)?) == 0,
        "the sweep dropped the PIN"
    );
    expect_hit(cache.lookup(&work(), &device(), 8, at(start, 600)?)?)?;
    expect_miss(
        &cache.lookup(&work(), &device(), 8, at(start, 3600)?)?,
        Miss::Expired,
    )
}

#[test]
fn the_idle_timeout_counts_from_the_last_use() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(policy(3600, Some(600)), start)?;
    cache.mark_used(&work(), at(start, 500)?);
    expect_hit(cache.lookup(&work(), &device(), 8, at(start, 1099)?)?)?;
    expect_miss(
        &cache.lookup(&work(), &device(), 8, at(start, 1100)?)?,
        Miss::Idle,
    )
}

#[test]
fn a_zero_lifetime_disables_caching() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(policy(0, None), start)?;
    ensure!(cache.is_empty(), "stored a PIN with caching disabled");
    expect_miss(
        &cache.lookup(&work(), &device(), 8, start)?,
        Miss::NotCached,
    )
}

#[test]
fn entries_are_independent() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(CachePolicy::default(), start)?;
    cache.store(
        personal(),
        SecretBuffer::from_slice(b"13579")?,
        replugged(),
        8,
        start,
        cache.policy(),
    );

    ensure!(cache.evict(&personal()));
    ensure!(!cache.evict(&personal()), "evicted twice");
    expect_hit(cache.lookup(&work(), &device(), 8, start)?)?;
    ensure!(cache.clear() == 1);
    ensure!(cache.is_empty());
    Ok(())
}

#[test]
fn rejected_loading_pin_evicts_only_that_device() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(CachePolicy::default(), start)?;
    cache.store(
        personal(),
        SecretBuffer::from_slice(b"135790")?,
        replugged(),
        8,
        start,
        cache.policy(),
    );
    cache.evict_device(&replugged());
    expect_hit(cache.lookup(&work(), &device(), 8, start)?)?;
    expect_miss(
        &cache.lookup(&personal(), &replugged(), 8, start)?,
        Miss::NotCached,
    )
}

#[test]
fn expire_drops_only_ended_entries() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(policy(100, None), start)?;
    cache.store(
        personal(),
        SecretBuffer::from_slice(b"13579")?,
        replugged(),
        8,
        at(start, 50)?,
        cache.policy(),
    );
    ensure!(cache.expire(at(start, 99)?) == 0);
    ensure!(cache.expire(at(start, 100)?) == 1);
    ensure!(cache.len() == 1);
    ensure!(cache.expire(at(start, 150)?) == 1);
    ensure!(cache.is_empty());
    Ok(())
}

#[test]
fn storing_again_restarts_the_lifetime() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(policy(100, None), start)?;
    cache.store(
        work(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        at(start, 90)?,
        cache.policy(),
    );
    expect_hit(cache.lookup(&work(), &device(), 8, at(start, 150)?)?)
}

#[test]
fn debug_output_shows_no_pin_or_key_handle() -> Result<()> {
    let start = Instant::now();
    let cache = cache_with_work_pin(CachePolicy::default(), start)?;
    let debug = format!("{cache:?}");
    ensure!(!debug.contains("246810"), "PIN in debug output: {debug}");
    ensure!(debug.contains("key_handle_len: 64"), "{debug}");
    Ok(())
}

#[test]
fn unplugged_devices_lose_their_pins_and_are_asked_once() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(CachePolicy::default(), start)?;
    cache.store(
        personal(),
        SecretBuffer::from_slice(b"13579")?,
        replugged(),
        8,
        start,
        cache.policy(),
    );
    cache.store(
        CredentialKey::new("ssh:other", &[3; 64]),
        SecretBuffer::from_slice(b"13579")?,
        replugged(),
        8,
        start,
        cache.policy(),
    );
    let asked = std::cell::Cell::new(0_u32);
    let dropped = cache.evict_absent(|device| {
        asked.set(asked.get().saturating_add(1));
        *device == self::device()
    });
    ensure!(dropped == 2, "dropped {dropped}");
    ensure!(
        asked.get() == 2,
        "asked {} times for 2 devices",
        asked.get()
    );
    expect_hit(cache.lookup(&work(), &device(), 8, start)?)?;
    ensure!(cache.len() == 1);
    Ok(())
}

#[test]
fn the_first_matching_rule_overrides_the_default() {
    use skagent_core::pin_cache::{KeyPinPolicy, KeySelector, policy_for};

    let default = policy(3600, Some(600));
    let rules = [
        KeyPinPolicy {
            selector: KeySelector::Fingerprint("SHA256:personal".to_owned()),
            lifetime: Some(Duration::from_secs(60)),
            idle: Some(Duration::ZERO),
        },
        KeyPinPolicy {
            selector: KeySelector::Application("ssh:personal".to_owned()),
            lifetime: None,
            idle: Some(Duration::from_secs(30)),
        },
    ];
    // Fingerprint rule first: lifetime replaced, idle switched off.
    assert_eq!(
        policy_for(default, &rules, "ssh:personal", "SHA256:personal"),
        policy(60, None)
    );
    // Application rule: idle replaced, lifetime kept.
    assert_eq!(
        policy_for(default, &rules, "ssh:personal", "SHA256:other"),
        policy(3600, Some(30))
    );
    // No rule: the default.
    assert_eq!(
        policy_for(default, &rules, "ssh:work", "SHA256:work"),
        default
    );
}

#[test]
fn entries_expire_by_the_policy_they_were_stored_with() -> Result<()> {
    let start = Instant::now();
    let mut cache = PinCache::new(policy(3600, None));
    cache.store(
        work(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        start,
        cache.policy(),
    );
    cache.store(
        personal(),
        SecretBuffer::from_slice(PIN)?,
        replugged(),
        8,
        start,
        policy(60, None),
    );
    cache.store(
        CredentialKey::new("ssh:never", &[3; 64]),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        start,
        policy(0, None),
    );
    ensure!(cache.len() == 2, "a key with caching disabled was stored");
    ensure!(cache.expire(at(start, 59)?) == 0);
    ensure!(
        cache.expire(at(start, 60)?) == 1,
        "the short-lived PIN outlived its policy"
    );
    expect_hit(cache.lookup(&work(), &device(), 8, at(start, 61)?)?)
}

#[test]
fn how_long_a_pin_is_kept_is_told_without_using_it() -> Result<()> {
    let start = Instant::now();
    // Ten minutes at most, five unused.
    let mut cache = cache_with_work_pin(policy(600, Some(300)), start)?;
    ensure!(cache.kept(&work(), at(start, 60)?) == Some(Duration::from_secs(240)));
    // Asking isn't using: the idle time runs on.
    ensure!(cache.kept(&work(), at(start, 120)?) == Some(Duration::from_secs(180)));
    expect_hit(cache.lookup(&work(), &device(), 8, at(start, 200)?)?)?;
    cache.mark_used(&work(), at(start, 200)?);
    // Used: five more minutes unused, still before the lifetime ends.
    ensure!(cache.kept(&work(), at(start, 400)?) == Some(Duration::from_secs(100)));
    // Used later: the lifetime ends first.
    cache.mark_used(&work(), at(start, 450)?);
    ensure!(cache.kept(&work(), at(start, 500)?) == Some(Duration::from_secs(100)));
    ensure!(cache.kept(&work(), at(start, 600)?).is_none());
    ensure!(cache.kept(&personal(), start).is_none());
    // Without an idle time, the lifetime.
    let cache = cache_with_work_pin(policy(600, None), start)?;
    ensure!(cache.kept(&work(), at(start, 100)?) == Some(Duration::from_secs(500)));
    Ok(())
}

const LOGINS: Scope = Scope {
    logins: true,
    data: false,
    forwarded: false,
};

const DATA: Scope = Scope {
    logins: false,
    data: true,
    forwarded: false,
};

#[test]
fn a_grant_lives_and_ends_with_its_pin() -> Result<()> {
    let start = Instant::now();
    let mut cache = PinCache::new(policy(3600, None));
    // Nothing to grant on without a PIN.
    ensure!(!cache.grant(&work(), &device(), LOGINS, start).granted());
    ensure!(cache.granted(&work(), start) == Scope::default());

    cache.store(
        work(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        start,
        policy(3600, None),
    );
    ensure!(
        cache.granted(&work(), start) == Scope::default(),
        "a new PIN grants nothing"
    );
    ensure!(cache.grant(&work(), &device(), LOGINS, start).granted());
    ensure!(cache.grant(&work(), &device(), DATA, start).granted());
    ensure!(
        cache.granted(&work(), start) == LOGINS.and(DATA),
        "grants add up"
    );
    ensure!(
        cache.granted(&personal(), start) == Scope::default(),
        "one key's grant only"
    );

    // Not on another plug-in, nor on a PIN whose time is up.
    ensure!(!cache.grant(&work(), &replugged(), LOGINS, start).granted());
    ensure!(
        !cache
            .grant(&work(), &device(), LOGINS, at(start, 3600)?)
            .granted()
    );

    // A PIN typed again starts without it.
    cache.store(
        work(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        start,
        policy(3600, None),
    );
    ensure!(cache.granted(&work(), start) == Scope::default());

    // Whatever ends the PIN ends the grant.
    ensure!(cache.grant(&work(), &device(), LOGINS, start).granted());
    ensure!(cache.evict(&work()));
    ensure!(cache.granted(&work(), start) == Scope::default());
    cache.store(
        work(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        start,
        policy(3600, None),
    );
    ensure!(cache.grant(&work(), &device(), LOGINS, start).granted());
    let Lookup::Miss(_) = cache.lookup(&work(), &replugged(), 8, start)? else {
        bail!("a replugged device got the PIN");
    };
    ensure!(cache.granted(&work(), start) == Scope::default());
    cache.store(
        work(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        start,
        policy(3600, None),
    );
    ensure!(cache.grant(&work(), &device(), LOGINS, start).granted());
    ensure!(cache.expire(at(start, 3600)?) == 1);
    ensure!(cache.granted(&work(), start) == Scope::default());
    Ok(())
}

#[test]
fn the_stricter_policy_has_the_shorter_lifetime_and_idle_time() -> Result<()> {
    let long = policy(8 * 3600, None);
    let short = policy(3600, Some(600));
    ensure!(long.stricter(short) == short && short.stricter(long) == short);
    ensure!(policy(3600, None).stricter(policy(7200, Some(60))) == policy(3600, Some(60)));
    ensure!(policy(3600, Some(60)).stricter(policy(3600, Some(30))) == policy(3600, Some(30)));
    // A zero idle timeout is none, and a zero lifetime caches nothing.
    ensure!(policy(3600, Some(0)).stricter(policy(3600, None)) == policy(3600, None));
    ensure!(!policy(0, None).stricter(long).caches());
    Ok(())
}

#[test]
fn a_stricter_policy_shortens_a_cached_pin_at_once_and_nothing_lengthens_it() -> Result<()> {
    let start = Instant::now();
    // Shortened: the PIN goes at the stricter lifetime, counted from when
    // it was stored.
    let mut cache = cache_with_work_pin(policy(8 * 3600, None), start)?;
    ensure!(cache.tighten(&work(), policy(2 * 3600, None), at(start, 3600)?));
    expect_hit(cache.lookup(&work(), &device(), 8, at(start, 7199)?)?)?;
    expect_miss(
        &cache.lookup(&work(), &device(), 8, at(start, 7200)?)?,
        Miss::Expired,
    )?;

    // Ended at once when its stricter time is up already, grant and all.
    let mut cache = cache_with_work_pin(policy(8 * 3600, None), start)?;
    ensure!(cache.grant(&work(), &device(), LOGINS, start).granted());
    ensure!(!cache.tighten(&work(), policy(3600, None), at(start, 3 * 3600)?));
    ensure!(cache.is_empty() && cache.granted(&work(), start) == Scope::default());

    // A looser policy changes nothing: a deadline never moves later.
    let mut cache = cache_with_work_pin(policy(3600, None), start)?;
    ensure!(cache.tighten(&work(), policy(8 * 3600, None), start));
    expect_miss(
        &cache.lookup(&work(), &device(), 8, at(start, 3600)?)?,
        Miss::Expired,
    )?;

    // An idle timeout counts from the last use.
    let mut cache = cache_with_work_pin(policy(8 * 3600, None), start)?;
    cache.mark_used(&work(), at(start, 1000)?);
    ensure!(cache.tighten(&work(), policy(8 * 3600, Some(600)), at(start, 1200)?));
    expect_miss(
        &cache.lookup(&work(), &device(), 8, at(start, 1600)?)?,
        Miss::Idle,
    )?;

    // Only the key's own credential, and nothing without a PIN.
    let mut cache = cache_with_work_pin(policy(8 * 3600, None), start)?;
    ensure!(!cache.tighten(&personal(), policy(1, None), at(start, 10)?));
    expect_hit(cache.lookup(&work(), &device(), 8, at(start, 10)?)?)?;
    Ok(())
}

/// A use noted after the PIN's idle time was up doesn't bring it back,
/// whether or not a sweep came by in between: a signature that started on
/// it and ended after.
#[test]
fn a_use_noted_after_the_idle_time_ends_the_pin_instead_of_reviving_it() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(policy(3600, Some(3)), start)?;
    ensure!(cache.grant(&work(), &device(), LOGINS, start).granted());
    expect_hit(cache.lookup(&work(), &device(), 8, at(start, 2)?)?)?;
    // Used at 2 s: kept until 5 s.
    cache.mark_used(&work(), at(start, 2)?);
    ensure!(cache.kept(&work(), at(start, 4)?).is_some());
    ensure!(cache.granted(&work(), at(start, 4)?) == LOGINS);
    // Idle from 5 s on: gone, and its grant with it.
    ensure!(cache.kept(&work(), at(start, 6)?).is_none());
    ensure!(cache.granted(&work(), at(start, 6)?) == Scope::default());
    // A signature that started before ends now: nothing comes back.
    cache.mark_used(&work(), at(start, 6)?);
    ensure!(cache.is_empty(), "the ended PIN was kept");
    expect_miss(
        &cache.lookup(&work(), &device(), 8, at(start, 7)?)?,
        Miss::NotCached,
    )?;
    ensure!(cache.granted(&work(), at(start, 7)?) == Scope::default());
    Ok(())
}

/// A credential several keys share keeps its PIN under the strictest of
/// their policies: the PIN cached when a stricter key joins, and every PIN
/// stored after, whatever the request that stores it came with.
#[test]
fn a_limit_holds_for_the_cached_pin_and_every_later_one() -> Result<()> {
    let start = Instant::now();
    // An hour's PIN, then a key that caches nothing joins.
    let mut cache = cache_with_work_pin(policy(3600, None), start)?;
    ensure!(!cache.limit(&work(), Some(policy(0, None)), at(start, 10)?));
    ensure!(cache.is_empty());
    // A request that came with the hour's policy before the key joined
    // stores nothing.
    cache.store(
        work(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        at(start, 20)?,
        policy(3600, None),
    );
    ensure!(cache.is_empty(), "stored past the limit");
    ensure!(!cache.effective(&work(), policy(3600, None)).caches());
    // Another credential is free.
    cache.store(
        personal(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        start,
        policy(3600, None),
    );
    ensure!(cache.kept(&personal(), start).is_some());

    // A limit with an idle time: later PINs get it too.
    ensure!(!cache.limit(&work(), Some(policy(7200, Some(60))), start));
    cache.store(
        work(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        start,
        policy(3600, None),
    );
    ensure!(cache.kept(&work(), start) == Some(Duration::from_secs(60)));

    // Lifted, for PINs stored later; the one cached keeps its deadlines.
    ensure!(cache.limit(&work(), None, start));
    ensure!(cache.kept(&work(), start) == Some(Duration::from_secs(60)));
    ensure!(cache.effective(&work(), policy(3600, None)) == policy(3600, None));
    Ok(())
}

/// Storing a PIN that its policy doesn't cache drops the one cached
/// before: the credential's PIN isn't kept, by either.
#[test]
fn a_pin_stored_under_no_caching_drops_the_one_before() -> Result<()> {
    let start = Instant::now();
    let mut cache = cache_with_work_pin(policy(3600, None), start)?;
    cache.store(
        work(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        start,
        policy(0, None),
    );
    ensure!(cache.is_empty());
    Ok(())
}

fn stored(cache: &mut PinCache, start: Instant) -> Result<()> {
    cache.store(
        work(),
        SecretBuffer::from_slice(PIN)?,
        device(),
        8,
        start,
        policy(3600, Some(600)),
    );
    Ok(())
}

/// A small reference model independent of watch channels. Neither status
/// nor a stopped grant should affect later uses of the same credential.
fn activity_sequence(events: &[u8]) -> Result<()> {
    let now = Instant::now();
    let mut cache = PinCache::new(policy(3600, None));
    stored(&mut cache, now)?;
    let mut granted: Option<u64> = None;
    for event in events {
        match event {
            0 => {
                ensure!(cache.grant(&work(), &device(), LOGINS, now).granted());
                granted.get_or_insert(0);
            }
            1 => {
                cache.stop_grant(&work());
                granted = None;
            }
            2 => {
                stored(&mut cache, now)?;
                granted = None;
            }
            _ => {
                if let Some(count) = &mut granted {
                    cache.signed_touchless(&work(), Kind::Login);
                    *count = count.saturating_add(1);
                }
            }
        }
        ensure!(cache.activity(&work(), now).map(|status| status.logins) == granted);
    }
    ensure!(cache.activity(&work(), at(now, 600)?).is_none());
    Ok(())
}

proptest::proptest! {
    #[test]
    fn live_grants_match_their_history(events in proptest::collection::vec(0_u8..4, 0..40)) {
        proptest::prop_assert!(activity_sequence(&events).is_ok());
    }
}

/// A grant's notification hears what it signed, and why it ended: the
/// first grant on a PIN starts it, a wider one only widens it.
#[test]
fn a_grant_tells_what_it_signed_and_why_it_ended() -> Result<()> {
    let start = Instant::now();
    let mut cache = PinCache::new(policy(3600, None));
    stored(&mut cache, start)?;
    let Granting::Started(mut progress) = cache.grant(&work(), &device(), LOGINS, start) else {
        bail!("no grant started");
    };
    ensure!(progress.borrow_and_update().covers == LOGINS);
    ensure!(progress.borrow().ends_at == at(start, 3600)?);
    ensure!(matches!(
        cache.grant(&work(), &device(), DATA, start),
        Granting::Widened
    ));
    ensure!(progress.borrow().covers == LOGINS.and(DATA));
    cache.signed_touchless(&work(), Kind::Login);
    cache.signed_touchless(&work(), Kind::Login);
    cache.signed_touchless(&work(), Kind::Data);
    let now = *progress.borrow();
    ensure!(now.logins == 2 && now.data == 1 && now.ended.is_none());
    // Whatever drops the PIN ends it.
    ensure!(cache.evict(&work()));
    ensure!(progress.borrow().ended == Some(GrantEnded::Forgotten));
    Ok(())
}

/// Stopping a grant ends it and keeps the PIN: the next signature takes a
/// touch, not a PIN.
#[test]
fn stopping_a_grant_keeps_its_pin() -> Result<()> {
    let start = Instant::now();
    let mut cache = PinCache::new(policy(3600, None));
    stored(&mut cache, start)?;
    let Granting::Started(progress) = cache.grant(&work(), &device(), LOGINS, start) else {
        bail!("no grant started");
    };
    ensure!(cache.stop_grant(&work()));
    ensure!(progress.borrow().ended == Some(GrantEnded::Stopped));
    ensure!(cache.granted(&work(), start) == Scope::default());
    ensure!(matches!(
        cache.lookup(&work(), &device(), 8, start)?,
        Lookup::Hit(_)
    ));
    // Granted again: a grant of its own, with a notification of its own.
    ensure!(matches!(
        cache.grant(&work(), &device(), LOGINS, start),
        Granting::Started(_)
    ));
    // Dropping the PIN later doesn't take back why the first one ended.
    ensure!(cache.evict(&work()));
    ensure!(progress.borrow().ended == Some(GrantEnded::Stopped));
    Ok(())
}

/// A grant ends with its PIN's lifetime or idle time, with a new PIN, and
/// with every PIN cleared.
#[test]
fn every_end_of_a_pin_ends_its_grant() -> Result<()> {
    let start = Instant::now();
    for end in 0..4 {
        let mut cache = PinCache::new(policy(3600, None));
        stored(&mut cache, start)?;
        let Granting::Started(progress) = cache.grant(&work(), &device(), LOGINS, start) else {
            bail!("no grant started");
        };
        match end {
            0 => ensure!(cache.expire(at(start, 3600)?) == 1),
            1 => ensure!(cache.expire(at(start, 600)?) == 1),
            2 => stored(&mut cache, at(start, 5)?)?,
            _ => ensure!(cache.clear() == 1),
        }
        ensure!(
            progress.borrow().ended == Some(GrantEnded::Forgotten),
            "end {end}"
        );
        ensure!(cache.granted(&work(), at(start, 5)?) == Scope::default());
    }
    Ok(())
}

/// How long a grant lasts at most is its PIN's lifetime, used or not.
#[test]
fn a_pin_lasts_its_lifetime_at_most() -> Result<()> {
    let start = Instant::now();
    let mut cache = PinCache::new(policy(3600, None));
    stored(&mut cache, start)?;
    ensure!(cache.lasts(&work(), at(start, 100)?) == Some(Duration::from_secs(3500)));
    ensure!(cache.device_for(&work(), start) == Some(&device()));
    ensure!(cache.lasts(&work(), at(start, 3600)?).is_none());
    ensure!(cache.device_for(&work(), at(start, 3600)?).is_none());
    ensure!(cache.lasts(&personal(), start).is_none());
    Ok(())
}
