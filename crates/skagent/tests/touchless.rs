//! When a key signs without a touch: what its flags and configuration
//! offer, what a request needs, and what a grant covers.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Result, ensure};
use skagent::destination::{Destination, Purpose, Reach};
use skagent::touchless::{Decision, Forwarded, Kind, Scope, Settings, Touch, decide};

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

fn settings(logins: Touch, data: Touch, forwarded: Forwarded) -> Settings {
    Settings {
        verify_required: true,
        logins,
        data,
        forwarded,
    }
}

fn touchless(needs: Scope, offers: Scope) -> Decision {
    Decision::Touchless { needs, offers }
}

#[test]
fn a_key_offers_what_its_flags_say_unless_configured() -> Result<()> {
    // `no-touch-required`: logins, not signed data, nothing forwarded.
    let flags = Settings::of(true, false, (None, None, None));
    ensure!(flags == settings(Touch::Local, Touch::Always, Forwarded::Touch));
    // A key that asks for a touch asks for it.
    let touched = Settings::of(true, true, (None, None, None));
    ensure!(touched == settings(Touch::Always, Touch::Always, Forwarded::Touch));
    // The configuration says otherwise, either way.
    let configured = Settings::of(
        true,
        true,
        (
            Some(Touch::Local),
            Some(Touch::Local),
            Some(Forwarded::Allow),
        ),
    );
    ensure!(configured == settings(Touch::Local, Touch::Local, Forwarded::Allow));
    let refused = Settings::of(true, false, (Some(Touch::Always), None, None));
    ensure!(refused.logins == Touch::Always);
    Ok(())
}

#[test]
fn only_what_a_key_offers_goes_without_a_touch() -> Result<()> {
    let logins = settings(Touch::Local, Touch::Always, Forwarded::Touch);
    ensure!(decide(logins, Kind::Login, Reach::Local) == touchless(LOGINS, LOGINS));
    // Signed data is touched for by default: nothing that verifies it
    // looks at the flag.
    ensure!(decide(logins, Kind::Data, Reach::Local) == Decision::Touch);
    // What the agent can't tell is always touched for.
    ensure!(decide(logins, Kind::Other, Reach::Local) == Decision::Touch);

    let both = settings(Touch::Local, Touch::Local, Forwarded::Touch);
    let offers = Scope {
        logins: true,
        data: true,
        forwarded: false,
    };
    ensure!(decide(both, Kind::Data, Reach::Local) == touchless(DATA, offers));
    ensure!(decide(both, Kind::Other, Reach::Local) == Decision::Touch);

    let touched = settings(Touch::Always, Touch::Always, Forwarded::Allow);
    for kind in [Kind::Login, Kind::Data, Kind::Other] {
        for reach in [Reach::Local, Reach::Forwarded, Reach::Unverified] {
            ensure!(
                decide(touched, kind, reach) == Decision::Touch,
                "{kind:?} {reach:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn without_verify_required_every_signature_is_touched_for() -> Result<()> {
    let no_pin = Settings {
        verify_required: false,
        ..settings(Touch::Local, Touch::Local, Forwarded::Allow)
    };
    for kind in [Kind::Login, Kind::Data, Kind::Other] {
        for reach in [Reach::Local, Reach::Forwarded, Reach::Unverified] {
            ensure!(
                decide(no_pin, kind, reach) == Decision::Touch,
                "{kind:?} {reach:?}"
            );
        }
    }
    // Refused is still refused.
    let refusing = Settings {
        verify_required: false,
        ..settings(Touch::Local, Touch::Local, Forwarded::Refuse)
    };
    ensure!(decide(refusing, Kind::Login, Reach::Forwarded) == Decision::Refuse);
    Ok(())
}

#[test]
fn forwarded_requests_are_touched_for_refused_or_like_local_ones() -> Result<()> {
    let key = |forwarded| settings(Touch::Local, Touch::Always, forwarded);
    ensure!(decide(key(Forwarded::Touch), Kind::Login, Reach::Forwarded) == Decision::Touch);
    ensure!(decide(key(Forwarded::Refuse), Kind::Login, Reach::Forwarded) == Decision::Refuse);
    let through = Scope {
        forwarded: true,
        ..LOGINS
    };
    ensure!(
        decide(key(Forwarded::Allow), Kind::Login, Reach::Forwarded) == touchless(through, through)
    );
    // A local request offers what the key offers, forwarded ones included.
    ensure!(decide(key(Forwarded::Allow), Kind::Login, Reach::Local) == touchless(LOGINS, through));
    // Allowed is a local request's equal, and never more.
    ensure!(decide(key(Forwarded::Allow), Kind::Data, Reach::Forwarded) == Decision::Touch);
    ensure!(decide(key(Forwarded::Allow), Kind::Other, Reach::Forwarded) == Decision::Touch);
    Ok(())
}

#[test]
fn unverified_connections_are_touched_for_or_refused_never_more() -> Result<()> {
    let allowed = settings(Touch::Local, Touch::Local, Forwarded::Allow);
    for kind in [Kind::Login, Kind::Data] {
        ensure!(
            decide(allowed, kind, Reach::Unverified) == Decision::Touch,
            "{kind:?}"
        );
    }
    let refusing = settings(Touch::Local, Touch::Local, Forwarded::Refuse);
    ensure!(decide(refusing, Kind::Login, Reach::Unverified) == Decision::Refuse);
    Ok(())
}

#[test]
fn a_grant_covers_what_it_was_given_for() -> Result<()> {
    ensure!(LOGINS.covers(LOGINS) && !LOGINS.covers(DATA) && !DATA.covers(LOGINS));
    let through = Scope {
        forwarded: true,
        ..LOGINS
    };
    ensure!(through.covers(LOGINS) && !LOGINS.covers(through));
    ensure!(LOGINS.and(DATA).covers(DATA) && LOGINS.and(DATA).covers(LOGINS));
    ensure!(Scope::default().covers(Scope::default()));
    ensure!(!Scope::default().covers(LOGINS));
    ensure!(LOGINS.to_string() == "logins");
    ensure!(LOGINS.and(DATA).to_string() == "logins and signed data");
    ensure!(through.to_string() == "logins, also through forwarded agents");
    Ok(())
}

#[test]
fn only_a_parsed_login_is_a_login() -> Result<()> {
    let login = Purpose::Login {
        user: "git".to_owned(),
        destination: Destination::Unverified,
        forwarded_to: None,
        further: Vec::new(),
    };
    ensure!(Kind::of(&login) == Kind::Login);
    let data = Purpose::SignData {
        namespace: "git".to_owned(),
        from: None,
    };
    ensure!(Kind::of(&data) == Kind::Data);
    ensure!(Kind::of(&Purpose::Unknown { from: None }) == Kind::Other);
    Ok(())
}

/// `touch-logins = "batch"`: a batch's members, once its first request for the
/// key was touched for, and nobody else. Never a forwarded or unverified
/// request, never a key without `verify-required`.
#[test]
fn a_batch_serves_only_what_its_key_offers_batches() -> Result<()> {
    let batch = settings(Touch::Batch, Touch::Always, Forwarded::Allow);
    ensure!(
        decide(batch, Kind::Login, Reach::Local)
            == Decision::Batch {
                needs: LOGINS,
                offers: LOGINS
            }
    );
    ensure!(decide(batch, Kind::Data, Reach::Local) == Decision::Touch);
    ensure!(decide(batch, Kind::Other, Reach::Local) == Decision::Touch);
    // Forwarded, even with "allow": a batch's members are this machine's.
    ensure!(decide(batch, Kind::Login, Reach::Forwarded) == Decision::Touch);
    ensure!(decide(batch, Kind::Login, Reach::Unverified) == Decision::Touch);
    let unverified = Settings {
        verify_required: false,
        ..batch
    };
    ensure!(decide(unverified, Kind::Login, Reach::Local) == Decision::Touch);

    // Logins from this machine, signed data in batches: the batch's grant
    // covers both, the PIN's logins alone.
    let mixed = settings(Touch::Local, Touch::Batch, Forwarded::Touch);
    let both = LOGINS.and(DATA);
    ensure!(decide(mixed, Kind::Login, Reach::Local) == touchless(LOGINS, LOGINS));
    ensure!(
        decide(mixed, Kind::Data, Reach::Local)
            == Decision::Batch {
                needs: DATA,
                offers: both
            }
    );
    ensure!(mixed.batch_offers() == both && mixed.offers() == LOGINS);
    ensure!(Touch::Always < Touch::Batch && Touch::Batch < Touch::Local);
    Ok(())
}
