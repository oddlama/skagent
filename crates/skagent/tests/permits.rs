//! Permits to create the credential SSH keys are derived from on one
//! plug-in: given for it, used once, gone after their time.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use skagent::derived::control::Permit;
use skagent::permits::{MAX_PERMITS, PERMIT_LIFETIME, Permits};
use skagent_core::device::DeviceIdentity;

fn plug_in(number: u64) -> DeviceIdentity {
    DeviceIdentity::new("/dev/hidraw0", 7, number, (0, 0))
}

#[test]
fn a_permit_names_its_plug_in_once() -> Result<()> {
    let now = Instant::now();
    let mut permits = Permits::default();
    let (one, two) = (Permit::random()?, Permit::random()?);
    permits.grant(one.clone(), (plug_in(1), "key 1".to_owned()), now);
    permits.grant(two.clone(), (plug_in(2), "key 2".to_owned()), now);
    ensure!(
        permits.take(&Permit::random()?, now).is_none(),
        "an unknown permit"
    );
    ensure!(permits.take(&two, now) == Some((plug_in(2), "key 2".to_owned())));
    ensure!(permits.take(&two, now).is_none(), "a permit used twice");
    ensure!(permits.take(&one, now) == Some((plug_in(1), "key 1".to_owned())));
    Ok(())
}

#[test]
fn a_permit_lasts_its_time_and_the_oldest_go_first() -> Result<()> {
    let now = Instant::now();
    let mut permits = Permits::default();
    let late = Permit::random()?;
    permits.grant(late.clone(), (plug_in(1), "key 1".to_owned()), now);
    let after = now
        .checked_add(PERMIT_LIFETIME)
        .ok_or_else(|| anyhow::anyhow!("no time after"))?;
    ensure!(
        permits.take(&late, after).is_none(),
        "a permit past its time"
    );
    let just = Permit::random()?;
    permits.grant(just.clone(), (plug_in(2), "key 2".to_owned()), now);
    let before = after
        .checked_sub(Duration::from_secs(1))
        .ok_or_else(|| anyhow::anyhow!("no time before"))?;
    ensure!(permits.take(&just, before) == Some((plug_in(2), "key 2".to_owned())));

    let first = Permit::random()?;
    permits.grant(first.clone(), (plug_in(0), "key 0".to_owned()), now);
    for number in 1..=MAX_PERMITS {
        permits.grant(
            Permit::random()?,
            (plug_in(u64::try_from(number)?), format!("key {number}")),
            now,
        );
    }
    ensure!(
        permits.take(&first, now).is_none(),
        "more than {MAX_PERMITS} kept"
    );
    Ok(())
}
