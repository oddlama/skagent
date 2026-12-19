//! The PIN field's caret: when it is drawn while the popup has the
//! keyboard.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::time::Duration;

use anyhow::{Result, ensure};
use skagent_pinentry::caret::{BLINK, STILL_AFTER, caret};

fn millis(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// It starts shown, blinks, and says when it changes next.
#[test]
fn the_caret_blinks_starting_shown() -> Result<()> {
    ensure!(caret(Duration::ZERO, false) == (true, Some(BLINK)));
    ensure!(caret(millis(100), false) == (true, Some(millis(430))));
    ensure!(caret(BLINK, false) == (false, Some(BLINK)));
    ensure!(caret(millis(800), false) == (false, Some(millis(260))));
    ensure!(caret(millis(1060), false) == (true, Some(BLINK)));
    Ok(())
}

/// A while after the last key it stays shown, and nothing more is drawn.
#[test]
fn the_caret_stands_still_after_a_while() -> Result<()> {
    ensure!(caret(STILL_AFTER, false) == (true, None));
    ensure!(caret(Duration::from_secs(60), false) == (true, None));
    // Its last blink ends where it stands still, shown.
    let (_, next) = caret(STILL_AFTER.saturating_sub(millis(100)), false);
    ensure!(next == Some(millis(100)), "{next:?}");
    Ok(())
}

/// A steady caret is shown and never drawn anew for itself.
#[test]
fn a_steady_caret_never_blinks() -> Result<()> {
    for since in [Duration::ZERO, BLINK, millis(800), STILL_AFTER] {
        ensure!(caret(since, true) == (true, None), "{since:?}");
    }
    Ok(())
}
