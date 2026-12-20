//! The PIN field's caret: when it is drawn while the popup has the
//! keyboard, and how it follows the desktop.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::time::Duration;

use anyhow::{Result, ensure};
use skagent_pinentry::caret::{BLINK, Blink, STILL_AFTER, caret};

fn millis(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// It starts shown, blinks, and says when it changes next.
#[test]
fn the_caret_blinks_starting_shown() -> Result<()> {
    let blink = Blink::default();
    ensure!(caret(Duration::ZERO, blink) == (true, Some(BLINK)));
    ensure!(caret(millis(100), blink) == (true, Some(millis(430))));
    ensure!(caret(BLINK, blink) == (false, Some(BLINK)));
    ensure!(caret(millis(800), blink) == (false, Some(millis(260))));
    ensure!(caret(millis(1060), blink) == (true, Some(BLINK)));
    Ok(())
}

/// A while after the last key it stays shown, and nothing more is drawn.
#[test]
fn the_caret_stands_still_after_a_while() -> Result<()> {
    let blink = Blink::default();
    ensure!(caret(STILL_AFTER, blink) == (true, None));
    ensure!(caret(Duration::from_secs(60), blink) == (true, None));
    // Its last blink ends where it stands still, shown.
    let (_, next) = caret(STILL_AFTER.saturating_sub(millis(100)), blink);
    ensure!(next == Some(millis(100)), "{next:?}");
    Ok(())
}

/// A steady caret is shown and never drawn anew for itself.
#[test]
fn a_steady_caret_never_blinks() -> Result<()> {
    for since in [Duration::ZERO, BLINK, millis(800), STILL_AFTER] {
        ensure!(caret(since, Blink::STEADY) == (true, None), "{since:?}");
    }
    Ok(())
}

/// It blinks as the desktop's settings say: a whole blink of
/// `cursor-blink-time`, for `cursor-blink-timeout` seconds; not at all with
/// `cursor-blink` or animations off. What the desktop doesn't say stays as
/// by default, and values out of GNOME's ranges are brought into them.
#[test]
fn the_caret_blinks_as_the_desktop_says() -> Result<()> {
    ensure!(Blink::of_desktop(None, None, None, None) == Blink::default());
    let gnome = Blink::of_desktop(Some(true), Some(1200), Some(10), Some(true));
    ensure!(gnome.half == Some(millis(600)) && gnome.stops_after == Duration::from_secs(10));
    ensure!(caret(millis(700), gnome) == (false, Some(millis(500))));
    ensure!(Blink::of_desktop(Some(false), Some(1200), None, None) == Blink::STEADY);
    // Reduced motion: no blinking either.
    ensure!(Blink::of_desktop(Some(true), None, None, Some(false)) == Blink::STEADY);
    let odd = Blink::of_desktop(None, Some(-5), Some(0), None);
    ensure!(odd.half == Some(BLINK) && odd.stops_after == Duration::from_secs(1));
    let slow = Blink::of_desktop(None, Some(100_000), Some(i32::MAX), None);
    ensure!(slow.half == Some(millis(1250)) && slow.stops_after == Duration::from_secs(3600));
    Ok(())
}
