//! Receipt and clipboard transitions, with no GUI clock.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Context as _, Result};
use skagent_pinentry::interaction::{Control, FEEDBACK, Interaction};
use skagent_pinentry::{
    answers::Answers,
    fixtures,
    interaction::{Details, Focus, Shortcut, leave_on_cancel, tab},
    screen::Screen,
};
use std::time::Duration;

fn screen(name: &str) -> Result<Screen> {
    Ok(Screen::of(
        &fixtures::fixture(name).context("fixture missing")?.state,
    ))
}

#[test]
fn first_tab_skips_only_a_real_slot() -> Result<()> {
    for name in [
        "pin",
        "touch",
        "no-key-known",
        "timeout",
        "signed",
        "locked",
    ] {
        let screen = screen(name)?;
        let first = tab(&screen, false, false, None, true);
        let last = tab(&screen, false, false, None, false);
        if screen.has_details() {
            assert_eq!(first, Some(Focus::Details), "{name}");
        }
        if screen.close == skagent_pinentry::screen::Close::Cancel {
            assert_eq!(last, Some(Focus::Close), "{name}");
        }
        assert_eq!(
            tab(
                &screen,
                false,
                false,
                tab(&screen, false, false, first, true),
                false
            ),
            first,
            "{name}"
        );
    }
    assert_eq!(
        tab(&screen("pin")?, true, false, None, true),
        Some(Focus::Submit)
    );
    let host = screen("pin-host-key")?;
    assert_eq!(
        tab(&host, false, true, None, false),
        Some(Focus::Copy(Control::Fingerprint(0)))
    );
    assert_eq!(tab(&host, false, false, None, false), Some(Focus::Close));
    Ok(())
}

#[test]
fn modifier_chords_never_rearm_before_release() {
    let mut shortcut = Shortcut::Idle;
    for last_is_shortcut in [false, true] {
        assert!(!shortcut.changed(true, false));
        assert!(!shortcut.changed(false, false));
        assert!(!shortcut.changed(last_is_shortcut, false));
        assert!(!shortcut.changed(false, true));
    }
    assert!(!shortcut.changed(true, false));
    shortcut.interrupt();
    assert!(!shortcut.changed(false, true));
    assert!(!shortcut.changed(true, false));
    assert!(shortcut.changed(false, true));
}

#[test]
fn a_swap_clears_details_and_preview_cancel_always_leaves() -> Result<()> {
    let mut details = Details {
        open: true,
        shortcut: Shortcut::Armed,
    };
    let pin = screen("pin")?;
    details.transition(&pin, false);
    assert!(details.open);
    details.transition(&pin, true);
    assert!(!details.open && !details.shortcut.changed(false, true));
    for name in ["queue", "pair", "pair-unnamed"] {
        let fixture = fixtures::fixture(name).context("fixture missing")?;
        let ends = fixture.state.cancel_ends_request();
        let waiting = !fixture.waiting.is_empty();
        assert!(leave_on_cancel(Answers::Preview, ends, waiting));
        assert!(!leave_on_cancel(Answers::Agent, ends, waiting));
    }
    Ok(())
}

#[test]
fn a_reader_can_pause_dismissal_but_not_handoff() {
    let mut screen = Interaction::default();
    let seconds = Duration::from_secs;
    screen.hover(true, seconds(1));
    assert_eq!(
        screen.remaining(seconds(12), seconds(5), false),
        Some(seconds(4))
    );
    assert_eq!(
        screen.remaining(seconds(2), seconds(5), true),
        Some(seconds(3))
    );
    assert_eq!(screen.remaining(seconds(5), seconds(5), true), None);
    screen.hover(false, seconds(12));
    assert_eq!(
        screen.remaining(seconds(15), seconds(5), false),
        Some(seconds(1))
    );
    assert_eq!(screen.remaining(seconds(16), seconds(5), false), None);
}

#[test]
fn only_the_last_control_on_this_screen_confirms() {
    let mut screen = Interaction::default();
    screen.copied(Control::Fingerprint(0), Duration::ZERO);
    screen.copied(Control::Fingerprint(1), Duration::ZERO);
    assert_eq!(
        screen.feedback(Duration::ZERO),
        Some(Control::Fingerprint(1))
    );
    assert_eq!(screen.feedback(FEEDBACK), None);
    screen.copied(Control::Command, FEEDBACK);
    assert_eq!(Interaction::default().feedback(Duration::ZERO), None);
}
