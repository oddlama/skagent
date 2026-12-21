//! Receipt and clipboard transitions, with no GUI clock.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use skagent_pinentry::interaction::{Control, FEEDBACK, Interaction};
use std::time::Duration;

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
