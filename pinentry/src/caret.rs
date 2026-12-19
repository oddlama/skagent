//! When the PIN field's caret is drawn. It is there only while the popup
//! has the keyboard: what tells the user that what they type goes here.
//! It blinks like a desktop's text caret, starts each blink shown (on a
//! new screen, a key, the keyboard coming back), and stays still after a
//! while without a key, as GNOME's does, so a popup left alone doesn't
//! blink on forever.

use std::time::Duration;

/// How long the caret is shown, and then hidden, in a blink.
pub const BLINK: Duration = Duration::from_millis(530);

/// How long after the last key, or the screen, the caret keeps blinking.
pub const STILL_AFTER: Duration = Duration::from_secs(10);

/// Whether the caret is drawn `since` it last restarted, and how long
/// until that changes, if it does. `steady`: it doesn't blink at all
/// (`--steady-caret`, for screenshots).
#[must_use]
pub fn caret(since: Duration, steady: bool) -> (bool, Option<Duration>) {
    if steady || since >= STILL_AFTER {
        return (true, None);
    }
    let blink = BLINK.as_millis().max(1);
    let elapsed = since.as_millis();
    let blinks = elapsed.checked_div(blink).unwrap_or_default();
    let shown = blinks.is_multiple_of(2);
    let next = blinks
        .saturating_add(1)
        .saturating_mul(blink)
        .saturating_sub(elapsed);
    let next = Duration::from_millis(u64::try_from(next).unwrap_or(u64::MAX));
    // The last blink ends shown, and stays.
    let until_still = STILL_AFTER.saturating_sub(since);
    (shown, Some(next.min(until_still)))
}
