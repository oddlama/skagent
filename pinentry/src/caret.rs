//! When the PIN field's caret is drawn. It is there only while the popup
//! has the keyboard: what tells the user that what they type goes here.
//! It blinks like a desktop's text caret, starts each blink shown (on a
//! new screen, a key, the keyboard coming back), and stays still after a
//! while without a key, as GNOME's does, so a popup left alone doesn't
//! blink on forever. Where the desktop says how its caret blinks, or that
//! it shows no animations, this one does the same.

use std::time::Duration;

/// How long the caret is shown, and then hidden, in a blink.
pub const BLINK: Duration = Duration::from_millis(530);

/// How long after the last key, or the screen, the caret keeps blinking.
pub const STILL_AFTER: Duration = Duration::from_secs(10);

/// The shortest and longest half of a blink a desktop may ask for.
const HALF: (Duration, Duration) = (Duration::from_millis(50), Duration::from_millis(1250));

/// The longest a desktop may have the caret blink after the last key.
const LONGEST_BLINKING: Duration = Duration::from_secs(3600);

/// How the caret blinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blink {
    /// Shown, then hidden, this long each; `None`: it doesn't blink.
    pub half: Option<Duration>,
    /// How long after the last key it keeps blinking.
    pub stops_after: Duration,
}

impl Default for Blink {
    fn default() -> Self {
        Self {
            half: Some(BLINK),
            stops_after: STILL_AFTER,
        }
    }
}

impl Blink {
    /// Shown, and never drawn anew for itself: `--steady-caret`, previews.
    pub const STEADY: Self = Self {
        half: None,
        stops_after: Duration::ZERO,
    };

    /// As GNOME's settings say (`org.gnome.desktop.interface`, through the
    /// desktop portal), each where the desktop has it: `cursor-blink`,
    /// `cursor-blink-time` (a whole blink, shown and hidden, in
    /// milliseconds), `cursor-blink-timeout` (in seconds) and
    /// `enable-animations`, which off stops the blinking too. What it
    /// doesn't say stays as by default; values out of GNOME's ranges are
    /// brought into them.
    #[must_use]
    pub fn of_desktop(
        blink: Option<bool>,
        time_ms: Option<i32>,
        timeout_s: Option<i32>,
        animations: Option<bool>,
    ) -> Self {
        if blink == Some(false) || animations == Some(false) {
            return Self::STEADY;
        }
        let default = Self::default();
        let half = time_ms
            .and_then(|time| u64::try_from(time).ok())
            .map_or(BLINK, |time| {
                Duration::from_millis(time.div_ceil(2)).clamp(HALF.0, HALF.1)
            });
        let stops_after = timeout_s
            .and_then(|timeout| u64::try_from(timeout).ok())
            .map_or(default.stops_after, |timeout| {
                Duration::from_secs(timeout).clamp(Duration::from_secs(1), LONGEST_BLINKING)
            });
        Self {
            half: Some(half),
            stops_after,
        }
    }
}

/// Whether the caret is drawn `since` it last restarted, blinking as
/// `blink` says, and how long until that changes, if it does.
#[must_use]
pub fn caret(since: Duration, blink: Blink) -> (bool, Option<Duration>) {
    let Some(half) = blink.half.filter(|_| since < blink.stops_after) else {
        return (true, None);
    };
    let half = half.as_millis().max(1);
    let elapsed = since.as_millis();
    let blinks = elapsed.checked_div(half).unwrap_or_default();
    let shown = blinks.is_multiple_of(2);
    let next = blinks
        .saturating_add(1)
        .saturating_mul(half)
        .saturating_sub(elapsed);
    let next = Duration::from_millis(u64::try_from(next).unwrap_or(u64::MAX));
    // The last blink ends shown, and stays.
    let until_still = blink.stops_after.saturating_sub(since);
    (shown, Some(next.min(until_still)))
}
