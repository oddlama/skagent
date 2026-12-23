//! Per-screen interactions driven by elapsed time, independent of GPUI and the PIN.

use std::time::Duration;

use crate::answers::Answers;
use crate::screen::{Close, Screen, Slot};

/// The keyboard target. Before Tab, an actionable slot has implicit focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    /// The PIN field, retry or close button.
    Slot,
    /// A nonempty PIN's submit button.
    Submit,
    /// Toggle the list of details.
    Details,
    /// Cancel the request.
    Close,
    /// Copy the corresponding public text.
    Copy(Control),
}

/// One Tab or Shift-Tab on a screen, skipping empty submit and hidden cards.
#[must_use]
pub fn tab(
    screen: &Screen,
    typed: bool,
    card: bool,
    current: Option<Focus>,
    forward: bool,
) -> Option<Focus> {
    let mut order = Vec::new();
    match screen.slot {
        Slot::Pin { .. } if typed => order.extend([Focus::Slot, Focus::Submit]),
        Slot::Pin { .. } | Slot::TryAgain | Slot::Close => order.push(Focus::Slot),
        Slot::None | Slot::Touch { .. } | Slot::Plug { .. } | Slot::Looking { .. } => {}
    }
    if screen.has_details() {
        order.push(Focus::Details);
    }
    if screen.close == Close::Cancel {
        order.push(Focus::Close);
    }
    if card {
        if let Some(note) = &screen.note {
            if note.copy.is_some() {
                order.push(Focus::Copy(Control::Command));
            }
        } else {
            order.extend(
                (0..screen.card.len()).map(|index| Focus::Copy(Control::Fingerprint(index))),
            );
        }
    }
    let now = order
        .iter()
        .position(|item| *item == current.unwrap_or(Focus::Slot));
    match (now, forward) {
        (None, true) => order.first(),
        (None | Some(0), false) => order.last(),
        (Some(at), true) => order.get(at.saturating_add(1)).or_else(|| order.first()),
        (Some(at), false) => order.get(at.saturating_sub(1)),
    }
    .copied()
}

/// A preview has no agent to advance an optional step or a simulated queue.
#[must_use]
pub fn leave_on_cancel(answers: Answers, ends: bool, waiting: bool) -> bool {
    answers == Answers::Preview || (ends && !waiting)
}

/// Only an uninterrupted press of the configured modifier toggles Details.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Shortcut {
    /// No modifiers down.
    #[default]
    Idle,
    /// The configured modifier is down by itself.
    Armed,
    /// Ignore the chord until every modifier is up.
    Disqualified,
}

impl Shortcut {
    /// A non-modifier key or a changed request interrupts a press.
    pub fn interrupt(&mut self) {
        if *self == Self::Armed {
            *self = Self::Disqualified;
        }
    }

    /// Returns true on the release of a lone configured modifier.
    pub fn changed(&mut self, alone: bool, none: bool) -> bool {
        let toggle = none && *self == Self::Armed;
        *self = if none {
            Self::Idle
        } else if alone && *self != Self::Disqualified {
            Self::Armed
        } else {
            Self::Disqualified
        };
        toggle
    }
}

/// Details may carry over within a request, never over a swap or a warning.
#[derive(Debug, Default)]
pub struct Details {
    /// Whether the summary is replaced with details.
    pub open: bool,
    /// Tracks the press until the modifiers are released.
    pub shortcut: Shortcut,
}

impl Details {
    /// A new screen has been selected for display.
    pub fn transition(&mut self, screen: &Screen, swapped: bool) {
        self.open &= !swapped && screen.has_details() && screen.message.is_none();
        if swapped {
            self.shortcut.interrupt();
        }
    }
}

/// Which copy button received a click on this screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// A host in presentation order.
    Fingerprint(usize),
    /// The suggested command on the note.
    Command,
}

/// Life of a displayed screen. Replacing it resets both hover and copy feedback.
#[derive(Default, Debug)]
pub struct Interaction {
    paused: Duration,
    entered: Option<Duration>,
    copied: Option<(Control, Duration)>,
}

/// Time the clicked button displays its confirmation.
pub const FEEDBACK: Duration = Duration::from_millis(1500);

impl Interaction {
    /// Time actually spent counting down. A queued prompt has a real display
    /// deadline; only self-dismissal is paused by hovering.
    #[must_use]
    pub fn counted(&self, elapsed: Duration, pending: bool) -> Duration {
        if pending {
            return elapsed;
        }
        self.entered.unwrap_or(elapsed).saturating_sub(self.paused)
    }

    /// Next wakeup, or `None` if the next state can be shown now.
    #[must_use]
    pub fn remaining(
        &self,
        elapsed: Duration,
        linger: Duration,
        pending: bool,
    ) -> Option<Duration> {
        let left = linger.saturating_sub(self.counted(elapsed, pending));
        if !pending && self.entered.is_some() {
            Some(left.max(Duration::from_millis(100)))
        } else {
            (!left.is_zero()).then_some(left)
        }
    }

    /// The pointer entered or left the receipt.
    pub fn hover(&mut self, over: bool, elapsed: Duration) {
        match (over, self.entered) {
            (true, None) => self.entered = Some(elapsed),
            (false, Some(start)) => {
                self.paused = self.paused.saturating_add(elapsed.saturating_sub(start));
                self.entered = None;
            }
            _ => {}
        }
    }

    /// Starts feedback on one button only.
    pub fn copied(&mut self, control: Control, elapsed: Duration) {
        self.copied = Some((control, elapsed));
    }

    /// Which button should still show the check mark.
    #[must_use]
    pub fn feedback(&self, elapsed: Duration) -> Option<Control> {
        self.copied
            .filter(|(_, start)| elapsed.saturating_sub(*start) < FEEDBACK)
            .map(|(control, _)| control)
    }
}
