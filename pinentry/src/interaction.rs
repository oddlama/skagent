//! Per-screen interactions driven by elapsed time, independent of GPUI and the PIN.

use std::time::Duration;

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
