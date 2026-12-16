//! A standing notification for something that runs on without a touch (a
//! batch, an unlocked key): there while it runs, saying what it did, with a
//! button to stop it; once it is over, it says why, and stays for a while.

use std::sync::Arc;
use std::time::Duration;

use crate::notify::{Answer, Notifier, Standing};

/// The key of the button that stops what a notification shows.
pub(super) const STOP: &str = "stop";

/// The least time between two updates of a notification: a command can
/// decrypt hundreds of files a second, sign as many logins.
const REFRESH: Duration = Duration::from_millis(500);

/// What a notification shows: something that runs, and then is over.
pub(super) trait Showing: Copy + PartialEq {
    /// Whether it is over: shown once more, without the button, and never
    /// held back.
    fn over(&self) -> bool;
    /// Whether it is worth a notification, `shown` whether one is shown
    /// already.
    fn worth(&self, shown: bool) -> bool;
}

/// The words of a notification.
pub(super) struct Words {
    pub(super) summary: String,
    pub(super) body: String,
}

/// The notification of one thing that runs.
pub(super) struct Indicator<P> {
    notifier: Option<Arc<Notifier>>,
    standing: Option<Standing>,
    /// What it shows.
    shows: Option<P>,
    /// Nothing more is shown: the user closed the notification, or there
    /// is no way to show one.
    gone: bool,
    /// When an update may be shown again.
    refresh_at: tokio::time::Instant,
}

impl<P: Showing> Indicator<P> {
    pub(super) fn new(notifier: Option<Arc<Notifier>>) -> Self {
        Self {
            gone: notifier.is_none(),
            notifier,
            standing: None,
            shows: None,
            refresh_at: tokio::time::Instant::now(),
        }
    }

    /// Whether `now` is something to show that isn't shown.
    fn outdated(&self, now: P) -> bool {
        !self.gone && now.worth(self.shows.is_some()) && self.shows != Some(now)
    }

    /// Whether `now` waits to be shown until [`Indicator::refresh_at`].
    pub(super) fn held_back(&self, now: P) -> bool {
        self.outdated(now) && !now.over() && tokio::time::Instant::now() < self.refresh_at
    }

    /// When what is held back may be shown.
    pub(super) fn refresh_at(&self) -> tokio::time::Instant {
        self.refresh_at
    }

    /// Shows `now` in the words `words` gives for it, unless that is shown,
    /// not worth showing, or it was updated a moment ago.
    pub(super) async fn update(&mut self, now: P, words: impl FnOnce(P) -> Words) {
        if !self.outdated(now) || self.held_back(now) {
            return;
        }
        if self.standing.is_none()
            && let Some(notifier) = &self.notifier
        {
            self.standing = notifier.standing(&[(STOP, "Stop")]).await;
        }
        let Some(standing) = &mut self.standing else {
            self.gone = true;
            return;
        };
        let Words { summary, body } = words(now);
        if standing.show(&summary, &body, !now.over()).await {
            self.shows = Some(now);
            self.refresh_at = tokio::time::Instant::now()
                .checked_add(REFRESH)
                .unwrap_or(self.refresh_at);
        } else {
            self.gone = true;
        }
    }

    /// Waits for what the user does with the notification. Doesn't return
    /// while there is none.
    pub(super) async fn answer(&mut self) -> Answer {
        // Also after it is gone: some services say that a notification is
        // closed before they say which of its buttons was pressed.
        let Some(standing) = &mut self.standing else {
            return std::future::pending().await;
        };
        let answer = standing.answer().await;
        // Whoever pressed a button gets to see what came of it.
        self.gone = answer == Answer::Gone;
        answer
    }

    /// A button that isn't this notification's was pressed: the press was
    /// the end of it all the same, and it is shown again.
    pub(super) fn shown_again(&mut self) {
        self.shows = None;
    }

    /// What it showed is over for good. A notification that runs goes with
    /// it; one that says why it ended stays for its while.
    pub(super) async fn close(self) {
        if let Some(standing) = self.standing
            && self.shows.is_some_and(|shown| !shown.over())
            && !self.gone
        {
            standing.close().await;
        }
    }
}
