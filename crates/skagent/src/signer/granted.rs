//! Grants to sign without a touch (`skagent_core::touchless`) as the user sees
//! them: a standing notification while one runs, which counts what it
//! signed and has a button to stop it, like an unlock's (design v7.2's
//! answer to "seeing a grant later": one thing means that something signs
//! without asking right now). The grant itself lives on its PIN
//! ([`skagent_core::pin_cache::PinCache::grant`]).

use std::time::Instant;

use tokio::sync::{mpsc, watch};

use super::Signer;
use super::indicator::{Indicator, STOP, Showing, Words};
use crate::notify::Answer;
use skagent_core::display::{self, MAX_COMMENT_CHARS};
use skagent_core::pin_cache::{CredentialKey, GrantProgress};

/// A grant that just began: for whoever shows it.
#[derive(Debug)]
pub struct NewGrant {
    /// The credential whose PIN it lives on.
    key: CredentialKey,
    /// The key's name.
    name: String,
    /// What it does. Closed when its PIN goes.
    progress: watch::Receiver<GrantProgress>,
}

impl Showing for GrantProgress {
    fn over(&self) -> bool {
        self.ended.is_some()
    }

    fn worth(&self, shown: bool) -> bool {
        // While it runs, always: nothing else reminds of a key that signs
        // without a touch. Its end, if its running was shown.
        self.ended.is_none() || shown
    }
}

/// "3 logins and 1 signature", "nothing yet".
fn signed(progress: &GrantProgress) -> String {
    let counted = |count: u64, one: &str, many: &str| match count {
        1 => format!("1 {one}"),
        count => format!("{count} {many}"),
    };
    match (progress.logins, progress.data) {
        (0, 0) => "Nothing".to_owned(),
        (logins, 0) => counted(logins, "login", "logins"),
        (0, data) => counted(data, "signature", "signatures"),
        (logins, data) => format!(
            "{} and {}",
            counted(logins, "login", "logins"),
            counted(data, "signature", "signatures")
        ),
    }
}

/// What the notification of the grant for the key `name` says of `now`.
fn grant_words(name: &str, now: GrantProgress) -> Words {
    if let Some(reason) = now.ended {
        return Words {
            summary: format!("{name} takes a touch again"),
            body: format!("Ended: {reason}. {} signed without a touch.", signed(&now)),
        };
    }
    let left = now.ends_at.saturating_duration_since(Instant::now());
    // Never less than what is left.
    let seconds = left
        .as_secs()
        .saturating_add(u64::from(left.subsec_nanos() > 0));
    Words {
        summary: format!("{name} signs {} without a touch", now.covers),
        body: format!(
            "{} signed without a touch. Ends in {} at most, when you lock the screen, or when \
             the security key is unplugged.",
            signed(&now),
            display::about(seconds)
        ),
    }
}

impl Signer {
    /// The same signer, telling `grants` of every grant that begins, for
    /// its notification ([`Signer::watch_grant`]).
    #[must_use]
    pub fn with_grant_notifications(mut self, grants: mpsc::UnboundedSender<NewGrant>) -> Self {
        self.grants = Some(grants);
        self
    }

    /// A grant of the key `name` began on the PIN of `key`: whoever shows
    /// grants hears of it.
    pub(super) fn grant_started(
        &self,
        key: CredentialKey,
        name: &str,
        progress: watch::Receiver<GrantProgress>,
    ) {
        if let Some(grants) = &self.grants {
            let name = display::plain(name, MAX_COMMENT_CHARS);
            // Nobody listens any more: the agent ends.
            let _gone = grants.send(NewGrant {
                key,
                name,
                progress,
            });
        }
    }

    /// Shows `grant` in a standing notification until it ends, stops it
    /// when the user says so, and logs its end.
    pub async fn watch_grant(&self, grant: NewGrant) {
        let NewGrant {
            key,
            name,
            mut progress,
        } = grant;
        let mut indicator = Indicator::new(self.standing_notifier.clone());
        loop {
            let now = *progress.borrow_and_update();
            indicator.update(now, |now| grant_words(&name, now)).await;
            if let Some(reason) = now.ended {
                tracing::info!(
                    key = name,
                    logins = now.logins,
                    data = now.data,
                    %reason,
                    "the grant ended; the key's next signature takes a touch"
                );
                indicator.close().await;
                return;
            }
            let (held_back, refresh_at) = (indicator.held_back(now), indicator.refresh_at());
            tokio::select! {
                changed = progress.changed() => {
                    if changed.is_err() {
                        // Gone without a word: the agent ends.
                        indicator.close().await;
                        return;
                    }
                }
                answer = indicator.answer() => match answer {
                    Answer::Action(action) if action == STOP => {
                        self.state.lock().await.cache.stop_grant(&key);
                    }
                    // Not a button of this notification's.
                    Answer::Action(_) => indicator.shown_again(),
                    Answer::Gone => {}
                },
                () = tokio::time::sleep_until(refresh_at), if held_back => {}
            }
        }
    }
}
