//! Consent immediately before an attempt. Never carry a decision across retries.
use super::{
    ConfirmRequest, Consent, Granted, Instant, Job, Notification, PinPrompt, PinSource, PopupGrant,
    PopupSession, Result, Running, Scope, Shown, Signer, TOUCH_TIMEOUT_HINT, Touchless, bail,
    millis, shown_scope, with_grant,
};

/// The authorization behind the presence flag for this attempt alone.
#[derive(Clone, Copy)]
enum PresenceDecision {
    /// A live batch or a grant on the cached PIN already covers the request.
    Covered,
    /// The user entered a PIN after seeing this grant.
    Typed(Scope),
    /// Touch required; the optional grant is contingent on presentation.
    Touch(Option<Scope>),
}

impl PresenceDecision {
    fn requires_touch(self) -> bool {
        matches!(self, Self::Touch(_))
    }
    fn grant(self) -> Option<Scope> {
        match self {
            Self::Covered => None,
            Self::Typed(scope) => Some(scope),
            Self::Touch(scope) => scope,
        }
    }
}

impl Signer {
    /// Whether the user sees what the touch of `running` grants beyond its
    /// request before they touch. In the popup they do: its touch screen
    /// names it, and the key isn't asked before the popup said `SHOWN`. A
    /// PIN they typed was asked for with it. With a cached PIN, the
    /// configured prompt asks them to confirm it. A notification doesn't
    /// count: it may never show.
    ///
    /// Returns `false` only where nothing can show it: no prompt at all.
    /// The request is an ordinary one then.
    ///
    /// # Errors
    ///
    /// Returns [`crate::prompt::Declined`] if the user doesn't confirm, and
    /// another error if the prompt fails or the request is revoked: the
    /// request ends, it isn't tried without the grant.
    async fn confirm_grant<J: Job>(
        &self,
        running: &Running<'_, J>,
        in_popup: bool,
        source: &PinSource,
    ) -> Result<bool> {
        let job = running.job;
        // In the popup, only what its screens say: a grant without a card
        // is no grant.
        if in_popup {
            return Ok(job.grant().is_some());
        }
        // The prompt it was typed into said what the touch grants.
        if matches!(source, PinSource::User(..)) {
            return Ok(true);
        }
        let Some(prompt) = self.prompt() else {
            tracing::info!(
                key = %job.description().described,
                "no prompt can show what this touch is for: it is an ordinary one"
            );
            return Ok(false);
        };
        self.confirm_in(prompt, running, &job.purpose()).await?;
        Ok(true)
    }

    /// Makes sure the user saw what `running` warns of before they touch
    /// ([`Job::warning`]): a PIN they typed was asked for with it, and the
    /// popup's touch screen says it (the key isn't asked before it is on
    /// the screen, and Esc ends the request); with a cached PIN, the
    /// configured prompt asks them to confirm it. Without a prompt the
    /// touch notification says it, the only place left.
    ///
    /// # Errors
    ///
    /// Returns an error where [`Signer::confirm_grant`] does: a no ends the
    /// request.
    async fn confirm_warning<J: Job>(
        &self,
        running: &Running<'_, J>,
        in_popup: bool,
        source: &PinSource,
    ) -> Result<()> {
        let job = running.job;
        if in_popup || matches!(source, PinSource::User(..)) {
            return Ok(());
        }
        let Some(prompt) = self.prompt() else {
            tracing::info!(
                key = %job.description().described,
                "no prompt can show the warning: only the touch notification says it"
            );
            return Ok(());
        };
        self.confirm_in(prompt, running, &job.purpose()).await
    }

    /// Asks the user in `prompt` to confirm `purpose` for `running`'s key.
    ///
    /// # Errors
    ///
    /// Returns [`crate::prompt::Declined`] if they don't, and another error
    /// if the prompt fails or the request is revoked meanwhile.
    async fn confirm_in<J: Job>(
        &self,
        prompt: &PinPrompt,
        running: &Running<'_, J>,
        purpose: &str,
    ) -> Result<()> {
        let job = running.job;
        let request = ConfirmRequest {
            key: job.description().described,
            purpose,
        };
        tokio::select! {
            biased;
            () = running.ticket.revoked() => bail!("the confirmation was cancelled by PIN eviction or key removal"),
            confirmed = prompt.confirm(&request) => confirmed?,
        }
        tracing::info!(key = %job.description().described, %purpose, "the user confirmed");
        Ok(())
    }

    /// What the user agrees to with this attempt, right before the security
    /// key is asked: what a batch's touch grants ([`Signer::confirm_grant`]),
    /// whether there is a touch at all and what it grants
    /// ([`Signer::touchless`]). The security key blinks once the user was
    /// told what for: the touch is shown, and its notification comes back
    /// with it, to last while the key waits.
    pub(super) async fn consent<J: Job>(
        &self,
        running: &Running<'_, J>,
        session: Option<&mut PopupSession>,
        source: &PinSource,
        again: bool,
    ) -> Result<(Consent, Option<Notification>)> {
        let job = running.job;
        let in_popup = session.is_some();
        if job.warning().is_some() {
            self.confirm_warning(running, in_popup, source).await?;
        }
        let batch = job.grant().is_some() && self.confirm_grant(running, in_popup, source).await?;
        let decision = self.touchless(running, in_popup, source).await?;
        let touch = decision.requires_touch();
        let mut touchless = decision.grant();
        // What the popup's touch screen says the touch grants: for as long
        // as the cached PIN lasts. A grant it can't say isn't given.
        let mut shown = None;
        if in_popup
            && touch
            && let Some(offers) = touchless
        {
            let lasts = self
                .state
                .lock()
                .await
                .cache
                .lasts(&running.key, Instant::now());
            shown = lasts.map(|lasts| PopupGrant {
                what: Granted::NoTouch {
                    scope: shown_scope(offers),
                },
                lasts_ms: millis(lasts),
            });
            touchless = touchless.filter(|_| shown.is_some());
        }
        // What the job's touch grants: the touch screen says it, the touch
        // agrees ([`Signer::confirm_grant`]).
        if in_popup && batch && shown.is_none() {
            shown = job.grant();
        }
        let notification = if touch {
            tokio::select! {
                biased;
                () = running.ticket.revoked() => bail!("the request was cancelled by PIN eviction or key removal"),
                shown = self.show_touch(running, session, again, shown) => shown?,
            }
        } else {
            tracing::info!(key = %job.description().described, "{} without a touch, as the user granted", job.description().doing);
            None
        };
        Ok((
            Consent {
                batch,
                touch,
                touchless,
                receipt: None,
            },
            notification,
        ))
    }

    /// Whether `running` asks for a touch, and what the user grants with
    /// it (see [`skagent_core::touchless`]). None where a grant covers the request.
    /// Else a touch, which grants what the key offers if the user saw that:
    /// a PIN they typed was asked for with it, and with a cached PIN the
    /// configured prompt asks them to confirm it, or the popup's touch
    /// screen says it (`docs/pinentry.md`, design v7.2): there the touch is
    /// the agreement.
    ///
    /// # Errors
    ///
    /// Returns [`crate::prompt::Declined`] if the user doesn't confirm, and
    /// another error if the prompt fails or the request is revoked: the
    /// request ends, it isn't signed with a touch instead.
    async fn touchless<J: Job>(
        &self,
        running: &Running<'_, J>,
        in_popup: bool,
        source: &PinSource,
    ) -> Result<PresenceDecision> {
        let job = running.job;
        if job.granted_by_batch() {
            return Ok(PresenceDecision::Covered);
        }
        let Some(Touchless { needs, offers }) = job.touchless() else {
            return Ok(PresenceDecision::Touch(None));
        };
        match source {
            PinSource::Cache(_, granted) if granted.covers(needs) => Ok(PresenceDecision::Covered),
            // The prompt it was typed into said what it grants (the popup's
            // PIN screen too): decided there, not again, so what the user
            // agreed to is what happens.
            PinSource::User(_, Some(offered)) => Ok(PresenceDecision::Typed(*offered)),
            PinSource::User(_, None) | PinSource::None => Ok(PresenceDecision::Touch(None)),
            PinSource::Cache(..) => {
                // Nothing to agree to for a grant that can't be kept.
                let grantable = self.state.lock().await.grantable(job);
                if !grantable {
                    return Ok(PresenceDecision::Touch(None));
                }
                // The popup's touch screen says what the touch grants, and
                // the key isn't asked before it is on the screen.
                if in_popup {
                    return Ok(PresenceDecision::Touch(Some(offers)));
                }
                let Some(prompt) = self.prompt() else {
                    return Ok(PresenceDecision::Touch(None));
                };
                let purpose = with_grant(&job.purpose(), offers);
                self.confirm_in(prompt, running, &purpose).await?;
                Ok(PresenceDecision::Touch(Some(offers)))
            }
        }
    }

    /// Tells the user to touch the key: in the popup, which has it on the
    /// screen when this returns, or with a desktop notification that lasts
    /// until the returned guard is dropped.
    async fn show_touch<J: Job>(
        &self,
        running: &Running<'_, J>,
        session: Option<&mut PopupSession>,
        again: bool,
        grant: Option<PopupGrant>,
    ) -> Result<Option<Notification>> {
        let job = running.job;
        if let Some(session) = session {
            session
                .show_visibly(Shown::Touch {
                    key: job.description().key.clone(),
                    request: job.popup_request(),
                    security_key: running.security_key.clone(),
                    timeout_ms: millis(TOUCH_TIMEOUT_HINT),
                    again,
                    grant,
                    warning: job.warning(),
                })
                .await?;
            return Ok(None);
        }
        Ok(self.notifier().map(|notifier| {
            notifier.show(
                "Touch your security key",
                &format!("{}: {}", job.description().name, job.purpose()),
            )
        }))
    }
}
