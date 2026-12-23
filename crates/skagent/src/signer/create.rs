//! What creating an age identity or a derived SSH key asks of a security
//! key, before and while it makes what it makes. Neither has a credential
//! to route by yet: the security key is picked like `skagent load` picks
//! it, unlocked like a load unlocks it (the PIN, asked again in the popup
//! after a wrong one, checked by a listing that takes no touch and drops
//! the key's cached PINs when it rejects one) and paired with like any key
//! a typed PIN just worked on. Then the touches, each asked for once the
//! user was told what for.

use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use skagent_fido::PairingCredential;
use skagent_popup::{Key, Mistake, Request, SecurityKey, State as Shown};
use skagent_secret::SecretBuffer;

use super::{
    Signer, SigningTicket, TOUCH_TIMEOUT_HINT, TriesLeft, WaitingFor, error_kind, popup_cancelled,
    select_in_popup, with_tries_left,
};
use crate::cancel::{DeviceInterrupt, Ended};
use crate::device::Present as _;
use crate::popup::{CancelledInPopup, PopupSession};
use crate::prompt::PinRequest;
use crate::routing::RoutedDevice;
use skagent_core::device::DeviceIdentity;
use skagent_fido::ErrorKind;

/// What is created, or recovered, for the PIN prompt and the popup.
pub(super) struct Creating<'a> {
    /// As the popup shows it.
    pub(super) request: Request,
    /// For the configured prompt and errors: "a new age identity".
    pub(super) what: &'a str,
    /// What is done with it, for errors: "creating".
    pub(super) doing: &'a str,
    /// The same, done: "created".
    pub(super) done: &'a str,
    /// Which security key is wanted, after "The one": "to create a new age
    /// identity on".
    pub(super) wanted: &'a str,
    /// What the PIN is for, there: "create it (the key blinks twice)".
    pub(super) purpose: &'a str,
}

/// A security key unlocked to create something on.
pub(super) struct Opened<T> {
    /// The security key.
    pub(super) routed: RoutedDevice,
    /// The PIN it accepted.
    pub(super) pin: SecretBuffer,
    /// What the listing that checked the PIN found.
    pub(super) listed: T,
    /// skagent's pairing with the security key, if it found or made one.
    pub(super) pairing: Option<PairingCredential>,
}

/// What a device operation run while creating takes and gives back.
type Operation<T> =
    dyn Fn(&mut skagent_fido::Device, &SecretBuffer) -> Result<T> + Send + Sync + 'static;

impl Signer {
    /// Picks the security key to create `creating` on, asks for its PIN
    /// and checks it with `list`, which takes the PIN and no touch: in a
    /// worker that a revocation, a cancel in the popup or a dropped request
    /// cancels. A PIN the key rejects drops every PIN cached for it; in the
    /// popup the user types it again, else the request fails, as a load
    /// does. Then, if `goes_on` says that the listing lets something of
    /// ours go on the key, pairs with it, which may take a touch of its
    /// own: a request that is refused next changes nothing on the key.
    ///
    /// # Errors
    ///
    /// Returns an error if selection, the PIN prompt or `list` fails, the
    /// key's PIN is blocked, another security key than `only` was chosen
    /// (where it names one plug-in, before its PIN is asked), or the request
    /// is revoked or cancelled.
    #[expect(
        clippy::too_many_arguments,
        reason = "a creation's steps take what is made, the request's ticket and its popup \
                  (key, session, security key): one struct would hold borrows of all of them"
    )]
    pub(super) async fn open_to_create<T: Send + 'static>(
        &self,
        ticket: &SigningTicket,
        mut session: Option<&mut PopupSession>,
        key: &Key,
        creating: &Creating<'_>,
        security_key: &mut Option<SecurityKey>,
        only: Option<(&DeviceIdentity, &str)>,
        list: Arc<Operation<T>>,
        goes_on: impl FnOnce(&T) -> bool + Send,
    ) -> Result<Opened<T>> {
        let mut routed = self
            .choose_to_create(ticket, session.as_deref_mut(), key, creating, security_key)
            .await?;
        *security_key = self.security_key(&routed);
        self.stays_on(&routed, only, creating)?;
        let mut wrong_pin = false;
        let (routed, pin, listed) = loop {
            let (back, retries) = self
                .before_pin(routed, None, ticket, session.as_deref_mut())
                .await?;
            routed = back;
            if retries == 0 {
                return Err(anyhow::Error::new(TriesLeft(0))
                    .context("the selected security key's PIN is blocked"));
            }
            let mistake = wrong_pin.then_some(Mistake::wrong(retries));
            let label = format!("{} on {}", creating.what, self.device_name(&routed));
            let pin = super::waits::while_present(
                &routed.identity,
                self.pin_to_create(
                    ticket,
                    session.as_deref_mut(),
                    key,
                    security_key.clone(),
                    creating,
                    &label,
                    mistake,
                    retries,
                ),
            )
            .await?;
            ticket.check()?;
            let (back, pin, outcome) = on_the_key(
                ticket,
                session.as_deref_mut(),
                routed,
                pin,
                Arc::clone(&list),
            )
            .await?;
            routed = back;
            match outcome {
                Ok(listed) => break (routed, pin, listed),
                Err(error) => {
                    let rejected = error_kind(&error).is_some_and(ErrorKind::invalidates_pin);
                    if rejected {
                        self.state.lock().await.cache.evict_device(&routed.identity);
                    }
                    // In the popup the user just types it again.
                    wrong_pin =
                        session.is_some() && error_kind(&error) == Some(ErrorKind::PinInvalid);
                    if !wrong_pin {
                        let context = if rejected {
                            format!(
                                "{} {}; the PIN is never retried automatically",
                                creating.doing, creating.what
                            )
                        } else {
                            format!("{} {}", creating.doing, creating.what)
                        };
                        return Err(error.context(context));
                    }
                }
            }
        };
        routed
            .identity
            .ensure_present()
            .with_context(|| format!("{} {}", creating.doing, creating.what))?;
        if !goes_on(&listed) {
            // Refused next: nothing of ours goes on the key, not even a
            // pairing.
            return Ok(Opened {
                routed,
                pin,
                listed,
                pairing: None,
            });
        }
        // The PIN worked on the key, and something of ours goes on it: pair
        // with it, once.
        let (routed, pairing) = self.pair(None, ticket, session, routed, &pin).await?;
        ticket.check()?;
        Ok(Opened {
            routed,
            pin,
            listed,
            pairing,
        })
    }

    /// The security key to create `creating` on: the one plugged in, or the
    /// one touched of several, or one plugged in while it waits.
    ///
    /// # Errors
    ///
    /// Returns an error if selection fails, or the request is revoked or
    /// cancelled.
    async fn choose_to_create(
        &self,
        ticket: &SigningTicket,
        session: Option<&mut PopupSession>,
        key: &Key,
        creating: &Creating<'_>,
        security_key: &mut Option<SecurityKey>,
    ) -> Result<RoutedDevice> {
        let on_select = match session.as_deref() {
            Some(session) => Some(select_in_popup(
                session,
                Some((key.clone(), creating.request.clone())),
                Arc::clone(&self.config),
            )?),
            None => None,
        };
        let on_wait = self.on_wait(
            session.as_deref(),
            WaitingFor::Create {
                key: key.clone(),
                what: creating.wanted.to_owned(),
                request: creating.request.clone(),
            },
            None,
        )?;
        tokio::select! {
            biased;
            () = ticket.revoked() => bail!("{} {} cancelled by PIN eviction", creating.doing, creating.what),
            () = popup_cancelled(session) => Err(anyhow::Error::new(CancelledInPopup)),
            routed = self.router.for_creating(creating.wanted, ticket.clone(), on_select, on_wait) => {
                self.waited_for(routed, None, security_key)
            }
        }
    }

    /// Fails if `routed` isn't the plug-in `only` names, where it names one:
    /// before anything is asked of it.
    fn stays_on(
        &self,
        routed: &RoutedDevice,
        only: Option<(&DeviceIdentity, &str)>,
        creating: &Creating<'_>,
    ) -> Result<()> {
        if let Some((only, named)) = only
            && routed.identity != *only
        {
            return Err(anyhow::Error::new(super::ssh::OtherThanNamed {
                named: named.to_owned(),
            })
            .context(format!(
                "{} isn't the security key that was named: that one was unplugged since, or \
                 another one was chosen; nothing is {} on it",
                self.device_name(routed),
                creating.done
            )));
        }
        Ok(())
    }

    /// Asks for the PIN to create what `creating` says (`label`: it, on
    /// which security key): in the popup, or with the configured prompt.
    /// `mistake`: the PIN before was wrong, for the popup; `retries`: the
    /// tries left, for the prompt.
    #[expect(
        clippy::too_many_arguments,
        reason = "a creation's steps take what is made, the request's ticket and its popup \
                  (key, session, security key): one struct would hold borrows of all of them"
    )]
    pub(super) async fn pin_to_create(
        &self,
        ticket: &SigningTicket,
        session: Option<&mut PopupSession>,
        key: &Key,
        security_key: Option<SecurityKey>,
        creating: &Creating<'_>,
        label: &str,
        mistake: Option<Mistake>,
        retries: u32,
    ) -> Result<SecretBuffer> {
        if let Some(session) = session {
            let state = Shown::Pin {
                key: key.clone(),
                request: creating.request.clone(),
                security_key,
                mistake,
                grant: None,
                warning: None,
            };
            return tokio::select! {
                biased;
                () = ticket.revoked() => bail!("PIN prompt cancelled by PIN eviction"),
                pin = session.ask_pin(state) => pin,
            };
        }
        let prompt = self.prompt().with_context(|| {
            format!(
                "{} {} needs a PIN prompt (--pinentry, --askpass or --popup)",
                creating.doing, creating.what
            )
        })?;
        let request = PinRequest {
            key: label,
            retries: Some(retries),
            error: None,
            then_touch: true,
            purpose: Some(creating.purpose),
        };
        tokio::select! {
            biased;
            () = ticket.revoked() => bail!("PIN prompt cancelled by PIN eviction"),
            pin = prompt.ask(&request) => pin,
        }
    }
}

/// Runs `operation` on the security key `routed` with `pin`, in a worker
/// that a revocation of `ticket`, a cancel in the popup or a dropped
/// request cancels. The device and the PIN come back with the outcome.
///
/// # Errors
///
/// Returns an error if the worker panicked, the user cancelled in the
/// popup, or the ticket was revoked; the operation's own error is the
/// outcome.
async fn on_the_key<T: Send + 'static>(
    ticket: &SigningTicket,
    session: Option<&mut PopupSession>,
    mut routed: RoutedDevice,
    pin: SecretBuffer,
    operation: Arc<Operation<T>>,
) -> Result<(RoutedDevice, SecretBuffer, Result<T>)> {
    let (interrupt, finished) = DeviceInterrupt::new(routed.device.canceller());
    let worker = tokio::task::spawn_blocking(move || {
        let _finished = finished;
        let outcome = routed
            .identity
            .ensure_present()
            .context("before using the security key")
            .and_then(|()| with_tries_left(&mut routed.device, |device| operation(device, &pin)));
        (routed, pin, outcome)
    });
    let ((routed, pin, outcome), ended) = interrupt
        .run(worker, ticket, popup_cancelled(session))
        .await?;
    if ended == Ended::Stopped {
        return Err(anyhow::Error::new(CancelledInPopup));
    }
    ticket.check()?;
    Ok((routed, pin, outcome))
}

/// What the touches of creating an identity or a derived SSH key have in
/// common.
pub(super) struct Touches<'a> {
    pub(super) ticket: &'a SigningTicket,
    pub(super) key: &'a Key,
    /// What is created.
    pub(super) creating: &'a Creating<'a>,
    pub(super) security_key: Option<SecurityKey>,
}

impl Touches<'_> {
    /// Asks for a touch in the popup (without one, the prompt said that the
    /// key blinks) and runs `work` on the device while it waits for it.
    /// Revocation, a cancel in the popup or a dropped request end the
    /// wait. The device and the PIN come back with the result.
    pub(super) async fn run<T: Send + 'static>(
        &self,
        mut session: Option<&mut PopupSession>,
        again: bool,
        routed: RoutedDevice,
        pin: SecretBuffer,
        work: impl Fn(&mut skagent_fido::Device, &SecretBuffer) -> Result<T> + Send + Sync + 'static,
    ) -> Result<(RoutedDevice, SecretBuffer, T)> {
        if let Some(session) = session.as_deref_mut() {
            let touch = Shown::Touch {
                key: self.key.clone(),
                request: self.creating.request.clone(),
                security_key: self.security_key.clone(),
                timeout_ms: u64::try_from(TOUCH_TIMEOUT_HINT.as_millis()).unwrap_or(u64::MAX),
                again,
                grant: None,
                warning: None,
            };
            // The security key blinks once the user was told what for.
            tokio::select! {
                biased;
                () = self.ticket.revoked() => bail!("{} {} cancelled by PIN eviction", self.creating.doing, self.creating.what),
                shown = session.show_visibly(touch) => shown?,
            };
        }
        let (routed, pin, outcome) =
            on_the_key(self.ticket, session, routed, pin, Arc::new(work)).await?;
        Ok((routed, pin, outcome?))
    }
}
