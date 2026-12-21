//! Pairing with a security key on its first use (`crate::pairing`): skagent's
//! credential on it looked for with the PIN that just worked, created with one
//! more touch if there is none, and the plug-ins to leave alone.

use std::sync::PoisonError;

use anyhow::{Context as _, Result};
use skagent_fido::PairingCredential;
use skagent_popup::{SecurityKey, State as Shown};
use skagent_secret::SecretBuffer;

use crate::cancel::{DeviceInterrupt, Ended};
use crate::notify::Notification;
use crate::popup::{PopupSession, cancelled_in_popup};
use crate::routing::RoutedDevice;
use skagent_core::device::DeviceIdentity;
use skagent_core::pin_cache::CredentialKey;

use super::waits::popup_cancelled;
use super::{Signer, SigningTicket, TOUCH_TIMEOUT_HINT};
use crate::device::Present as _;

impl Signer {
    /// Placement proofs are cached. Authorization isn't: recheck the pairing
    /// for each PIN attempt, including a cache hit, on the handle that will
    /// use the PIN. This is not authentication of the CTAP encryption channel.
    pub(super) async fn before_pin(
        &self,
        mut routed: RoutedDevice,
        key: Option<&CredentialKey>,
        ticket: &SigningTicket,
        session: Option<&mut PopupSession>,
    ) -> Result<(RoutedDevice, u32)> {
        let expected = self
            .router
            .bindings()
            .await
            .expected_pairing(key, &routed.identity, routed.serial, routed.pairing)?
            .cloned();
        ticket.check()?;
        let (interrupt, finished) = DeviceInterrupt::new(routed.device.canceller());
        let worker = tokio::task::spawn_blocking(move || {
            let _finished = finished;
            routed.identity.ensure_present()?;
            if let Some(pairing) = expected {
                let challenge = crate::pairing::challenge()?;
                let proof = routed.device.sign_challenge(&pairing, challenge);
                routed.identity.ensure_present()?;
                if !proof.is_ok_and(|answer| crate::pairing::verify(&pairing, &challenge, &answer))
                {
                    if let Some(serial) = routed.serial {
                        return Err(anyhow::Error::new(crate::bindings::Unrecognized { serial }));
                    }
                    anyhow::bail!("the security key didn't prove its pairing; refusing the PIN");
                }
                routed.pairing = Some(pairing.public_key);
                tracing::debug!("verified a fresh pairing challenge before PIN use");
            }
            let retries = routed.device.pin_retries()?;
            Ok((routed, retries))
        });
        let (result, ended) = interrupt
            .run(worker, ticket, popup_cancelled(session))
            .await?;
        if ended == Ended::Stopped {
            return Err(anyhow::Error::new(crate::popup::CancelledInPopup));
        }
        ticket.check()?;
        let checked = result?;
        tracing::debug!(
            elapsed_ms = ticket.elapsed_ms(),
            "read the PIN retry counter"
        );
        Ok(checked)
    }

    /// Pairs with the security key `routed`, right after a PIN the user
    /// typed worked on it (trust on first use, see `pairing.rs`): finds
    /// skagent's pairing credential there, or creates one, which takes one
    /// more touch. `key`: the SSH key that just signed, skipped if already
    /// paired; `None` when loading. Hands the device back with the pairing.
    ///
    /// Pairing never fails the request: a key it fails on, or that the user
    /// declined it for, isn't asked again until it's replugged.
    ///
    /// # Errors
    ///
    /// Returns an error only if the device thread panicked.
    pub(super) async fn pair(
        &self,
        key: Option<&CredentialKey>,
        ticket: &SigningTicket,
        session: Option<&mut PopupSession>,
        routed: RoutedDevice,
        pin: &SecretBuffer,
    ) -> Result<(RoutedDevice, Option<PairingCredential>)> {
        let paired = match key {
            Some(key) => self.router.bindings().await.pairing_of(key).is_some(),
            None => false,
        };
        if !self.pairing || paired || self.pairing_skipped(&routed.identity) {
            return Ok((routed, None));
        }
        let pin = match SecretBuffer::from_slice(pin.expose()) {
            Ok(pin) => pin,
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "not pairing: can't copy the PIN");
                return Ok((routed, None));
            }
        };
        // Looking takes only the PIN: on another machine this is all.
        let (routed, pin, found) = tokio::task::spawn_blocking(move || {
            let mut routed = routed;
            let found = routed.device.find_pairing(&pin);
            (routed, pin, found)
        })
        .await
        .context("the pairing thread failed")?;
        match found {
            Ok(Some(pairing)) => {
                let mut routed = routed;
                routed.pairing = Some(pairing.public_key);
                tracing::info!(
                    security_key = %self.device_name(&routed),
                    pairing = %crate::config::pairing_name(&pairing.public_key),
                    "found skagent's pairing on the security key"
                );
                return Ok((routed, Some(pairing)));
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(
                    security_key = %self.device_name(&routed),
                    error = %format!("{error:#}"),
                    "can't look for skagent's pairing; not pairing with this security key"
                );
                self.skip_pairing(&routed.identity);
                return Ok((routed, None));
            }
        }
        self.create_pairing(ticket, session, routed, pin).await
    }

    /// Creates skagent's pairing credential on the security key `routed`,
    /// which takes a touch: the second half of [`Signer::pair`].
    pub(super) async fn create_pairing(
        &self,
        ticket: &SigningTicket,
        mut session: Option<&mut PopupSession>,
        mut routed: RoutedDevice,
        pin: SecretBuffer,
    ) -> Result<(RoutedDevice, Option<PairingCredential>)> {
        tracing::info!(
            security_key = %self.device_name(&routed),
            "touch the security key once more to pair skagent with it"
        );
        // Like any touch: asked for once the popup says why.
        let (security_key, name) = (self.security_key(&routed), self.device_name(&routed));
        let shown = tokio::select! {
            biased;
            () = ticket.revoked() => return Ok((routed, None)),
            shown = self.show_pair(session.as_deref_mut(), security_key, &name) => shown,
        };
        let notification = match shown {
            Ok(notification) => notification,
            Err(error) if cancelled_in_popup(&error) => {
                tracing::info!("pairing declined in the popup");
                self.skip_pairing(&routed.identity);
                return Ok((routed, None));
            }
            // Not the security key's fault: asked again next time.
            Err(error) => {
                tracing::warn!(
                    security_key = %self.device_name(&routed),
                    error = %format!("{error:#}"),
                    "not pairing: the popup doesn't show the request"
                );
                return Ok((routed, None));
            }
        };
        let (interrupt, finished) = DeviceInterrupt::new(routed.device.canceller());
        let worker = tokio::task::spawn_blocking(move || {
            let _finished = finished;
            let created = routed.device.create_pairing(&pin);
            (routed, created)
        });
        let ((back, created), ended) = interrupt
            .run(worker, ticket, popup_cancelled(session))
            .await?;
        routed = back;
        drop(notification);
        match (created, ended) {
            (Ok(pairing), Ended::Finished) => {
                routed.pairing = Some(pairing.public_key);
                tracing::info!(
                    security_key = %self.device_name(&routed),
                    pairing = %crate::config::pairing_name(&pairing.public_key),
                    "paired with the security key"
                );
                Ok((routed, Some(pairing)))
            }
            // The request's own checks refuse it next.
            (_, Ended::Revoked) => Ok((routed, None)),
            (_, Ended::Stopped) => {
                tracing::info!("pairing declined in the popup");
                self.skip_pairing(&routed.identity);
                Ok((routed, None))
            }
            (Err(error), Ended::Finished) => {
                tracing::warn!(
                    security_key = %self.device_name(&routed),
                    error = %format!("{error:#}"),
                    "pairing with the security key failed"
                );
                self.skip_pairing(&routed.identity);
                Ok((routed, None))
            }
        }
    }

    pub(super) fn pairing_skipped(&self, device: &DeviceIdentity) -> bool {
        self.pairing_skipped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(device)
    }

    pub(super) fn skip_pairing(&self, device: &DeviceIdentity) {
        let mut skipped = self
            .pairing_skipped
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Only plug-ins still connected matter; keeps the set small.
        skipped.retain(|skipped| skipped.ensure_present().is_ok());
        skipped.insert(device.clone());
    }

    /// Asks for the pairing touch of the security key `name`: in the
    /// popup, which has it on the screen when this returns, else in a
    /// notification.
    pub(super) async fn show_pair(
        &self,
        session: Option<&mut PopupSession>,
        security_key: Option<SecurityKey>,
        name: &str,
    ) -> Result<Option<Notification>> {
        if let Some(session) = session {
            session
                .show_visibly(Shown::Pair {
                    security_key,
                    timeout_ms: u64::try_from(TOUCH_TIMEOUT_HINT.as_millis()).unwrap_or(u64::MAX),
                })
                .await?;
            return Ok(None);
        }
        Ok(self.notifier().map(|notifier| {
            notifier.show(
                "Touch your security key once more",
                &format!("To pair {name} with skagent. Only this once."),
            )
        }))
    }
}
