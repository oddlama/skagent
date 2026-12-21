//! The PIN of a request: cached or asked for, checked before the touch, and
//! remembered after it, with what a wrong one leaves for the next prompt.

use std::fmt;
use std::time::Instant;

use anyhow::{Context as _, Result, anyhow};
use skagent_fido::{ErrorKind, PairingCredential, error_kind};
use skagent_popup::{Grant as PopupGrant, Granted, Mistake, SecurityKey, State as Shown};
use skagent_secret::SecretBuffer;

use crate::popup::PopupSession;
use crate::prompt::PinRequest;
use crate::routing::RoutedDevice;
use skagent_core::device::DeviceIdentity;
use skagent_core::pin_cache::{CredentialKey, Granting, Lookup, Miss};

use super::waits::still_plugged_in;
use super::{
    Caching, Consent, Job, PinSource, Running, Signer, Touchless, millis, shown_scope, with_grant,
};
use crate::device::Present as _;

impl Signer {
    /// The PIN to use: cached if allowed, otherwise asked for, in the popup
    /// if there is one.
    pub(super) async fn pin_for<J: Job>(
        &self,
        job: &J,
        device: &DeviceIdentity,
        retries: u32,
        popup: Option<PopupPin<'_>>,
    ) -> Result<PinSource> {
        let key = job.credential();
        let (lookup, last_failure, offers) = {
            let mut state = self.state.lock().await;
            if retries == 0 {
                state.cache.evict(key);
                return Err(anyhow::Error::new(TriesLeft(0)).context(format!(
                    "the PIN of the security key at {} is blocked; only a FIDO reset (which wipes the key) helps",
                    device.path()
                )));
            }
            let now = Instant::now();
            let lookup = state.cache.lookup(key, device, retries, now)?;
            // What is granted on that PIN, read with it.
            let lookup = match lookup {
                Lookup::Hit(pin) => Ok((pin, state.cache.granted(key, now))),
                Lookup::Miss(miss) => Err(miss),
            };
            // A grant offered with a typed PIN: only one that can be kept,
            // and for as long as a PIN typed now would be.
            let offers = job
                .touchless()
                .map(|touchless| touchless.offers)
                .filter(|_| state.grantable(job))
                .map(|offers| (offers, state.cache.effective(key, job.policy()).lifetime));
            (lookup, state.last_failure.get(key).cloned(), offers)
        };
        let (offers, lasts) = (
            offers.map(|(offers, _)| offers),
            offers.map(|(_, lasts)| lasts),
        );
        let miss = match lookup {
            Ok((pin, granted)) => {
                tracing::debug!(key = %job.description().described, "using the cached PIN");
                return Ok(PinSource::Cache(pin, granted));
            }
            Err(miss) => miss,
        };
        if miss != Miss::NotCached {
            tracing::info!(key = %job.description().described, reason = %miss, "asking for the PIN again");
        }

        if let Some(PopupPin {
            session,
            security_key,
            mistake,
        }) = popup
        {
            // The PIN field says what typing it grants, and the popup takes
            // no PIN before that is on the screen: a grant to sign without
            // a touch, or what the job's touch grants (an unlock, a batch).
            let grant = offers
                .zip(lasts)
                .map(|(offers, lasts)| PopupGrant {
                    what: Granted::NoTouch {
                        scope: shown_scope(offers),
                    },
                    lasts_ms: millis(lasts),
                })
                .or_else(|| job.grant());
            let pin = session
                .ask_pin(Shown::Pin {
                    key: job.description().key.clone(),
                    request: job.popup_request(),
                    security_key,
                    mistake,
                    grant,
                    warning: job.warning(),
                })
                .await?;
            return Ok(PinSource::User(pin, offers));
        }
        let prompt = self.prompt().ok_or_else(|| {
            anyhow!(
                "{} needs a PIN, but no PIN prompt is configured (--pinentry, --askpass or --popup)",
                job.description().described
            )
        })?;
        // What typing the PIN grants, it has to say.
        let purpose = match offers {
            Some(offers) => with_grant(&job.purpose(), offers),
            None => job.purpose(),
        };
        let pin = prompt
            .ask(&PinRequest {
                key: job.description().described,
                retries: Some(retries),
                error: last_failure.as_deref(),
                // Nor where a batch's grant covers it.
                then_touch: offers.is_none() && !job.granted_by_batch(),
                purpose: Some(&purpose),
            })
            .await?;
        Ok(PinSource::User(pin, offers))
    }

    /// After a successful signature: cache a typed PIN, or note the use of a
    /// cached one. Only if the device node is still the one the PIN went to.
    pub(super) async fn remember<J: Job>(
        &self,
        running: &Running<'_, J>,
        source: PinSource,
        consent: &Consent,
        retries_after: Option<u32>,
        pairing: Option<PairingCredential>,
    ) -> Result<Option<PopupGrant>> {
        let (key, device) = (&running.key, &running.device);
        let (job, policy, grant) = (running.job, running.job.policy(), consent.touchless);
        let mut state = self.state.lock().await;
        let mut bindings = self.router.bindings().await;
        // No awaits from here on: a cancelled caller can't stop halfway.
        running.ticket.check()?;
        state.last_failure.remove(key);
        let still_same_device = still_plugged_in(device);
        if still_same_device {
            bindings.bind(key, device.clone(), running.serial, pairing);
        }
        if state.caching != Caching::Available {
            return Ok(None);
        }
        match source {
            PinSource::None => {}
            PinSource::Cache(..) if still_same_device => state.cache.mark_used(key, Instant::now()),
            PinSource::User(pin, _) if still_same_device => {
                if let Some(retries) = retries_after {
                    state.cache.store(
                        key.clone(),
                        pin,
                        device.clone(),
                        retries,
                        Instant::now(),
                        policy,
                    );
                } else {
                    tracing::warn!(
                        "not caching the PIN: the retry counter couldn't be read after signing"
                    );
                }
            }
            PinSource::Cache(..) | PinSource::User(..) => {
                state.cache.evict(key);
                tracing::warn!(
                    device = device.path(),
                    "the security key changed during the signature, not caching its PIN"
                );
            }
        }
        let now = Instant::now();
        // On the PIN just cached or used: it ends with it.
        let granting = match grant {
            Some(scope) if still_same_device => state.cache.grant(key, device, scope, now),
            _ => Granting::Refused,
        };
        // What went without a touch for what the PIN's grant covers, the
        // first one a typed PIN granted included.
        if let Some(Touchless { needs, .. }) = job.touchless()
            && !consent.touch
            && !job.granted_by_batch()
        {
            state.cache.signed_touchless(key, needs.kind());
        }
        if !granting.granted() {
            return Ok(None);
        }
        let granted = state.cache.granted(key, now);
        tracing::info!(
            key = %job.description().described,
            %granted,
            "the key signs this without a touch until its PIN is forgotten"
        );
        if let Granting::Started(progress) = granting {
            self.grant_started(key.clone(), job.description().name, progress);
        }
        Ok(state.cache.lasts(key, now).map(|lasts| PopupGrant {
            what: Granted::NoTouch {
                scope: shown_scope(granted),
            },
            lasts_ms: millis(lasts),
        }))
    }

    pub(super) async fn record_failure(
        &self,
        described: &str,
        key: &CredentialKey,
        source: &PinSource,
        error: &anyhow::Error,
    ) {
        let Some(kind) = error_kind(error) else {
            return;
        };
        let mut state = self.state.lock().await;
        if kind.invalidates_pin() {
            state.cache.evict(key);
        }
        let note = match kind {
            ErrorKind::PinInvalid => "The previous PIN was wrong",
            ErrorKind::PinAuthBlocked => "Too many wrong PINs: unplug the key and plug it back in",
            ErrorKind::PinPolicyViolation => {
                "The key wants a new PIN first: change it with `ykman fido access change-pin`"
            }
            _ => return,
        };
        if matches!(source, PinSource::Cache(..)) {
            // The retry guard should make this impossible, unless the PIN was
            // changed elsewhere without a failed attempt in between.
            tracing::warn!(key = %described, "the device rejected the cached PIN, dropped it");
        }
        state.last_failure.insert(key.clone(), note.to_owned());
    }
}

/// PIN tries the security key has left, attached to PIN errors.
#[derive(Debug, Clone, Copy)]
pub(super) struct TriesLeft(pub(super) u32);

impl fmt::Display for TriesLeft {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} PIN tries left", self.0)
    }
}

impl std::error::Error for TriesLeft {}

/// Reads the routed device's PIN retry counter if `needs_pin`, in the
/// device thread.
pub(super) async fn read_retries(
    mut routed: RoutedDevice,
    needs_pin: bool,
) -> Result<(RoutedDevice, Option<u32>)> {
    tokio::task::spawn_blocking(move || {
        let retries = if needs_pin {
            Some(routed.device.pin_retries()?)
        } else {
            None
        };
        Ok::<_, anyhow::Error>((routed, retries))
    })
    .await
    .context("reading the routed security key's PIN retry counter")?
}

/// Checks a PIN the user just typed on the routed device, where that works
/// without a touch. Only PIN errors fail the check: otherwise the assertion
/// checks the PIN anyway. The device and the PIN source come back either way.
pub(super) async fn check_typed_pin(
    mut routed: RoutedDevice,
    source: PinSource,
) -> Result<(RoutedDevice, PinSource, Result<()>)> {
    tokio::task::spawn_blocking(move || {
        let checked = match &source {
            PinSource::User(pin, _) => check_pin_on(&mut routed, pin),
            PinSource::None | PinSource::Cache(..) => Ok(()),
        };
        (routed, source, checked)
    })
    .await
    .context("checking the PIN in the device thread")
}

pub(super) fn check_pin_on(routed: &mut RoutedDevice, pin: &SecretBuffer) -> Result<()> {
    let path = routed.identity.path();
    routed
        .identity
        .ensure_present()
        .context("before checking the PIN")?;
    match with_tries_left(&mut routed.device, |device| device.check_pin(pin)) {
        Ok(_) => Ok(()),
        Err(error) if error_kind(&error).is_some_and(ErrorKind::invalidates_pin) => {
            if error_kind(&error) == Some(ErrorKind::PinInvalid) {
                tracing::warn!(device = path, "wrong PIN");
            }
            Err(error)
        }
        Err(error) => {
            tracing::debug!(
                device = path,
                error = %format!("{error:#}"),
                "can't check the PIN before the touch, the assertion will"
            );
            Ok(())
        }
    }
}

/// Runs `operation` on `device`; if it fails because of the PIN, the error
/// says how many tries are left (reading the counter is free).
pub(super) fn with_tries_left<T>(
    device: &mut skagent_fido::Device,
    operation: impl FnOnce(&mut skagent_fido::Device) -> Result<T>,
) -> Result<T> {
    operation(device).map_err(|error| {
        if error_kind(&error).is_some_and(ErrorKind::invalidates_pin)
            && let Ok(retries) = device.pin_retries()
        {
            return error.context(TriesLeft(retries));
        }
        error
    })
}

/// Asks for the PIN in the popup.
pub(super) struct PopupPin<'a> {
    pub(super) session: &'a mut PopupSession,
    pub(super) security_key: Option<SecurityKey>,
    pub(super) mistake: Option<Mistake>,
}
