//! Loading the resident SSH keys of a security key (`skagent load`): one PIN,
//! the credentials it lists, their PINs and bindings staged for the agent to
//! commit.

use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context as _, Result, bail};
use skagent_fido::{AgeCredential, ErrorKind, ResidentCredential, error_kind};
use skagent_popup::{Mistake, Queued, SecurityKey, State as Shown};
use skagent_secret::SecretBuffer;

use crate::identities::SkIdentity;
use crate::loading::PreparedLoad;
use crate::popup::{CancelledInPopup, PopupSession};
use crate::prompt::PinRequest;
use crate::routing::RoutedDevice;
use skagent_core::pin_cache::{CachePolicy, CredentialKey};

use super::pin::{TriesLeft, with_tries_left};
use super::shown::{final_state, show_best_effort};
use super::waits::{popup_cancelled, select_in_popup};
use super::{Caching, Signer, SigningTicket, WaitingFor, credential_key};
use crate::device::Present as _;

impl PreparedLoad {
    /// A refusal after enumeration gets the same final screen as one before it.
    pub(crate) fn show_failure(&mut self, error: &anyhow::Error) {
        if let Some(session) = self.popup.as_mut()
            && let Some(state) =
                final_state(error, &self.ticket, None, self.security_key.clone(), None)
        {
            show_best_effort(session, state);
        }
    }
}

impl Signer {
    /// Authenticates and lists one selected device, without mutating
    /// identities. With a popup, the prepared load keeps its session, to
    /// show the result once the agent committed it.
    pub(crate) async fn prepare_load(&self, ticket: SigningTicket) -> Result<PreparedLoad> {
        let mut session = self.popup_session(&ticket, Queued { key: None }).await?;
        let mut security_key = None;
        let prepared = self
            .prepare_load_on_device(&ticket, session.as_mut(), &mut security_key)
            .await;
        match prepared {
            Ok(mut prepared) => {
                prepared.security_key = security_key;
                prepared.popup = session;
                Ok(prepared)
            }
            Err(error) => {
                if let Some(session) = session.as_mut()
                    && let Some(state) = final_state(&error, &ticket, None, security_key, None)
                {
                    show_best_effort(session, state);
                }
                Err(error)
            }
        }
    }

    pub(super) async fn prepare_load_on_device(
        &self,
        ticket: &SigningTicket,
        mut session: Option<&mut PopupSession>,
        security_key: &mut Option<SecurityKey>,
    ) -> Result<PreparedLoad> {
        let on_select = match session.as_deref() {
            Some(session) => Some(select_in_popup(session, None, Arc::clone(&self.config))?),
            None => None,
        };
        let on_wait = self.on_wait(session.as_deref(), WaitingFor::Load, None)?;
        let mut routed = tokio::select! {
            biased;
            () = ticket.revoked() => bail!("resident loading cancelled by PIN eviction"),
            () = popup_cancelled(session.as_deref_mut()) => return Err(anyhow::Error::new(CancelledInPopup)),
            routed = self.router.for_load(ticket.clone(), on_select, on_wait) => {
                self.waited_for(routed, None, security_key)?
            }
        };
        *security_key = self.security_key(&routed);
        let mut wrong_pin = false;
        loop {
            let (back, retries) = self
                .before_pin(routed, None, ticket, session.as_deref_mut())
                .await?;
            routed = back;
            if retries == 0 {
                return Err(anyhow::Error::new(TriesLeft(0))
                    .context("the selected security key's PIN is blocked"));
            }
            let mistake = wrong_pin.then_some(Mistake::wrong(retries));
            let device_name = self.device_name(&routed);
            let pin = super::waits::while_present(
                &routed.identity,
                self.load_pin(
                    ticket,
                    session.as_deref_mut(),
                    &device_name,
                    security_key.clone(),
                    mistake,
                    retries,
                ),
            )
            .await?;
            ticket.check()?;
            let (back, pin, outcome) =
                list_resident(routed, pin, ticket.clone(), self.age_enabled()).await?;
            routed = back;
            if outcome
                .as_ref()
                .err()
                .and_then(error_kind)
                .is_some_and(ErrorKind::invalidates_pin)
            {
                self.state.lock().await.cache.evict_device(&routed.identity);
            }
            let (credentials, age, ssh, retries) = match outcome {
                Ok(listed) => listed,
                Err(error) => {
                    // In the popup the user just types it again.
                    wrong_pin =
                        session.is_some() && error_kind(&error) == Some(ErrorKind::PinInvalid);
                    if wrong_pin {
                        continue;
                    }
                    return Err(error.context(
                        "loading resident SSH credentials; the PIN is never retried automatically",
                    ));
                }
            };
            ticket.check()?;
            routed
                .identity
                .ensure_present()
                .context("during resident loading")?;
            // The PIN worked and the key holds keys of ours: pair with it,
            // once.
            let (routed, pairing) = if credentials.is_empty() && age.is_empty() && ssh.is_empty() {
                (routed, None)
            } else {
                self.pair(None, ticket, session.as_deref_mut(), routed, &pin)
                    .await?
            };
            ticket.check()?;
            return Ok(PreparedLoad {
                identities: credentials.iter().map(SkIdentity::from_resident).collect(),
                age,
                ssh,
                pin,
                pairing,
                routed,
                retries,
                accepted_at: Instant::now(),
                ticket: ticket.clone(),
                popup: None,
                security_key: None,
            });
        }
    }

    /// Asks for the PIN to load resident keys: in the popup, or with the
    /// configured prompt.
    pub(super) async fn load_pin(
        &self,
        ticket: &SigningTicket,
        session: Option<&mut PopupSession>,
        device_name: &str,
        security_key: Option<SecurityKey>,
        mistake: Option<Mistake>,
        retries: u32,
    ) -> Result<SecretBuffer> {
        if let Some(session) = session {
            let state = Shown::LoadPin {
                security_key,
                mistake,
            };
            return tokio::select! {
                biased;
                () = ticket.revoked() => bail!("resident PIN prompt cancelled by PIN eviction"),
                pin = session.ask_pin(state) => pin,
            };
        }
        let prompt = self
            .prompt()
            .context("resident loading needs a PIN prompt (--pinentry, --askpass or --popup)")?;
        let label = format!("resident SSH credentials on {device_name}");
        let request = PinRequest {
            key: &label,
            retries: Some(retries),
            error: None,
            then_touch: false,
            purpose: None,
        };
        tokio::select! {
            biased;
            () = ticket.revoked() => bail!("resident PIN prompt cancelled by PIN eviction"),
            pin = prompt.ask(&request) => pin,
        }
    }

    /// Commits bindings and verified PINs. `derived_key`: the credential SSH
    /// keys are derived from on the security key with its limit, if keys
    /// derived from it are known, which binds it and caches its PIN too.
    /// `note`: the caller's own step, which runs once everything here that
    /// can fail passed; nothing here changes unless it succeeds. The caller
    /// holds the agent state lock and inserts the identities right
    /// afterwards, without awaiting.
    pub(crate) async fn prime_loaded(
        &self,
        loaded: &mut PreparedLoad,
        identities: &[SkIdentity],
        derived_key: Option<(CredentialKey, CachePolicy)>,
        note: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut state = self.state.lock().await;
        let mut bindings = self.router.bindings().await;
        // No awaits from here on: a cancelled caller can't stop halfway.
        loaded.ticket.check()?;
        let device = &loaded.routed.identity;
        device
            .ensure_present()
            .context("before committing resident credentials")?;
        // Allocate every copy before modifying state. An mlock failure cannot
        // leave a partially primed cache or partially loaded identity list.
        let age_keys: Vec<CredentialKey> = loaded
            .age
            .iter()
            .map(|(credential, _)| CredentialKey::new(skagent_fido::AGE_RP_ID, credential.id()))
            .collect();
        let mut pins = Vec::new();
        if state.caching == Caching::Available {
            // An age identity always needs the PIN.
            let policy = self.age_policy();
            if policy.caches() {
                for key in &age_keys {
                    pins.push((
                        key.clone(),
                        SecretBuffer::from_slice(loaded.pin.expose())
                            .context("allocating an age identity's cached PIN")?,
                        policy,
                    ));
                }
            }
            for identity in identities.iter().filter(|identity| identity.requires_pin()) {
                let policy = self.policy_for(identity);
                if !policy.caches() {
                    continue;
                }
                pins.push((
                    credential_key(identity),
                    SecretBuffer::from_slice(loaded.pin.expose())
                        .context("allocating a resident credential's cached PIN")?,
                    policy,
                ));
            }
            if let Some((key, limit)) = &derived_key
                && state.cache.effective(key, *limit).caches()
            {
                pins.push((
                    key.clone(),
                    SecretBuffer::from_slice(loaded.pin.expose())
                        .context("allocating the derived keys' cached PIN")?,
                    *limit,
                ));
            }
        }
        note()?;
        // Nothing fails from here on.
        if let Some((key, limit)) = &derived_key {
            state.limit_credential(key, Some(*limit), Instant::now());
        }
        let keys: Vec<_> = identities
            .iter()
            .map(credential_key)
            .chain(age_keys)
            .chain(derived_key.map(|(key, _)| key))
            .collect();
        bindings.bind_many(&keys, device, loaded.routed.serial, loaded.pairing.as_ref());
        loaded.pin.clear();
        for (key, pin, policy) in pins {
            state.last_failure.remove(&key);
            state.cache.store(
                key,
                pin,
                device.clone(),
                loaded.retries,
                loaded.accepted_at,
                policy,
            );
        }
        Ok(())
    }
}

/// What listing a security key's credentials yields: the resident SSH
/// credentials, the age credentials and the credentials SSH keys are
/// derived from with their public keys, and the retry counter after listing
/// them.
pub(super) type Listing = Result<(
    Vec<ResidentCredential>,
    Vec<(AgeCredential, [u8; skagent_fido::AGE_PUBLIC_KEY_BYTES])>,
    Vec<(
        skagent_fido::SshCredential,
        [u8; skagent_fido::AGE_PUBLIC_KEY_BYTES],
    )>,
    u32,
)>;

/// Lists the resident SSH credentials and the age credentials of the routed
/// device with `pin`, in the device thread. The device and the PIN come back
/// either way.
pub(super) async fn list_resident(
    mut routed: RoutedDevice,
    pin: SecretBuffer,
    ticket: SigningTicket,
    age_enabled: bool,
) -> Result<(RoutedDevice, SecretBuffer, Listing)> {
    tokio::task::spawn_blocking(move || {
        let outcome = (|| {
            ticket.check()?;
            routed
                .identity
                .ensure_present()
                .context("during the loading prompt")?;
            let credentials =
                with_tries_left(&mut routed.device, |device| device.resident_ssh_keys(&pin))?;
            let age = if age_enabled {
                with_tries_left(&mut routed.device, |device| device.age_credentials(&pin))?
            } else {
                Vec::new()
            };
            let ssh = with_tries_left(&mut routed.device, |device| device.ssh_credentials(&pin))?;
            let retries = routed.device.pin_retries()?;
            Ok((credentials, age, ssh, retries))
        })();
        (routed, pin, outcome)
    })
    .await
    .context("enumerating resident credentials in the device thread")
}
