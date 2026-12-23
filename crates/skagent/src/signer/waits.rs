//! Waiting for a security key: to be plugged in or touched to be chosen, in
//! the popup or with a notification; and which of several keys is at hand.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use skagent_popup::{Failure, Key, Queued, Request, SecurityKey, State as Shown, Wait};

use crate::bindings::{
    Missing, NotPluggedIn, Presence, SerialClaimedTwice, Unrecognized, present_first,
};
use crate::config::{Config, Seen};
use crate::errors;
use crate::notify::{Notification, Notifier};
use crate::popup::{CancelledInPopup, PopupSession};
use crate::routing::{OnSelect, OnWait, Plugged, RoutedDevice, SELECTION_TIMEOUT};
use skagent_core::device::DeviceIdentity;
use skagent_core::pin_cache::CredentialKey;

use super::shown::show_best_effort;
use super::{Candidate, Job, PluggedIn, Signer, SigningTicket, WaitingFor};
use crate::device::Present as _;

impl Signer {
    /// Tells the user which security key to plug in while a request waits
    /// for it: in the popup if there is one, else in a notification. `key`:
    /// the SSH key, its label and what is asked, unless loading. `wanted`:
    /// the security key bound to it, if known.
    pub(super) fn on_wait(
        &self,
        session: Option<&PopupSession>,
        waiting: WaitingFor,
        wanted: Option<SecurityKey>,
    ) -> Result<Option<OnWait>> {
        if let Some(session) = session {
            let shown = match &waiting {
                WaitingFor::Load => None,
                WaitingFor::Key { key, request, .. } | WaitingFor::Create { key, request, .. } => {
                    Some((key.clone(), request.clone()))
                }
            };
            return Ok(Some(wait_in_popup(
                session,
                shown,
                wanted,
                Arc::clone(&self.config),
                self.router.models(),
                self.router.plug_in_timeout,
            )?));
        }
        Ok(self.notifier().map(|notifier| {
            wait_notified(
                Arc::clone(notifier),
                waiting,
                wanted.map(|wanted| wanted.name),
                Arc::clone(&self.config),
            )
        }))
    }

    /// What `job` does while it waits for its security key, `wanted`: tell
    /// the user (in the popup, else in a notification), and for a login
    /// also wait for the security keys of the keys ssh offers next, which a
    /// wait can tell when they come, one for each other security key. Their
    /// credentials come back with it.
    ///
    /// # Errors
    ///
    /// Returns an error if the popup exited.
    pub(super) async fn waiting_for_key<J: Job>(
        &self,
        job: &J,
        session: Option<&PopupSession>,
        wanted: Option<SecurityKey>,
    ) -> Result<(Option<OnWait>, Vec<CredentialKey>)> {
        let next = self
            .also_waited_for(job.gives_way_to(), job.credential())
            .await;
        if next.is_empty() {
            let on_wait = self.on_wait(
                session,
                WaitingFor::Key {
                    key: job.description().key.clone(),
                    label: job.description().name.to_owned(),
                    request: job.popup_request(),
                },
                wanted,
            )?;
            return Ok((on_wait, Vec::new()));
        }
        let on_wait = self.on_wait_any(session, job, wanted, &next)?;
        let instead = next
            .iter()
            .map(|(candidate, _)| candidate.key.clone())
            .collect();
        Ok((on_wait, instead))
    }

    /// Of `next`, the keys ssh offers after a login's, those a wait for the
    /// security key `wanted` waits for too: each on a security key its
    /// binding knows (one a wait can tell when it comes), other than
    /// `wanted`, and the first of each. None where `wanted` isn't known: such
    /// a request doesn't wait.
    pub(super) async fn also_waited_for(
        &self,
        next: &[Candidate],
        wanted: &CredentialKey,
    ) -> Vec<(Candidate, Option<SecurityKey>)> {
        use crate::bindings::WaitTarget;
        if next.is_empty() {
            return Vec::new();
        }
        let bindings = self.router.bindings().await;
        let target = bindings.wait_target(wanted);
        if target == WaitTarget::Any {
            return Vec::new();
        }
        let mut seen = std::collections::HashSet::from([target, WaitTarget::Any]);
        next.iter()
            .filter(|candidate| seen.insert(bindings.wait_target(&candidate.key)))
            .map(|candidate| {
                let key = &candidate.key;
                let label = self.seen(
                    bindings.serial_of(key),
                    bindings.pairing_of(key).map(|p| p.public_key),
                );
                (candidate.clone(), label)
            })
            .collect()
    }

    /// [`Signer::on_wait`] for a login whose wait takes the security keys of
    /// the keys ssh offers next too (`next`, with their security keys): the
    /// popup's `any-key`, else a notification naming them all.
    pub(super) fn on_wait_any<J: Job>(
        &self,
        session: Option<&PopupSession>,
        job: &J,
        wanted: Option<SecurityKey>,
        next: &[(Candidate, Option<SecurityKey>)],
    ) -> Result<Option<OnWait>> {
        if let Some(session) = session {
            let keys = std::iter::once(job.description().key.clone())
                .chain(next.iter().map(|(candidate, _)| candidate.popup.clone()))
                .collect();
            let holders = std::iter::once(wanted)
                .chain(next.iter().map(|(_, holder)| holder.clone()))
                .collect();
            return Ok(Some(wait_any_in_popup(
                session,
                keys,
                holders,
                job.popup_request(),
                self.router.plug_in_timeout,
            )?));
        }
        let labels: Vec<String> = std::iter::once(job.description().name.to_owned())
            .chain(next.iter().map(|(candidate, _)| candidate.label.clone()))
            .collect();
        Ok(self
            .notifier()
            .map(|notifier| wait_any_notified(Arc::clone(notifier), labels)))
    }

    /// Passes routing's outcome on. If routing failed over the security key
    /// bound to the request's key (not plugged in, its serial claimed twice
    /// or without the pairing), the result names it: as `wanted`, else by
    /// the serial the failure names.
    pub(super) fn waited_for(
        &self,
        routed: Result<RoutedDevice>,
        wanted: Option<&SecurityKey>,
        security_key: &mut Option<SecurityKey>,
    ) -> Result<RoutedDevice> {
        routed.inspect_err(|error| {
            let failed_over = errors::find::<NotPluggedIn>(error)
                .map(|missing| missing.serial)
                .or_else(|| errors::find::<SerialClaimedTwice>(error).map(|claimed| claimed.serial))
                .or_else(|| {
                    errors::find::<Unrecognized>(error)
                        .map(|unrecognized| Some(unrecognized.serial))
                });
            if let Some(serial) = failed_over {
                let named = wanted
                    .cloned()
                    .or_else(|| serial.map(|serial| self.yubikey(serial)));
                if named.is_some() {
                    *security_key = named;
                }
            }
        })
    }

    /// `keys` (each with its credential), the ones on a plugged-in security
    /// key first, then those skagent can't place, then those on a security
    /// key that isn't plugged in, otherwise in their order: of two keys a
    /// server accepts, ssh then signs with the one at hand.
    pub async fn present_first<T>(&self, keys: Vec<(CredentialKey, T)>) -> Vec<T> {
        let (credentials, items): (Vec<CredentialKey>, Vec<T>) = keys.into_iter().unzip();
        if items.len() < 2 {
            return items;
        }
        let presence = self.router.presence(&credentials).await;
        present_first(items, &presence)
    }

    /// Where the security key of each of `keys` is right now, see
    /// [`crate::routing::Router::presence`].
    pub(crate) async fn presence(&self, keys: &[CredentialKey]) -> Vec<Presence> {
        self.router.presence(keys).await
    }

    /// Which of `identities` (in the order the user prefers them) is at
    /// hand, see `Signer::any_at_hand`. The popup closes a moment later
    /// unless the signature that follows takes it.
    ///
    /// # Errors
    ///
    /// Returns an error where `Signer::any_at_hand` does.
    pub(crate) async fn key_at_hand(
        &self,
        candidates: &[Candidate],
        ticket: &SigningTicket,
    ) -> Result<usize> {
        let signature = Request::Sign {
            namespace: "git".to_owned(),
            by: None,
            from: None,
        };
        let (index, _session) = self
            .any_at_hand(candidates, ticket, None, signature)
            .await?;
        Ok(index)
    }

    /// Which of `candidates` (in the order they are preferred) is at hand,
    /// see [`crate::at_hand::choose`]. If none is, asks for any of them to
    /// be plugged in, in the popup (`follows`, the popup of a request this
    /// one goes on from, else a new one) or with a notification, and takes
    /// the first that comes. Returns its index, and the popup if it was
    /// asked in one. `request`: what it is for, which the popup says if none
    /// comes in time.
    ///
    /// # Errors
    ///
    /// Returns an error if none is plugged in within the plug-in timeout,
    /// the user cancels in the popup, or `ticket` is revoked.
    pub(crate) async fn any_at_hand(
        &self,
        candidates: &[Candidate],
        ticket: &SigningTicket,
        follows: Option<PopupSession>,
        request: Request,
    ) -> Result<(usize, Option<PopupSession>)> {
        let keys: Vec<CredentialKey> = candidates
            .iter()
            .map(|candidate| candidate.key.clone())
            .collect();
        let started = Instant::now();
        let mut session = follows;
        // Held to keep the notification open until this returns.
        let mut _notification: Option<Notification> = None;
        let mut asked = false;
        loop {
            let presence = self.presence(&keys).await;
            let connected = self.router.any_connected().await;
            if let Some(index) = crate::at_hand::choose(&presence, connected) {
                tracing::debug!(
                    index,
                    elapsed_ms = ticket.elapsed_ms(),
                    "found the key at hand"
                );
                return Ok((index, session));
            }
            if started.elapsed() >= self.router.plug_in_timeout {
                if let Some(session) = session.as_mut() {
                    show_best_effort(
                        session,
                        Shown::Failed {
                            // Any of them would have done: none is shown as
                            // the one missing.
                            key: match candidates {
                                [only] => Some(only.popup.clone()),
                                _ => None,
                            },
                            security_key: None,
                            reason: Failure::NotPluggedIn,
                            request: Some(request),
                            named: None,
                            used_up: None,
                        },
                    );
                }
                // Told as a timeout: nobody plugged one in.
                return Err(
                    anyhow::Error::new(NotPluggedIn { serial: None }).context(format!(
                        "none of the {} security keys asked for was plugged in within {} s",
                        keys.len(),
                        self.router.plug_in_timeout.as_secs()
                    )),
                );
            }
            if !asked {
                asked = true;
                tracing::info!(
                    keys = keys.len(),
                    "waiting for a security key holding one of the keys asked for"
                );
                let holders = self.holders(&keys).await;
                let names = crate::at_hand::names_of_all(&holders, Clone::clone);
                if session.is_none() {
                    let queued = Queued {
                        key: candidates.first().map(|candidate| candidate.popup.clone()),
                    };
                    session = self.popup_session(ticket, queued).await?;
                }
                let total = self.router.plug_in_timeout;
                let remaining = total.saturating_sub(started.elapsed());
                if let Some(session) = session.as_mut() {
                    show_best_effort(
                        session,
                        Shown::AnyKey {
                            keys: candidates
                                .iter()
                                .map(|candidate| candidate.popup.clone())
                                .collect(),
                            security_keys: names,
                            holders,
                            request: Some(request.clone()),
                            wait: Some(Wait::of(total, remaining)),
                        },
                    );
                } else if let Some(notifier) = self.notifier() {
                    let labels: Vec<&str> = candidates
                        .iter()
                        .map(|candidate| candidate.label.as_str())
                        .collect();
                    _notification = Some(notifier.show_for(
                        "Plug in a security key",
                        &format!("One holding {}", labels.join(" or ")),
                        remaining,
                    ));
                }
            }
            tokio::select! {
                biased;
                () = ticket.revoked() => bail!("cancelled by PIN eviction or key removal while waiting for a security key"),
                () = popup_cancelled(session.as_mut()) => return Err(anyhow::Error::new(CancelledInPopup)),
                () = tokio::time::sleep(crate::routing::PLUG_IN_POLL) => {}
            }
        }
    }

    /// The plugged-in security keys, after learning their serials and
    /// pairing proofs as a request would: each one's device path, YubiKey
    /// serial and make, for the log.
    pub async fn plugged_in(&self) -> Vec<PluggedIn> {
        self.router
            .plugged_in()
            .await
            .into_iter()
            .map(|(identity, plugged)| PluggedIn {
                device: identity,
                serial: plugged.serial,
                make: plugged.make,
            })
            .collect()
    }
}

/// Completes when the user cancels in the popup; never without one.
pub(super) async fn popup_cancelled(session: Option<&mut PopupSession>) {
    match session {
        Some(session) => session.cancelled().await,
        None => std::future::pending().await,
    }
}

/// Shows the selection in the popup once the router starts one, which
/// waits until it is on the screen.
pub(super) fn select_in_popup(
    session: &PopupSession,
    key: Option<(Key, Request)>,
    config: Arc<Config>,
) -> Result<OnSelect> {
    let shower = session.shower()?;
    let timeout_ms = u64::try_from(SELECTION_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    Ok(Box::new(move |plugged: Vec<Plugged>| {
        let security_keys = plugged
            .into_iter()
            .map(|plugged| {
                // A YubiKey's make is its model.
                let (model, make) = match plugged.serial {
                    Some(_) => (plugged.make, None),
                    None => (None, plugged.make),
                };
                config.security_key(Seen {
                    serial: plugged.serial,
                    pairing: plugged.pairing,
                    model,
                    make,
                })
            })
            .collect::<Vec<_>>();
        let (key, request) = key.map_or((None, None), |(key, request)| (Some(key), Some(request)));
        Box::pin(async move {
            shower
                .show_visibly(Shown::Select {
                    key,
                    devices: security_keys.len(),
                    timeout_ms,
                    security_keys,
                    request,
                })
                .await
                .map(|_seq| ())
        })
    }))
}

/// Shows which security key to plug in, in the popup. `key`: the SSH key,
/// unless loading.
/// `models`: the YubiKey models known by serial.
pub(super) fn wait_in_popup(
    session: &PopupSession,
    key: Option<(Key, Request)>,
    wanted: Option<SecurityKey>,
    config: Arc<Config>,
    models: HashMap<u32, String>,
    timeout: Duration,
) -> Result<OnWait> {
    let shower = session.shower()?;
    Ok(Box::new(move |missing, left| {
        let wait = Some(Wait::of(timeout, left));
        let name = |serial: u32| config.yubikey(serial, models.get(&serial).cloned());
        // What is waited for is the key's binding: `wanted`.
        let waited_for = wanted.clone().or_else(|| missing.serial().map(name));
        let request = key.as_ref().map(|(_, request)| request.clone());
        let state = match (missing, key.as_ref().map(|(key, _)| key.clone())) {
            (Missing::Elsewhere { other, .. }, Some(key)) => Shown::WrongKey {
                key,
                security_key: waited_for,
                other: other.map(name),
                request,
                wait,
            },
            (_, key) => Shown::NoKey {
                key,
                security_key: waited_for,
                request,
                wait,
            },
        };
        if let Err(error) = shower.show(state) {
            tracing::debug!(error = %format!("{error:#}"), "showing the wait in the popup failed");
        }
    }))
}

/// Shows in the popup that a login waits for any of the security keys
/// `holders` (in that order, its own first) of `keys`: once, since they
/// don't change while it waits.
pub(super) fn wait_any_in_popup(
    session: &PopupSession,
    keys: Vec<Key>,
    holders: Vec<Option<SecurityKey>>,
    request: Request,
    timeout: Duration,
) -> Result<OnWait> {
    let shower = session.shower()?;
    let mut shown = false;
    Ok(Box::new(move |_missing, left| {
        if std::mem::replace(&mut shown, true) {
            return;
        }
        let state = Shown::AnyKey {
            keys: keys.clone(),
            security_keys: crate::at_hand::names_of_all(&holders, Clone::clone),
            holders: holders.clone(),
            request: Some(request.clone()),
            wait: Some(Wait::of(timeout, left)),
        };
        if let Err(error) = shower.show(state) {
            tracing::debug!(error = %format!("{error:#}"), "showing the wait in the popup failed");
        }
    }))
}

/// Shows that a login waits for a security key holding any of the keys
/// `labels`, in a desktop notification that closes once it stops waiting.
pub(super) fn wait_any_notified(notifier: Arc<Notifier>, labels: Vec<String>) -> OnWait {
    let mut shown: Option<Notification> = None;
    Box::new(move |_missing, left| {
        if shown.is_none() {
            shown = Some(notifier.show_for(
                "Plug in a security key",
                &format!("One holding {}", labels.join(" or ")),
                left,
            ));
        }
    })
}

/// Shows which security key to plug in, in a desktop notification that
/// closes once the request stops waiting. `label`: the SSH key's, unless
/// loading.
pub(super) fn wait_notified(
    notifier: Arc<Notifier>,
    waiting: WaitingFor,
    wanted: Option<String>,
    config: Arc<Config>,
) -> OnWait {
    let mut shown: Option<Notification> = None;
    Box::new(move |missing, left| {
        let summary = wanted
            .clone()
            .or_else(|| missing.serial().map(|serial| config.yubikey_name(serial)))
            .map_or_else(
                || "Plug in your security key".to_owned(),
                |name| format!("Plug in {name}"),
            );
        let body = match (missing, &waiting) {
            (Missing::Elsewhere { other, .. }, WaitingFor::Key { label, .. }) => format!(
                "{} doesn't hold {label}.",
                other.map_or_else(
                    || "The security key plugged in".to_owned(),
                    |other| config.yubikey_name(other)
                )
            ),
            (Missing::Nothing { serial: Some(_) }, WaitingFor::Key { label, .. }) => {
                format!("It holds {label}.")
            }
            (_, WaitingFor::Key { label, .. }) => format!("The one holding {label}."),
            (_, WaitingFor::Load) => "To load its SSH keys into skagent.".to_owned(),
            (_, WaitingFor::Create { what, .. }) => format!("The one {what}."),
        };
        // Replacing the guard closes the previous notification.
        drop(shown.replace(notifier.show_for(&summary, &body, left)));
    })
}

/// Close a prompt when its particular plug-in disappears, irrespective of
/// which operation or prompt program asked the question.
pub(super) async fn while_present<T>(
    identity: &DeviceIdentity,
    prompt: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        biased;
        gone = unplugged(identity) => {
            tracing::info!(device = identity.path(), "the security key was unplugged while its PIN was asked for");
            Err(gone.context("the security key was unplugged while its PIN was asked for"))
        }
        answer = Box::pin(prompt) => answer,
    }
}

/// Completes once the security key `identity` is unplugged, with why:
/// looked at every [`crate::routing::PLUG_IN_POLL`]. Cancel-safe.
pub(super) async fn unplugged(identity: &DeviceIdentity) -> anyhow::Error {
    loop {
        tokio::time::sleep(crate::routing::PLUG_IN_POLL).await;
        if let Err(gone) = identity.ensure_present() {
            return gone;
        }
    }
}

/// Whether `device` is still the plug-in it was.
pub(super) fn still_plugged_in(device: &DeviceIdentity) -> bool {
    crate::device::identity_of(device.path()).is_ok_and(|current| current == *device)
}
