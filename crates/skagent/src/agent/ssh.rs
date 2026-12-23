//! OpenSSH sessions and their operations.
use super::{
    AgentSession, QUERY_EXTENSION, SUPPORTED_EXTENSIONS, UNLOCK_DELAY_MAX_STEPS, UNLOCK_DELAY_STEP,
    asked_for, constraints_of, refuse,
};
use crate::bindings::Presence;
use crate::cancel::Hangup;
use crate::derived::store::DerivedKey;
use crate::destination::{self, Bound, Purpose, SESSION_BIND_EXTENSION};
use crate::identities::{AcceptedConstraints, Origin, SkIdentity, evaluate_constraints};
use crate::peer::{self, Client};
use crate::popup::cancelled_in_popup;
use crate::signer::{self, Candidate, Connection, Signing, SigningTicket};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use async_trait::async_trait;
use skagent_age::wire::UNWRAP_EXTENSION;
use skagent_core::pin_cache::CredentialKey;
use skagent_secret::SecretBuffer;
use ssh_agent_lib::agent::Session;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::extension::QueryResponse;
use ssh_agent_lib::proto::{
    AddIdentity, AddIdentityConstrained, Extension, Identity, PublicCredential, RemoveIdentity,
    Response, SignRequest, Unparsed,
};
use ssh_agent_lib::ssh_key::Signature;
use ssh_agent_lib::ssh_key::public::KeyData;
use std::sync::atomic::Ordering;
use std::time::Instant;
use zeroize::Zeroize as _;

impl AgentSession {
    async fn add(&self, identity: AddIdentity, constraints: AcceptedConstraints) -> Result<()> {
        let AcceptedConstraints {
            lifetime,
            destinations,
        } = constraints;
        let (mut state, now) = self.shared.state_now().await;
        let expires_at = lifetime
            .map(|lifetime| {
                now.checked_add(lifetime)
                    .ok_or_else(|| anyhow!("key lifetime of {} s is too large", lifetime.as_secs()))
            })
            .transpose()?;
        let identity = SkIdentity::from_credential(identity.credential, expires_at)?
            .with_destinations(destinations);

        if state.lock.is_some() {
            bail!("the agent is locked");
        }
        // Like OpenSSH: a key this connection can't see can't be replaced
        // through it either, e.g. to drop its destination constraints.
        if let Some(existing) = state.identities.find(&identity.key_data(), now) {
            self.visible(existing)?;
        }
        if let Some(other) = state.identities.sharing_credential(&identity) {
            bail!(
                "the key's credential (application and key handle) belongs to the loaded key {}",
                other.fingerprint()
            );
        }
        let (fingerprint, comment) = (identity.fingerprint(), identity.comment().to_owned());
        let destination_constraints = identity.destinations().len();
        let unknown_host_keys: usize = identity
            .destinations()
            .iter()
            .map(destination::DestinationConstraint::skipped_host_keys)
            .sum();
        // A forwarded agent's keys aren't this machine's to keep.
        let origin = if self.bindings.is_remote() {
            Origin::Forwarded
        } else {
            Origin::Local
        };
        let replaced = state.identities.add(identity, origin)?;
        tracing::info!(
            %fingerprint,
            %comment,
            lifetime_seconds = lifetime.map(|lifetime| lifetime.as_secs()),
            destination_constraints,
            replaced,
            "added key"
        );
        if unknown_host_keys > 0 {
            tracing::info!(
                %fingerprint,
                unknown_host_keys,
                "left host keys of types skagent doesn't know out of the key's destination constraints; \
                 sessions to hosts with only such keys can't use it"
            );
        }
        Ok(())
    }

    /// Whether the derived key `key` exists for this connection: the
    /// destinations its configuration names allow the hops the connection
    /// is bound to.
    pub(super) fn derived_visible(&self, key: &DerivedKey) -> Result<()> {
        let destinations = self.shared.derived_destinations();
        destination::permitted(constraints_of(&destinations, key), &self.bindings, None)
            .map(|_| ())
            .context("the key is not in the agent (as seen from this connection)")
    }

    /// Whether `identity` exists for this connection: its destination
    /// constraints allow the hops the connection is bound to.
    pub(super) fn visible(&self, identity: &SkIdentity) -> Result<()> {
        destination::permitted(identity.destinations(), &self.bindings, None)
            .map(|_| ())
            .context("the key is not in the agent (as seen from this connection)")
    }

    async fn remove(&self, credential: &PublicCredential) -> Result<()> {
        let PublicCredential::Key(key) = credential else {
            bail!("certificates are never held by this agent");
        };
        let (mut state, now) = self.shared.state_now().await;
        if state.lock.is_some() {
            bail!("the agent is locked");
        }
        let Some(existing) = state.identities.find(key, now) else {
            // A previous removal can have taken effect only in memory.
            if state.identities.retry_removal(key)? {
                return Ok(());
            }
            // A derived key: removed, and kept to recover it. What it holds
            // goes first, whatever comes of the rest: its requests, its
            // unlock, what batches keep for it. Written down then: if that
            // fails, it stays, holding nothing.
            let found = state
                .derived
                .find(key)
                .cloned()
                .ok_or_else(|| anyhow!("the key is not in the agent"))?;
            self.derived_visible(&found)?;
            self.shared.signer.release_derived(&found).await;
            let removed = state
                .derived
                .remove(key)?
                .ok_or_else(|| anyhow!("the key is not in the agent"))?;
            let limit = self
                .shared
                .signer
                .derived_limit(state.derived.of_credential(&removed.key()));
            let pin_dropped = self.shared.signer.forget_derived(&removed, limit).await;
            drop(state);
            tracing::info!(
                fingerprint = %removed.fingerprint(),
                descriptor = %removed.descriptor(),
                pin_dropped,
                "removed derived key; `skagent ssh recover` with its descriptor brings it back"
            );
            return Ok(());
        };
        self.visible(existing)?;
        let removed = state
            .identities
            .remove(key, now)
            .ok_or_else(|| anyhow!("the key is not in the agent"))?;
        let pin_dropped = self.shared.signer.forget(&removed).await;
        state.identities.check_saved()?;
        drop(state);
        tracing::info!(
            fingerprint = %removed.fingerprint(),
            comment = %removed.comment(),
            pin_dropped,
            "removed key"
        );
        Ok(())
    }

    async fn sign_with(&self, request: &SignRequest) -> Result<Signature> {
        tracing::debug!("signature request received");
        let PublicCredential::Key(key) = &request.credential else {
            bail!("certificates are never held by this agent");
        };
        // Copied out, so the state isn't locked while the device waits for a touch.
        let (identity, ticket) = {
            let (mut state, now) = self.shared.state_now().await;
            if state.lock.is_some() {
                bail!("the agent is locked");
            }
            let Some(identity) = state.identities.find(key, now).cloned() else {
                let derived = state
                    .derived
                    .find(key)
                    .cloned()
                    .ok_or_else(|| anyhow!("the key is not in the agent"))?;
                let may_hold = state.derived.owns_file();
                let ticket = self.shared.signer.ticket_for_derived(&derived).await;
                drop(state);
                return Box::pin(self.sign_with_derived(&derived, request, ticket, may_hold)).await;
            };
            let ticket = self.shared.signer.ticket_for(&identity).await;
            (identity, ticket)
        };
        // Destination constraints and the websafe rule, before the device.
        let purpose = destination::authorize_signature(
            &identity.key_data(),
            identity.application(),
            identity.destinations(),
            &self.bindings,
            &request.data,
        )?;
        // Who asks: a hint for the prompts, from the process list.
        let caller = self
            .client
            .as_ref()
            .and_then(|client| client.caller(!matches!(purpose, Purpose::Login { .. })));
        // The host by the name the user knows its key under, if any.
        let purpose = if purpose.lacks_name() {
            let asked = asked_for(caller.as_ref());
            purpose.named_by(&self.known_hosts().await, asked.as_deref())
        } else {
            purpose
        };
        self.wait_declined(&signer::credential_key(&identity))
            .await?;
        let next = self.offered_next(&purpose, key).await;
        // Only the device work is cut short when the client leaves; finding
        // the identity above (which reaps expired ones) always completes.
        let signature = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared.signer.sign(
                &identity,
                Signing {
                    data: &request.data,
                    purpose: &purpose,
                    caller: caller.as_ref(),
                    reach: self.bindings.reach(),
                },
                ticket,
                Connection {
                    peer: self.client.as_ref().and_then(Client::pinned),
                    next: &next,
                },
            ),
        )
        .await?;
        tracing::info!(
            fingerprint = %identity.fingerprint(),
            comment = %identity.comment(),
            by = caller.as_ref().map(peer::described),
            %purpose,
            "signed"
        );
        Ok(signature)
    }

    /// For a login with `key`, the keys ssh offers after it on this
    /// connection ([`Offered::after`]), each as the signer names it: a wait
    /// for `key`'s security key takes theirs too. None for anything else
    /// than a login: nothing else goes on to another key.
    async fn offered_next(&self, purpose: &Purpose, key: &KeyData) -> Vec<Candidate> {
        if !matches!(purpose, Purpose::Login { .. }) {
            return Vec::new();
        }
        let after: Vec<KeyData> = self.offered.after(key).into_iter().cloned().collect();
        if after.is_empty() {
            return Vec::new();
        }
        let (mut state, now) = self.shared.state_now().await;
        let mut next = Vec::new();
        for listed in &after {
            if let Some(identity) = state.identities.find(listed, now) {
                if self.visible(identity).is_ok() {
                    next.push(self.shared.signer.candidate(identity));
                }
            } else if let Some(derived) = state.derived.find(listed)
                && self.derived_visible(derived).is_ok()
            {
                next.push(self.shared.signer.derived_candidate(derived));
            }
        }
        next
    }

    /// Refuses a request for `credential` at once if the user ended a wait
    /// on this connection and its security key isn't plugged in: Esc during
    /// a login ends the login's waits, not just the first.
    ///
    /// # Errors
    ///
    /// Returns an error for such a request.
    async fn wait_declined(&self, credential: &CredentialKey) -> Result<()> {
        if !self.offered.declined() {
            return Ok(());
        }
        let presence = self
            .shared
            .signer
            .presence(std::slice::from_ref(credential))
            .await;
        ensure!(
            presence.first() != Some(&Presence::Absent),
            "a wait for a security key was ended in the popup on this connection: not waiting \
             again for this key's"
        );
        Ok(())
    }

    /// Signs `request` with the derived key `key`, authorized by `ticket`;
    /// `may_hold`: whether the agent may hold the key unlocked
    /// ([`DerivedKeys::owns_file`]).
    async fn sign_with_derived(
        &self,
        key: &DerivedKey,
        request: &SignRequest,
        ticket: SigningTicket,
        may_hold: bool,
    ) -> Result<Signature> {
        // Its credential isn't `ssh:`: like a FIDO key of another relying
        // party, it signs SSH logins and SSHSIG data, and nothing else. Its
        // destinations are the configuration's.
        let destinations = self.shared.derived_destinations();
        let purpose = destination::authorize_signature(
            &key.key_data(),
            skagent_fido::SSH_DERIVED_RP_ID,
            constraints_of(&destinations, key),
            &self.bindings,
            &request.data,
        )?;
        let caller = self
            .client
            .as_ref()
            .and_then(|client| client.caller(!matches!(purpose, Purpose::Login { .. })));
        let purpose = if purpose.lacks_name() {
            let asked = asked_for(caller.as_ref());
            purpose.named_by(&self.known_hosts().await, asked.as_deref())
        } else {
            purpose
        };
        self.wait_declined(&key.key()).await?;
        let next = self.offered_next(&purpose, &key.key_data()).await;
        let signature = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared.signer.sign_derived(
                key,
                Signing {
                    data: &request.data,
                    purpose: &purpose,
                    caller: caller.as_ref(),
                    reach: self.bindings.reach(),
                },
                ticket,
                may_hold,
                Connection {
                    peer: self.client.as_ref().and_then(Client::pinned),
                    next: &next,
                },
            ),
        )
        .await;
        // An unlock that began is watched before anything else is awaited.
        let signature = signature.map(|(signature, unlocked)| {
            if let Some(unlocked) = unlocked {
                self.watch_unlock(unlocked, key.clone());
            }
            signature
        });
        self.derived_by(key, signature.as_ref().map(|_| ())).await;
        let signature = signature?;
        tracing::info!(
            fingerprint = %key.fingerprint(),
            descriptor = %key.descriptor(),
            by = caller.as_ref().map(peer::described),
            %purpose,
            "signed with a derived key"
        );
        Ok(signature)
    }

    async fn lock_with(&self, mut passphrase: String) -> Result<()> {
        let stored = Self::store_passphrase(passphrase.as_bytes());
        passphrase.zeroize();
        let stored = stored?;

        let (mut state, _now) = self.shared.state_now().await;
        if state.lock.is_some() {
            bail!("the agent is already locked");
        }
        state.lock = Some(stored);
        let forgotten = self.shared.signer.forget_all().await;
        drop(state);
        tracing::info!(forgotten_pins = forgotten, "agent locked");
        Ok(())
    }

    async fn unlock_with(&self, mut passphrase: String) -> Result<()> {
        // Serializes all attempts, including their penalty wait.
        let _attempt = self.shared.unlock_attempts.lock().await;

        let penalty = {
            let (mut state, _now) = self.shared.state_now().await;
            let Some(stored) = &state.lock else {
                passphrase.zeroize();
                bail!("the agent is not locked");
            };
            let matches = !passphrase.is_empty() && stored.constant_time_eq(passphrase.as_bytes());
            passphrase.zeroize();
            if matches {
                state.lock = None;
                state.failed_unlocks = 0;
                tracing::info!("agent unlocked");
                return Ok(());
            }
            state.failed_unlocks = state
                .failed_unlocks
                .saturating_add(1)
                .min(UNLOCK_DELAY_MAX_STEPS);
            UNLOCK_DELAY_STEP.saturating_mul(state.failed_unlocks)
        };
        tokio::time::sleep(penalty).await;
        bail!(
            "wrong passphrase (waited {:.1} s before answering)",
            penalty.as_secs_f64()
        )
    }

    fn store_passphrase(passphrase: &[u8]) -> Result<SecretBuffer> {
        if passphrase.is_empty() {
            bail!("an empty lock passphrase is not allowed");
        }
        SecretBuffer::from_slice(passphrase).context("storing the lock passphrase in locked memory")
    }
}

/// The ssh-agent protocol, for [`SshSession`]: only the ssh-agent socket
/// reaches these.
impl AgentSession {
    async fn ssh_list(&mut self) -> Result<Vec<Identity>, AgentError> {
        let (visible, derived): (Vec<SkIdentity>, Vec<DerivedKey>) = {
            let (mut state, now) = self.shared.state_now().await;
            if state.lock.is_some() {
                return Ok(Vec::new());
            }
            let visible = state
                .identities
                .identities(now)
                .iter()
                .filter(|identity| self.visible(identity).is_ok())
                .cloned()
                .collect();
            let derived = state
                .derived
                .all()
                .iter()
                .filter(|key| self.derived_visible(key).is_ok())
                .cloned()
                .collect();
            (visible, derived)
        };
        // Unlocked ones first: of two keys a server accepts, ssh takes the
        // first, and an unlocked key asks for nothing. Then the keys on a
        // plugged-in security key, derived or not; of keys placed alike, the
        // sk keys first.
        let held = self
            .shared
            .signer
            .unlocked_among(&derived, self.bindings.reach())
            .await;
        let (held, derived): (Vec<DerivedKey>, Vec<DerivedKey>) = derived
            .into_iter()
            .partition(|key| held.contains(&key.key_id()));
        // Not under the state lock: placing the keys may ask the devices.
        let started = Instant::now();
        let placed = visible
            .iter()
            .map(|identity| (signer::credential_key(identity), identity.identity()))
            .chain(derived.iter().map(|key| (key.key(), key.identity())))
            .collect();
        let ordered = self.shared.signer.present_first(placed).await;
        tracing::debug!(
            keys = ordered.len(),
            duration_ms = crate::logging::millis(started.elapsed()),
            "listed the keys, those on a plugged-in security key first"
        );
        let listed = held
            .iter()
            .map(DerivedKey::identity)
            .chain(ordered)
            .collect();
        // ssh takes no listing beyond its limit, and then no key at all.
        let (listed, left_out): (Vec<Identity>, usize) = crate::frames::fitting(listed);
        self.offered.listed(
            listed
                .iter()
                .filter_map(|identity| match &identity.credential {
                    PublicCredential::Key(key) => Some(key.clone()),
                    PublicCredential::Cert(_) => None,
                })
                .collect(),
        );
        if left_out > 0 {
            tracing::warn!(
                left_out,
                listed = listed.len(),
                "left keys out of the listing, the last ones in its order: ssh reads 256 KiB of \
                 it at most, and nothing beyond"
            );
        }
        Ok(listed)
    }

    async fn ssh_sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        if let PublicCredential::Key(key) = &request.credential {
            self.offered.asked(key);
        }
        let signed = Box::pin(self.sign_with(&request)).await;
        // Esc during a login: none of its later requests waits again.
        if signed.as_ref().is_err_and(cancelled_in_popup) && !self.offered.declined() {
            self.offered.decline();
            tracing::debug!("cancelled in the popup: this connection's requests wait no more");
        }
        signed.map_err(|reason| refuse("signature request", &reason))
    }

    async fn ssh_add(&mut self, identity: AddIdentity) -> Result<(), AgentError> {
        self.add(identity, AcceptedConstraints::default())
            .await
            .map_err(|reason| refuse("adding a key", &reason))
    }

    async fn ssh_add_constrained(
        &mut self,
        request: AddIdentityConstrained,
    ) -> Result<(), AgentError> {
        let added = match evaluate_constraints(&request.constraints) {
            Ok(accepted) => self.add(request.identity, accepted).await,
            Err(reason) => Err(reason),
        };
        added.map_err(|reason| refuse("adding a key", &reason))
    }

    async fn ssh_remove(&mut self, identity: RemoveIdentity) -> Result<(), AgentError> {
        self.remove(&identity.credential)
            .await
            .map_err(|reason| refuse("removing a key", &reason))
    }

    async fn ssh_remove_all(&mut self) -> Result<(), AgentError> {
        let (mut state, now) = self.shared.state_now().await;
        if state.lock.is_some() {
            return Err(refuse("removing all keys", &anyhow!("the agent is locked")));
        }
        // What is held goes first, whatever comes of the rest: every PIN,
        // batch and unlock. Then the derived keys: if their removal can't be
        // written down, no key is removed.
        let forgotten = self.shared.signer.forget_all().await;
        let derived = state
            .derived
            .remove_all()
            .map_err(|reason| refuse("removing all keys", &reason))?;
        let credentials: Vec<CredentialKey> = state
            .identities
            .identities(now)
            .iter()
            .map(signer::credential_key)
            .chain(derived.iter().map(DerivedKey::key))
            .collect();
        let removed = state.identities.clear();
        self.shared.signer.remove_all(&credentials).await;
        state
            .identities
            .check_saved()
            .map_err(|error| refuse("remembering key removals", &error))?;
        drop(state);
        tracing::info!(
            removed,
            derived = derived.len(),
            forgotten_pins = forgotten,
            "removed all keys; `skagent ssh recover` brings back a derived one"
        );
        Ok(())
    }

    async fn ssh_extension(
        &mut self,
        extension: Extension,
    ) -> Result<Option<Extension>, AgentError> {
        // Processed while locked too, like OpenSSH: binding a new forwarded
        // connection must work before the agent is unlocked.
        if extension.name == SESSION_BIND_EXTENSION {
            return match self.bindings.bind(extension.details.as_ref()) {
                Ok(Bound::New { forwarding }) => {
                    tracing::debug!(
                        hops = self.bindings.len(),
                        forwarding,
                        "bound the connection to an SSH session"
                    );
                    Ok(None)
                }
                Ok(Bound::AlreadyBound) => Ok(None),
                Err(reason) => {
                    // Destination-constrained keys stay off this connection.
                    tracing::warn!(
                        reason = %format!("{reason:#}"),
                        "refused to bind a connection to its SSH session"
                    );
                    Err(AgentError::ExtensionFailure)
                }
            };
        }
        let age_forwarding = self.shared.age_forwarding.load(Ordering::SeqCst);
        if extension.name == QUERY_EXTENSION {
            return Extension::new_message(QueryResponse {
                extensions: SUPPORTED_EXTENSIONS
                    .iter()
                    .copied()
                    .chain(age_forwarding.then_some(UNWRAP_EXTENSION))
                    .map(str::to_owned)
                    .collect(),
            })
            .map(Some)
            .map_err(|error| refuse("answering a query", &anyhow!("{error}")));
        }
        // The one age request this socket takes, and only if told to.
        if extension.name == UNWRAP_EXTENSION && age_forwarding {
            return self
                .forwarded_unwrap(extension.details.as_ref())
                .await
                .map(Some)
                .map_err(|reason| refuse("a forwarded age request", &reason));
        }
        tracing::debug!(name = %extension.name, "unsupported extension");
        Err(AgentError::Failure)
    }

    async fn lock_agent(&mut self, passphrase: String) -> Result<(), AgentError> {
        self.lock_with(passphrase)
            .await
            .map_err(|reason| refuse("locking the agent", &reason))
    }

    async fn unlock_agent(&mut self, passphrase: String) -> Result<(), AgentError> {
        self.unlock_with(passphrase)
            .await
            .map_err(|reason| refuse("unlocking the agent", &reason))
    }
}

/// A connection to the ssh-agent socket: the ssh-agent protocol and
/// skagent's extensions to it. Nothing of the local control protocol is
/// reachable from here but the one forwarded request `--age-forwarding`
/// allows.
#[derive(Debug)]
pub(super) struct SshSession(pub(super) AgentSession);

#[async_trait]
impl Session for SshSession {
    /// A message of a type the protocol doesn't know is answered with
    /// `FAILURE` (RFC 9987 5.1), the library's default, and without its
    /// error in the log: `ssh-add -D` still sends SSH1's
    /// `REMOVE_ALL_RSA_IDENTITIES` (9) after the real request.
    async fn unknown_message(
        &mut self,
        message_type: u8,
        _payload: Unparsed,
    ) -> Result<Option<Response>, AgentError> {
        tracing::debug!(
            message_type,
            "answered a message of an unknown type with FAILURE"
        );
        Ok(None)
    }

    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        self.0.ssh_list().await
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        self.0.ssh_sign(request).await
    }

    async fn add_identity(&mut self, identity: AddIdentity) -> Result<(), AgentError> {
        self.0.ssh_add(identity).await
    }

    async fn add_identity_constrained(
        &mut self,
        request: AddIdentityConstrained,
    ) -> Result<(), AgentError> {
        self.0.ssh_add_constrained(request).await
    }

    async fn remove_identity(&mut self, identity: RemoveIdentity) -> Result<(), AgentError> {
        self.0.ssh_remove(identity).await
    }

    async fn remove_all_identities(&mut self) -> Result<(), AgentError> {
        self.0.ssh_remove_all().await
    }

    async fn extension(&mut self, extension: Extension) -> Result<Option<Extension>, AgentError> {
        self.0.ssh_extension(extension).await
    }

    async fn lock(&mut self, passphrase: String) -> Result<(), AgentError> {
        self.0.lock_agent(passphrase).await
    }

    async fn unlock(&mut self, passphrase: String) -> Result<(), AgentError> {
        self.0.unlock_agent(passphrase).await
    }
}
