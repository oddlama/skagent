//! Derived SSH key creation, unlock and recovery.
use super::*;

impl AgentSession {
    /// Answers `ssh-new@skagent`: derives a new SSH key from a security key
    /// and returns its public key line.
    pub(super) async fn ssh_new(&self, details: &[u8]) -> Result<Extension> {
        self.age_peer(Program::Agent)?;
        let derived::control::NewKey {
            mode,
            key_type,
            policy,
            comment,
            create_credential,
            permit,
        } = derived::control::decode_new_request(details)?;
        let create = match (create_credential, permit) {
            (false, _) => Create::Not,
            (true, None) => Create::Anywhere,
            (true, Some(permit)) => Create::On(
                self.shared
                    .permits
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take(&permit, Instant::now())
                    .context(
                        "the question this answers is older than ten minutes, or was answered \
                         already: nothing is made; ask again",
                    )?,
            ),
        };
        let mut user_id = [0_u8; skagent_fido::AGE_USER_ID_BYTES];
        rustix::rand::getrandom(&mut user_id, rustix::rand::GetRandomFlags::empty())
            .ok()
            .filter(|&written| written == user_id.len())
            .context("getting random bytes for the credential's user id")?;
        let descriptor = Descriptor {
            mode,
            key_type,
            policy,
            id: DerivationId::random()?,
        };
        let making = Making::New { user_id, create };
        let reply = match Box::pin(self.derive_and_note(making, descriptor, comment)).await {
            Ok(line) => derived::control::new_reply(&line)?,
            Err(error) => match errors::find::<NoCredentialOn>(&error) {
                Some(missing) => {
                    // Creating it later goes to this plug-in alone.
                    let permit = derived::control::Permit::random()?;
                    self.shared
                        .permits
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .grant(
                            permit.clone(),
                            (missing.device.clone(), missing.security_key.clone()),
                            Instant::now(),
                        );
                    derived::control::no_credential_reply(&derived::control::NoCredential {
                        security_key: missing.security_key.clone(),
                        permit,
                    })?
                }
                None => boot_refusal(error)?,
            },
        };
        Ok(Extension {
            name: derived::control::NEW_EXTENSION.to_owned(),
            details: Unparsed::from(reply),
        })
    }

    /// Makes the key `descriptor` names on a security key, new or recovered
    /// (`making`, [`Signer::create_ssh_key`]), and notes it with `comment`.
    /// Returns its public key line.
    async fn derive_and_note(
        &self,
        making: Making,
        descriptor: Descriptor,
        comment: Option<String>,
    ) -> Result<String> {
        // What could refuse the key once it is made, before the security
        // key is asked anything.
        let (ticket, known) = {
            let (state, _now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            state.derived.check_room()?;
            (self.shared.signer.ticket(), state.derived.credentials())
        };
        // Selection, the prompt and the touches end when the client leaves.
        // The commit below always runs to the end once it started.
        let mut created = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared.signer.create_ssh_key(
                making.clone(),
                descriptor,
                &known,
                ticket,
                MadeAs {
                    comment: comment.clone(),
                    command: self.cli_command(),
                },
            ),
        )
        .await?;
        let key = DerivedKey::new(
            created.credential.clone(),
            created.credential_key,
            descriptor,
            created.public.clone(),
            comment,
        )?;
        let key = match created.boot {
            Some(boot) => key.in_boot_state(boot)?,
            None => key,
        };
        let line = key.line()?;
        // The line as the client reads it: if it wouldn't take it, nothing
        // is committed.
        derived::control::decode_new_reply(&derived::control::new_reply(&line)?)
            .context("the key's line wouldn't read back")?;
        let (mut state, _now) = self.shared.state_now().await;
        ensure!(
            state.lock.is_none(),
            "the agent was locked while the key was derived; its descriptor is {}",
            key.descriptor()
        );
        // The PIN its credential's keys share, under the strictest policy
        // of theirs, this one's included.
        let limit = self
            .shared
            .signer
            .derived_limit(state.derived.of_credential(&key.key()).chain([&key]))
            .unwrap_or_else(|| self.shared.signer.policy_for_derived(&key));
        let fingerprint = key.fingerprint();
        let descriptor = key.descriptor().to_string();
        // Written down and known once nothing else can fail; if it can't
        // be written, nothing of it is kept.
        let derived = &mut state.derived;
        self.shared
            .signer
            .commit_created_ssh(&mut created, limit, || derived.add(key))
            .await?;
        drop(state);
        created.show_created();
        match making {
            Making::New { .. } => {
                tracing::info!(%fingerprint, %descriptor, "derived a new SSH key");
            }
            Making::Recover(expected) => tracing::info!(
                %fingerprint,
                %descriptor,
                checked = expected.is_some(),
                "recovered an SSH key from its security key"
            ),
        }
        Ok(line)
    }

    /// What a load from the security key in `loaded` does for derived keys:
    /// the ones the configuration names that it adds, and the credential
    /// they are derived from with the limit of its cached PIN, if keys
    /// derived from it are known or added. Of several such credentials it
    /// takes none, like creating a key.
    ///
    /// # Errors
    ///
    /// Returns an error if the security key lists the credential with
    /// another public key than the one known for it (before its PIN is
    /// cached or it is bound), or a configured key can't be made.
    pub(super) fn derived_on_load(
        &self,
        known: &DerivedKeys,
        loaded: &PreparedLoad,
    ) -> Result<DerivedOnLoad> {
        if loaded.ssh.len() > 1 {
            tracing::warn!(
                credentials = loaded.ssh.len(),
                "the security key holds several credentials SSH keys are derived from; \
                 skagent makes one, and uses none of several"
            );
            return Ok(DerivedOnLoad::default());
        }
        let Some((credential, credential_key)) =
            derived::store::listed_credential(loaded.ssh.clone(), &known.credentials())?
        else {
            return Ok(DerivedOnLoad::default());
        };
        let configured = self.shared.signer.configured_derived();
        if !configured.is_empty()
            && let Err(error) = known.check_room()
        {
            tracing::warn!(
                error = %format!("{error:#}"),
                "derived keys the configuration names can't be added"
            );
        }
        let pairing = loaded
            .pairing
            .as_ref()
            .map(|pairing| pairing.public_key)
            .or(loaded.routed.pairing);
        let serial = loaded.routed.serial.map(|serial| serial.to_string());
        let paired = pairing.as_ref().map(crate::config::pairing_name);
        let holds =
            |named: &str| Some(named) == serial.as_deref() || Some(named) == paired.as_deref();
        let adding = known.configured_additions(&configured, &credential, credential_key, holds)?;
        let key = CredentialKey::new(skagent_fido::SSH_DERIVED_RP_ID, credential.id());
        let limit = self
            .shared
            .signer
            .derived_limit(known.of_credential(&key).chain(&adding));
        Ok(DerivedOnLoad {
            adding,
            credential: limit.map(|limit| (key, limit)),
        })
    }

    /// After a request derived `key` (`outcome`), for a key a load added
    /// from the configuration and no derivation showed to be its
    /// credential's yet: one that signed or unlocked is its credential's
    /// now; one whose credential gave another key isn't, and is let go of,
    /// for a load of the security key that holds it to add it again.
    pub(super) async fn derived_by(&self, key: &DerivedKey, outcome: Result<(), &anyhow::Error>) {
        if key.verified() {
            return;
        }
        let another_key = outcome.err().is_some_and(|error| {
            errors::find::<AnswerMismatch>(error) == Some(&AnswerMismatch::Key)
        });
        let (mut state, _now) = self.shared.state_now().await;
        // Only the agent that keeps the file notes anything in it.
        if !state.derived.owns_file() {
            return;
        }
        if another_key {
            match state.derived.let_go(&key.key_data()) {
                Ok(Some(gone)) => {
                    let limit = self
                        .shared
                        .signer
                        .derived_limit(state.derived.of_credential(&gone.key()));
                    self.shared.signer.forget_derived(&gone, limit).await;
                    tracing::warn!(
                        fingerprint = %gone.fingerprint(),
                        descriptor = %gone.descriptor(),
                        "the security key derives another key for this one: it isn't on it. \
                         `skagent load` with the security key that holds it adds it again"
                    );
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(
                    error = %format!("{error:#}"),
                    "can't let go of a derived key that isn't its credential's"
                ),
            }
        } else if outcome.is_ok() {
            match state.derived.verified(&key.key_data()) {
                Ok(true) => tracing::info!(
                    fingerprint = %key.fingerprint(),
                    "a derived key the configuration names is its credential's"
                ),
                Ok(false) => {}
                Err(error) => tracing::warn!(
                    error = %format!("{error:#}"),
                    "can't remember that a derived key is its credential's"
                ),
            }
        }
    }

    /// Follows the unlock of `key` that just began, until it ends: its time,
    /// its notification ([`Signer::watch_unlock`]).
    pub(super) fn watch_unlock(&self, unlocked: Unlocked, key: DerivedKey) {
        let shared = Arc::clone(&self.shared);
        drop(tokio::spawn(async move {
            shared.signer.watch_unlock(unlocked, key).await;
        }));
    }

    /// Answers `ssh-unlock@skagent`: unlocks a derived key ahead of its
    /// first use, with the PIN and a touch, on a prompt that says what the
    /// unlock grants.
    pub(super) async fn ssh_unlock(&self, details: &[u8]) -> Result<Extension> {
        self.age_peer(Program::Agent)?;
        let named = derived::control::decode_unlock_request(details)?;
        let (key, ticket, may_hold) = {
            let (state, _now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            let key = state.derived.named(&named)?.clone();
            let ticket = self.shared.signer.ticket_for_derived(&key).await;
            (key, ticket, state.derived.owns_file())
        };
        // The prompt and the touch end when the client leaves.
        let unlocking = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared
                .signer
                .unlock_derived(&key, ticket, may_hold, self.cli_command()),
        )
        .await;
        // An unlock that began is watched before anything else is awaited.
        let unlocking = unlocking.map(|(ends, unlocked)| {
            let now = unlocked.is_some();
            if let Some(unlocked) = unlocked {
                self.watch_unlock(unlocked, key.clone());
            }
            (ends, now)
        });
        self.derived_by(&key, unlocking.as_ref().map(|_| ())).await;
        let (ends, now) = unlocking?;
        let seconds = ends.saturating_duration_since(Instant::now()).as_secs();
        Ok(Extension {
            name: derived::control::UNLOCK_EXTENSION.to_owned(),
            details: Unparsed::from(derived::control::unlock_reply(
                derived::control::UnlockReply { seconds, now },
            )?),
        })
    }

    /// A recovery never creates a credential. Failures with a remedy have
    /// their own replies; no diagnostic text goes over the socket.
    pub(super) async fn ssh_recover(&self, details: &[u8]) -> Result<Extension> {
        self.age_peer(Program::Agent)?;
        let recovery = derived::control::decode_recover_request(details)?;
        let reply = match self.recover_key(recovery).await {
            Ok(line) => derived::control::new_reply(&line)?,
            Err(error) => match errors::find::<RecoveryRefusal>(&error) {
                Some(reason) => {
                    tracing::info!(reason = %format!("{error:#}"), "recovered no SSH key");
                    reason.reply()?
                }
                None => boot_refusal(error)?,
            },
        };
        Ok(Extension {
            name: derived::control::RECOVER_EXTENSION.to_owned(),
            details: Unparsed::from(reply),
        })
    }

    /// `ssh.toml` already holds the original public key of a known or
    /// removed identity. Restoring its listing is not a test of usability.
    async fn recover_key(&self, recovery: derived::descriptor::Recovery) -> Result<String> {
        let (mut state, _now) = self.shared.state_now().await;
        ensure!(state.lock.is_none(), "the agent is locked");
        if let Some(known) = state
            .derived
            .all()
            .iter()
            .find(|known| *known.descriptor() == recovery.descriptor)
        {
            ensure!(
                recovery
                    .public
                    .as_ref()
                    .is_none_or(|public| public == known.public()),
                RecoveryRefusal::DifferentKey
            );
            return known.line();
        }
        if let Some(public) = &recovery.public {
            let removed = state
                .derived
                .removed()
                .iter()
                .find(|removed| *removed.descriptor() == recovery.descriptor);
            ensure!(
                removed.is_none_or(|removed| removed.public() == public),
                RecoveryRefusal::DifferentKey
            );
        }
        let Some(recovered) = state.derived.recover(&recovery.descriptor)? else {
            // Never known here: derived again, from its security key, and
            // checked against the line, or the one the configuration names.
            drop(state);
            let configured = self
                .shared
                .signer
                .configured_derived_key(&recovery.descriptor);
            if let (Some(line), Some(named)) = (&recovery.public, &configured) {
                ensure!(*line == named.public, RecoveryRefusal::DifferentKey);
            }
            let expected = recovery
                .public
                .or_else(|| configured.as_ref().map(|named| named.public.clone()));
            ensure!(
                !recovery.descriptor.mode.per_host() || expected.is_some(),
                RecoveryRefusal::NeedLine
            );
            let comment = recovery
                .comment
                .or_else(|| configured.and_then(|named| named.comment));
            return Box::pin(self.derive_and_note(
                Making::Recover(expected),
                recovery.descriptor,
                comment,
            ))
            .await;
        };
        let limit = self
            .shared
            .signer
            .derived_limit(state.derived.of_credential(&recovered.key()));
        self.shared
            .signer
            .limit_derived(&recovered.key(), limit)
            .await;
        drop(state);
        tracing::info!(
            fingerprint = %recovered.fingerprint(),
            descriptor = %recovered.descriptor(),
            "recovered a removed derived key"
        );
        recovered.line()
    }
}
