//! Imports and status snapshots.
use super::*;

impl AgentSession {
    pub(super) async fn load_resident(&self, details: &[u8]) -> Result<Extension> {
        ensure!(
            details.is_empty(),
            "resident loading takes no extension arguments"
        );
        // Through a forwarded agent, another machine could make a PIN prompt
        // pop up here; only `skagent load` on this machine may.
        ensure!(
            !self.bindings.is_remote(),
            "resident keys are only loaded on request from this machine, not through a forwarded agent"
        );
        let ticket = {
            let (state, _now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            self.shared.signer.ticket()
        };
        // Selection, prompt and enumeration end when the client leaves. The
        // commit below always runs to the end once it started.
        let mut loaded = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared.signer.prepare_load(ticket),
        )
        .await?;
        let (mut state, now) = self.shared.state_now().await;
        ensure!(
            state.lock.is_none(),
            "the agent was locked during resident loading"
        );
        loaded.ticket.check()?;
        let imports = state.identities.resident_imports(&loaded.identities, now)?;
        // Before the key's PIN is cached or a credential bound to it.
        state.age.check_found(&loaded.age)?;
        let count = u32::try_from(imports.len())
            .context("too many resident identities for the loading reply")?;
        let age_count = u32::try_from(loaded.age.len())
            .context("too many age identities for the loading reply")?;
        // Derived keys the configuration names, on this security key, that
        // this machine doesn't know: added unverified, written down inside
        // the commit.
        let DerivedOnLoad {
            adding,
            credential: derived_key,
        } = self.derived_on_load(&state.derived, &loaded)?;
        let derived_count =
            u32::try_from(adding.len()).context("too many derived keys for the loading reply")?;
        let added: Vec<String> = adding.iter().map(DerivedKey::fingerprint).collect();
        let derived = &mut state.derived;
        self.shared
            .signer
            .prime_loaded(&mut loaded, &imports, derived_key, || {
                derived.add_all(adding)
            })
            .await?;
        for fingerprint in added {
            tracing::info!(
                %fingerprint,
                "added a derived SSH key the configuration names; its first use checks it"
            );
        }
        let shown = imports
            .iter()
            .map(|identity| self.shared.signer.popup_key(identity))
            .collect();
        // No awaits from cache commit through identity insertion.
        for identity in &imports {
            tracing::info!(fingerprint = %identity.fingerprint(), comment = %identity.comment(), "loaded resident SSH key");
        }
        state.identities.add_resident(imports);
        let new_identities = state.age.found(&loaded.age);
        if age_count > 0 {
            tracing::info!(
                found = age_count,
                new = new_identities,
                "found age identities on the security key"
            );
        }
        loaded.show_loaded(shown);
        // Three counts: the SSH keys, the age identities on the key, and
        // the derived keys added.
        let mut reply = count.to_be_bytes().to_vec();
        reply.extend_from_slice(&age_count.to_be_bytes());
        reply.extend_from_slice(&derived_count.to_be_bytes());
        Ok(Extension {
            name: LOAD_KEYS_EXTENSION.to_owned(),
            details: Unparsed::from(reply),
        })
    }

    /// Answers `age-new@skagent`: creates an identity on a security key and
    /// returns its recipient.
    pub(super) async fn age_new(&self, details: &[u8]) -> Result<Extension> {
        self.age_peer(Program::Agent)?;
        let another = wire::decode_new_request(details)?;
        let (ticket, finished) = {
            let (state, _now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            // Before the security key is asked anything.
            state.age.check_room()?;
            // What it has a recipient for: any other identity on the key is
            // one a missed touch left, or one made elsewhere, to finish.
            let finished = state
                .age
                .all()
                .iter()
                .filter(|identity| identity.recipient().is_some())
                .map(|identity| identity.credential().clone())
                .collect::<Vec<_>>();
            (self.shared.signer.ticket(), finished)
        };
        let mut user_id = [0_u8; AGE_USER_ID_BYTES];
        rustix::rand::getrandom(&mut user_id, rustix::rand::GetRandomFlags::empty())
            .ok()
            .filter(|&written| written == user_id.len())
            .context("getting random bytes for the new credential's user id")?;
        // Selection, the prompt and the touches end when the client leaves.
        // The commit below always runs to the end once it started.
        let mut created = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared.signer.create_age_identity(
                user_id,
                another,
                finished,
                ticket,
                self.cli_command(),
            ),
        )
        .await?;
        let recipient = created.recipient.clone();
        let (mut state, _now) = self.shared.state_now().await;
        ensure!(
            state.lock.is_none(),
            "the agent was locked while the identity was created; `skagent load` finds it"
        );
        // Known once nothing else can fail; if its credential is known
        // with another recipient or public key, nothing of it is kept.
        let (credential, credential_key) = (created.credential.clone(), created.credential_key);
        let age = &mut state.age;
        self.shared
            .signer
            .commit_created(&mut created, || {
                age.check_created(&credential, credential_key, &recipient)?;
                ensure!(
                    age.created(&credential, credential_key, &recipient),
                    "the new identity couldn't be noted"
                );
                Ok(())
            })
            .await?;
        drop(state);
        created.show_created();
        if created.finished {
            tracing::info!(
                recipient = %recipient.abbreviated(),
                "finished an age identity the security key held: its recipient is known now"
            );
        } else {
            tracing::info!(recipient = %recipient.abbreviated(), "created an age identity");
        }
        Ok(Extension {
            name: NEW_EXTENSION.to_owned(),
            details: Unparsed::from(
                NewReply {
                    recipient,
                    finished: created.finished,
                }
                .encode(),
            ),
        })
    }

    /// Answers `age-batch@skagent`: opens a batch for the command line
    /// tool at the other end. It lasts as long as this connection at most.
    pub(super) async fn age_batch(&mut self, details: &[u8]) -> Result<Extension> {
        let peer = self.age_peer(Program::Agent)?;
        let request = BatchRequest::decode(details).context("decoding the request for a batch")?;
        ensure!(self.batch.is_none(), "the connection has its batch already");
        // Without a pidfd nothing ties the batch to its tool, and no
        // process could be proven to descend from it.
        let tool = peer
            .pidfd()
            .context(
                "batches need a kernel that pins the peer of a connection (SO_PEERPIDFD, \
                 Linux 6.5)",
            )?
            .try_clone()
            .context("keeping a pidfd of the batch's tool")?;
        let tool_pid = peer.pid();
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        let command = Command {
            words: display::plain(&request.command, MAX_COMMAND_CHARS),
            directory: peer.directory(home.as_deref()),
        };
        let opened = {
            let (state, _now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            self.shared
                .signer
                .open_batch(
                    (tool_pid, tool),
                    command,
                    Duration::from_secs(u64::from(request.seconds)),
                    Numbers {
                        files: request.files.map(u64::from),
                        signatures: request.signatures.map(u64::from),
                    },
                )
                .await?
        };
        let seconds = u32::try_from(opened.lasts.as_secs()).unwrap_or(u32::MAX);
        tracing::info!(
            batch = %opened.id,
            command = %opened.command,
            directory = opened.directory.as_deref(),
            seconds,
            files = opened.numbers.files,
            signatures = opened.numbers.signatures,
            pid = tool_pid,
            "opened a batch: the first decryption or signature with each key its command asks \
             for takes the PIN and a touch, the following ones neither"
        );
        self.batch = Some(OpenBatch {
            id: opened.id,
            shared: Arc::clone(&self.shared),
        });
        let shared = Arc::clone(&self.shared);
        drop(tokio::spawn(async move {
            shared.signer.watch_batch(opened).await;
        }));
        Ok(Extension {
            name: BATCH_EXTENSION.to_owned(),
            details: Unparsed::from(
                BatchReply {
                    seconds,
                    files: request.files,
                    signatures: request.signatures,
                }
                .encode(),
            ),
        })
    }

    /// Answers `age-list@skagent` with the identities the agent knows.
    pub(super) async fn age_list(&self, details: &[u8]) -> Result<Extension> {
        self.age_peer(Program::Agent)?;
        wire::check_simple_request(details)?;
        let (state, _now) = self.shared.state_now().await;
        ensure!(state.lock.is_none(), "the agent is locked");
        let identities = state
            .age
            .all()
            .iter()
            .map(|identity| identity.recipient().cloned())
            .collect();
        Ok(Extension {
            name: LIST_EXTENSION.to_owned(),
            details: Unparsed::from(ListReply { identities }.encode()?),
        })
    }

    /// Answers `list@skagent`: the keys the agent holds, under their
    /// security keys (`skagent list`). For skagent's command line only, and
    /// not while the agent is locked.
    pub(super) async fn list(&self, details: &[u8]) -> Result<Extension> {
        self.age_peer(Program::Agent)?;
        wire::check_simple_request(details)?;
        let keys = {
            let (mut state, now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            let wall = SystemTime::now();
            let mut keys: Vec<(CredentialKey, Held)> = state
                .identities
                .identities(now)
                .iter()
                .map(|identity| {
                    let shown = self.shared.signer.popup_key(identity);
                    let key = listing::SshKey {
                        label: self.shared.signer.listed_label(identity),
                        emoji: shown.emoji,
                        comment: identity.comment().to_owned(),
                        fingerprint: shown.fingerprint,
                        pin_kept_until: None,
                        expires_at: identity
                            .expires_at()
                            .map(|at| listing::unix_at(wall, at.saturating_duration_since(now))),
                        destinations: identity
                            .destinations()
                            .iter()
                            .map(destination::DestinationConstraint::described)
                            .collect(),
                    };
                    (
                        signer::credential_key(identity),
                        Held::Ssh(Holder::default(), key),
                    )
                })
                .collect();
            let mut derived = Vec::new();
            for key in state.derived.all() {
                derived.push((key.clone(), self.derived_listed(key, wall).await?));
            }
            keys.extend(
                derived
                    .into_iter()
                    .map(|(key, listed)| (key.key(), Held::Derived(Holder::default(), listed))),
            );
            keys.extend(state.age.all().iter().map(|identity| {
                let listed = listing::AgeIdentity {
                    recipient: identity.recipient().map(ToString::to_string),
                    recipient_hash: identity
                        .recipient()
                        .map(|recipient| listing::hex(RecipientHash::of(recipient).as_bytes())),
                    pin_kept_until: None,
                };
                (identity.key(), Held::Age(Holder::default(), listed))
            }));
            let mut removed = Vec::new();
            for key in state.derived.removed() {
                removed.push(self.derived_listed(key, wall).await?);
            }
            (keys, removed)
        };
        let (keys, removed) = keys;
        let mut listed = self.shared.signer.listing(keys).await;
        listed.removed = removed;
        let details = serde_json::to_vec(&listed).context("encoding the listing")?;
        Ok(Extension {
            name: listing::EXTENSION.to_owned(),
            details: Unparsed::from(details),
        })
    }

    /// The derived key `key` as `skagent list` shows it, at wall time
    /// `wall`: unlocked until when, if it is.
    async fn derived_listed(
        &self,
        key: &DerivedKey,
        wall: SystemTime,
    ) -> Result<listing::DerivedKey> {
        let shown = self.shared.signer.derived_popup_key(key);
        let unlocked_until = self
            .shared
            .signer
            .unlock_ends(&key.key_id())
            .await
            .map(|ends| listing::unix_at(wall, ends.saturating_duration_since(Instant::now())));
        Ok(listing::DerivedKey {
            label: shown.label,
            emoji: shown.emoji,
            fingerprint: shown.fingerprint,
            policy: key.descriptor().policy.label().to_owned(),
            descriptor: key.descriptor().to_string(),
            line: key.line()?,
            pin_kept_until: None,
            unlocked_until,
            unchecked: !key.verified(),
            destinations: constraints_of(&self.shared.derived_destinations(), key)
                .iter()
                .map(DestinationConstraint::described)
                .collect(),
        })
    }
}
