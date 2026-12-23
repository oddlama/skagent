//! Authenticated enumeration followed by one non-cancellable commit.
use super::{AgentSession, DerivedOnLoad};
use crate::cancel::Hangup;
use crate::derived::store::DerivedKey;
use crate::loading::PreparedLoad;
use anyhow::{Context as _, Result, ensure};

impl AgentSession {
    /// A local CLI enrollment imports only its own freshly verified key.
    pub(super) async fn ssh_enroll(&self, details: &[u8]) -> Result<Vec<u8>> {
        self.control_peer(crate::peer::Program::Agent)?;
        let application = std::str::from_utf8(details)
            .context("decoding SSH application")?
            .parse()?;
        let ticket = {
            let (state, _) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            state.identities.check_enrollment_room()?;
            self.shared.signer.ticket()
        };
        let prepared = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared
                .signer
                .prepare_enrollment(application, self.cli_command(), ticket),
        )
        .await;
        let mut enrollment = match prepared {
            Ok(enrollment) => enrollment,
            Err(error) if crate::errors::has::<skagent_fido::ApplicationOccupied>(&error) => {
                return Ok(Vec::new());
            }
            Err(error) => return Err(error),
        };
        let result = self.commit_enrollment(&mut enrollment.load).await;
        enrollment.finish(result)
    }

    async fn commit_enrollment(&self, loaded: &mut PreparedLoad) -> Result<()> {
        let (mut state, now) = self.shared.state_now().await;
        ensure!(
            state.lock.is_none(),
            "the agent was locked during enrollment"
        );
        loaded.ticket.check()?;
        let [key] = loaded.identities.as_slice() else {
            anyhow::bail!("expected one new SSH credential")
        };
        ensure!(
            state.identities.find(&key.key_data(), now).is_none(),
            "the new resident SSH key is already loaded"
        );
        let imports = state.identities.resident_imports(&loaded.identities, now)?;
        let fingerprint = key.fingerprint();
        self.shared
            .signer
            .prime_loaded(loaded, &imports, None, || Ok(()))
            .await?;
        state.identities.add_resident(imports).context(
            "the new resident key is loaded but not saved; `skagent load` can find it again",
        )?;
        tracing::info!(%fingerprint, "created and loaded a resident SSH key");
        Ok(())
    }

    pub(super) async fn load_resident(&self, details: &[u8]) -> Result<Vec<u8>> {
        ensure!(details.is_empty(), "resident loading takes no arguments");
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
        self.commit_load(&mut loaded)
            .await
            .inspect_err(|error| loaded.show_failure(error))
    }

    async fn commit_load(&self, loaded: &mut PreparedLoad) -> Result<Vec<u8>> {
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
        } = self.derived_on_load(&state.derived, loaded)?;
        let derived_count =
            u32::try_from(adding.len()).context("too many derived keys for the loading reply")?;
        let added: Vec<String> = adding.iter().map(DerivedKey::fingerprint).collect();
        let derived = &mut state.derived;
        self.shared
            .signer
            .prime_loaded(loaded, &imports, derived_key, || derived.add_all(adding))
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
        let persisted = state.identities.add_resident(imports);
        let new_identities = state.age.found(&loaded.age);
        persisted.context("resident keys loaded in memory but not saved")?;
        if age_count > 0 {
            tracing::info!(
                found = age_count,
                new = new_identities,
                "found age identities on the security key"
            );
        }
        let counts = skagent_control::Loaded {
            keys: count,
            age_identities: age_count,
            derived_keys: derived_count,
        };
        loaded.show_loaded(shown, counts);
        Ok(counts.encode())
    }
}
