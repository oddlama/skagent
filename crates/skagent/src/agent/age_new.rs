//! Create or finish an age identity and commit the verified recipient.
use super::AgentSession;
use crate::cancel::Hangup;
use crate::peer::Program;
use anyhow::{Context as _, Result, ensure};
use skagent_age::wire::{self, NewReply};
use skagent_fido::AGE_USER_ID_BYTES;

impl AgentSession {
    /// Answers `AgeNew`: creates an identity on a security key and
    /// returns its recipient.
    pub(super) async fn age_new(&self, details: &[u8]) -> Result<Vec<u8>> {
        self.control_peer(Program::Agent)?;
        let another = wire::decode_new_request(details)?;
        let (ticket, inventory) = {
            let (state, _now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            (self.shared.signer.ticket(), state.age.creation_inventory()?)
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
                inventory,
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
        Ok(NewReply {
            recipient,
            finished: created.finished,
        }
        .encode())
    }
}
