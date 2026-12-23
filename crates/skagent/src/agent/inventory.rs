//! Public inventory snapshots for the local control client.
use super::{AgentSession, constraints_of};
use crate::derived::store::DerivedKey;
use crate::destination::{self, DestinationConstraint};
use crate::listing::{self, Held, Holder};
use crate::peer::Program;
use crate::signer;
use anyhow::{Context as _, Result, ensure};
use skagent_age::{
    RecipientHash,
    wire::{self, ListReply},
};
use skagent_core::pin_cache::KeyId;
use std::time::SystemTime;

impl AgentSession {
    /// Answers `AgeList` with the identities the agent knows.
    pub(super) async fn age_list(&self, details: &[u8]) -> Result<Vec<u8>> {
        self.control_peer(Program::Agent)?;
        wire::check_simple_request(details)?;
        let (state, _now) = self.shared.state_now().await;
        ensure!(state.lock.is_none(), "the agent is locked");
        let identities = state
            .age
            .all()
            .iter()
            .map(|identity| identity.recipient().cloned())
            .collect();
        ListReply { identities }.encode()
    }

    /// Answers `Status`: the keys the agent holds, under their
    /// security keys (`skagent status`). For skagent's command line only, and
    /// not while the agent is locked.
    pub(super) async fn list(&self, details: &[u8]) -> Result<Vec<u8>> {
        self.control_peer(Program::Agent)?;
        ensure!(
            details == skagent_control::STATUS_REQUEST,
            "unsupported status request"
        );
        let keys = {
            let (mut state, now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            let wall = SystemTime::now();
            let mut keys: Vec<(KeyId, Held)> = state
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
                        grant: None,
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
                        KeyId::of(signer::credential_key(identity)),
                        Held::Ssh(Holder::default(), key),
                    )
                })
                .collect();
            let active = state.derived.all().len();
            for key in state.derived.all() {
                keys.push((
                    key.key_id(),
                    Held::Derived(Holder::default(), self.derived_listed(key)?),
                ));
            }
            keys.extend(state.age.all().iter().map(|identity| {
                let listed = listing::AgeIdentity {
                    recipient: identity.recipient().map(ToString::to_string),
                    recipient_hash: identity
                        .recipient()
                        .map(|recipient| listing::hex(RecipientHash::of(recipient).as_bytes())),
                    pin_kept_until: None,
                };
                (
                    KeyId::of(identity.key()),
                    Held::Age(Holder::default(), listed),
                )
            }));
            let mut removed = Vec::new();
            for key in state.derived.removed() {
                removed.push(self.derived_listed(key)?);
            }
            let age = self.shared.signer.age_enabled().then(|| state.age.health());
            (
                keys,
                active,
                removed,
                state.identities.health(),
                state.derived.health(),
                age,
            )
        };
        let (keys, active, removed, resident, ssh, age) = keys;
        let mut listed = self.shared.signer.listing(keys).await;
        listed.stores.keys = resident;
        listed.stores.ssh = ssh;
        listed.stores.age = age;
        listed.capacity = listing::Capacity::new(active, removed.len());
        if ssh.warning().is_some() {
            listed.capacity.remaining = 0;
        }
        listed.removed = removed;
        let details = serde_json::to_vec(&listed).context("encoding the listing")?;
        Ok(details)
    }

    /// Static fields only. The signer snapshots live state once for all active keys.
    fn derived_listed(&self, key: &DerivedKey) -> Result<listing::DerivedKey> {
        let shown = self.shared.signer.derived_popup_key(key);
        Ok(listing::DerivedKey {
            label: self.shared.signer.derived_name(key),
            emoji: shown.emoji,
            fingerprint: shown.fingerprint,
            policy: key.descriptor().policy.label().to_owned(),
            descriptor: key.descriptor().to_string(),
            line: key.line()?,
            pin_kept_until: None,
            unlocked_until: None,
            unchecked: !key.verified(),
            destinations: constraints_of(&self.shared.derived_destinations(), key)
                .iter()
                .map(DestinationConstraint::described)
                .collect(),
        })
    }
}
