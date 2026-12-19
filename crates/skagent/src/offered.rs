//! What ssh was offered on one connection to the agent, and what it asked
//! for: the keys the agent listed to it, in that order, and those it asked
//! to sign with.
//!
//! ssh binds the connection to its session, lists the agent's keys, and
//! offers them to the server one by one, in the agent's order where its
//! configuration names none. It asks the agent to sign only with a key the
//! server accepted. So a login's signature request also tells which keys
//! ssh offers after it: those listed after it that it hasn't asked for. A
//! wait for the first key's security key takes theirs too
//! (`Signer::sign`'s `Connection`).

/// What ssh was offered on one connection, and asked for. `K` is a key's
/// public key: `KeyData` in the agent.
#[derive(Debug, Clone)]
pub struct Offered<K> {
    /// The keys last listed to the connection, in that order.
    listed: Vec<K>,
    /// The listed keys ssh asked to sign with, each once.
    asked: Vec<K>,
    /// The user ended a wait for a security key on this connection: none
    /// of its later requests waits.
    declined: bool,
}

impl<K> Default for Offered<K> {
    fn default() -> Self {
        Self {
            listed: Vec::new(),
            asked: Vec::new(),
            declined: false,
        }
    }
}

impl<K: PartialEq + Clone> Offered<K> {
    /// The agent listed `keys` to the connection, in this order. What ssh
    /// asked for before stays asked for.
    pub fn listed(&mut self, keys: Vec<K>) {
        self.listed = keys;
    }

    /// ssh asked to sign with `key`: it isn't offered next any more. Only
    /// listed keys are noted, so what is noted stays as small as the
    /// listing.
    pub fn asked(&mut self, key: &K) {
        if self.listed.contains(key) && !self.asked.contains(key) {
            self.asked.push(key.clone());
        }
    }

    /// The keys listed after `key` that ssh hasn't asked for, in their
    /// order: those ssh offers next. None for a key that wasn't listed.
    #[must_use]
    pub fn after(&self, key: &K) -> Vec<&K> {
        let Some(at) = self.listed.iter().position(|listed| listed == key) else {
            return Vec::new();
        };
        self.listed
            .iter()
            .skip(at.saturating_add(1))
            .filter(|listed| !self.asked.contains(listed))
            .collect()
    }

    /// The user ended a wait for a security key on this connection.
    pub fn decline(&mut self) {
        self.declined = true;
    }

    /// Whether the user ended a wait on this connection: its later
    /// requests don't wait for a security key.
    #[must_use]
    pub fn declined(&self) -> bool {
        self.declined
    }
}
