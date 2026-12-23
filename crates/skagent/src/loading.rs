//! Resident loading stays inside the agent: no PIN crosses the agent socket.

use std::time::Instant;

use skagent_fido::{AGE_PUBLIC_KEY_BYTES, AgeCredential, PairingCredential};
use skagent_popup::{Key, SecurityKey, State};
use skagent_secret::SecretBuffer;

use crate::identities::SkIdentity;
use crate::popup::PopupSession;
use crate::routing::RoutedDevice;
use crate::signer::SigningTicket;

/// A successful authenticated enumeration, not yet committed to agent state.
/// Keeps the device locked until identity insertion and cache priming finish.
pub(crate) struct PreparedLoad {
    pub identities: Vec<SkIdentity>,
    /// The age credentials on the security key, with their public keys.
    pub age: Vec<(AgeCredential, [u8; AGE_PUBLIC_KEY_BYTES])>,
    /// The credentials SSH keys are derived from on the security key, with
    /// their public keys: one, or none.
    pub ssh: Vec<(skagent_fido::SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])>,
    pub pin: SecretBuffer,
    /// skagent's pairing on the key loaded from, if paired.
    pub pairing: Option<PairingCredential>,
    pub routed: RoutedDevice,
    pub retries: u32,
    pub accepted_at: Instant,
    pub ticket: SigningTicket,
    /// The popup this load was shown in, if any; dropping it lets the popup
    /// close.
    pub popup: Option<PopupSession>,
    /// The YubiKey loaded from, as the popup shows it.
    pub security_key: Option<SecurityKey>,
}

impl PreparedLoad {
    /// The popup and the CLI report the same committed counts.
    pub fn show_loaded(&mut self, keys: Vec<Key>, counts: skagent_control::Loaded) {
        if let Some(session) = self.popup.as_mut() {
            let state = State::Loaded {
                security_key: self.security_key.clone(),
                keys,
                derived_keys: counts.derived_keys,
                age_identities: counts.age_identities,
            };
            if let Err(error) = session.show(state) {
                tracing::debug!(error = %format!("{error:#}"), "showing the result in the popup failed");
            }
        }
    }
}
