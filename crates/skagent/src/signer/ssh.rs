//! What SSH keys derived from a security key ask of it
//! (`docs/ssh-derived.md`): a signature, which derives the key anew from
//! the security key's answer, with the PIN and a touch, and creating a key.
//!
//! A signature is a [`Job`]: everything a signature with an sk key goes
//! through on its way to the security key applies unchanged. The answer is
//! checked against the credential's public key and the key's own before the
//! key signs ([`crate::age::check_answer`]'s rules), and the private key
//! lives for that one signature.

use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context as _, Result, bail, ensure};
use skagent_fido::{
    AGE_PUBLIC_KEY_BYTES, AGE_USER_ID_BYTES, Derivation, PairingCredential, SSH_DERIVED_RP_ID,
    SshCredential,
};
use skagent_popup::{Caller, Key, Queued, Request, State as Shown};
use skagent_secret::SecretBuffer;
use ssh_agent_lib::ssh_key::Signature;
use ssh_agent_lib::ssh_key::public::Ed25519PublicKey;

use super::create::{Creating, Touches, Unlocked};
use super::{
    Asked, Caching, Job, Signer, SigningTicket, Work, final_state, popup_request, show_best_effort,
};
use crate::age::{AnswerMismatch, signed_by};
use crate::derived::{self, DerivationId, DerivedKey, DerivedKeys, Ed25519Seed, Policy};
use crate::destination::{Purpose, Reach};
use crate::device::DeviceIdentity;
use crate::display::{self, MAX_COMMENT_CHARS};
use crate::peer;
use crate::pin_cache::{CachePolicy, CredentialKey, policy_for};
use crate::popup::PopupSession;
use crate::routing::RoutedDevice;
use crate::touchless::{self, Decision, Kind, Settings, Touch};
use crate::unlocked::Ended as UnlockEnded;

/// How a derived key is called where it has neither a label nor a comment.
const KEY_NAME: &str = "derived SSH key";

/// A signature with a derived SSH key.
struct DerivedSignJob<'a> {
    key: &'a DerivedKey,
    data: &'a [u8],
    purpose: &'a Purpose,
    /// Who asks, as the process list tells.
    caller: Option<&'a Caller>,
    credential: CredentialKey,
    popup_key: Key,
    described: String,
    name: String,
    policy: CachePolicy,
}

impl Job for DerivedSignJob<'_> {
    type Raw = Derivation;
    type Done = Signature;

    fn credential(&self) -> &CredentialKey {
        &self.credential
    }

    fn popup_key(&self) -> Key {
        self.popup_key.clone()
    }

    fn popup_request(&self) -> Request {
        popup_request(self.purpose, self.caller)
    }

    fn described(&self) -> &str {
        &self.described
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn purpose(&self) -> String {
        match self.caller {
            Some(caller) => format!("{} (asked by {})", self.purpose, peer::described(caller)),
            None => self.purpose.to_string(),
        }
    }

    fn needs_pin(&self) -> bool {
        // The credential is unusable without it (credProtect 3).
        true
    }

    fn policy(&self) -> CachePolicy {
        self.policy
    }

    fn doing(&self) -> &'static str {
        "signing"
    }

    fn work(&self, _touch: bool) -> Work<Derivation> {
        // Always with a touch: the security key refuses hmac-secret without
        // one, and is never asked (`skagent_fido::Device::derive_ssh`).
        let credential = self.key.credential().clone();
        let salt = self.key.salt();
        Box::new(move |device, pin| {
            let pin = pin.context("a derived key is never used without the PIN")?;
            device.derive_ssh(&credential, &salt, pin)
        })
    }

    fn accept(
        &self,
        answer: Derivation,
        asked: Asked,
        _device: &DeviceIdentity,
    ) -> Result<Signature> {
        ensure!(asked.pin, "a derived key was used without the PIN");
        // Before the PIN is cached, a binding made, or anything signed.
        if !signed_by(&answer, self.key.credential_key()) {
            return Err(anyhow::Error::new(AnswerMismatch::Signature));
        }
        let seed = Ed25519Seed::from_device_output(&answer.secret)?;
        drop(answer);
        if seed.public_key()? != *self.key.public() {
            return Err(anyhow::Error::new(AnswerMismatch::Key));
        }
        seed.sign(self.data)
    }

    fn done(&self, security_key: Option<skagent_popup::SecurityKey>) -> Shown {
        Shown::Signed {
            key: self.popup_key(),
            request: self.popup_request(),
            security_key,
        }
    }
}

/// A new derived key, not yet known to the agent: what its security key
/// answered, and what the agent remembers about the security key once it
/// commits.
pub(crate) struct CreatedSshKey {
    /// The credential it is derived from.
    pub credential: SshCredential,
    /// The credential's public key.
    pub credential_key: [u8; AGE_PUBLIC_KEY_BYTES],
    /// The new key's public key, from an answer the credential signed.
    pub public: Ed25519PublicKey,
    pin: SecretBuffer,
    routed: RoutedDevice,
    retries: u32,
    accepted_at: Instant,
    ticket: SigningTicket,
    /// skagent's pairing with its security key, if unlocking found or made
    /// one.
    pairing: Option<PairingCredential>,
    popup: Option<PopupSession>,
    popup_key: Key,
    security_key: Option<skagent_popup::SecurityKey>,
}

impl CreatedSshKey {
    /// Shows in the popup that the key exists.
    pub fn show_created(&mut self) {
        if let Some(session) = self.popup.as_mut() {
            show_best_effort(
                session,
                Shown::Signed {
                    key: self.popup_key.clone(),
                    request: Request::CreateSshKey,
                    security_key: self.security_key.clone(),
                },
            );
        }
    }
}

impl Signer {
    /// How the popup shows `key`.
    pub(crate) fn derived_popup_key(&self, key: &DerivedKey) -> Key {
        let fingerprint = key.fingerprint();
        let configured = self.config.key(&fingerprint);
        Key {
            emoji: configured.and_then(|configured| configured.emoji.clone()),
            label: display::plain(&self.derived_name(key), MAX_COMMENT_CHARS),
            fingerprint,
        }
    }

    /// `key`'s name: its label, else its comment, else what it is.
    fn derived_name(&self, key: &DerivedKey) -> String {
        self.config
            .label(&key.fingerprint())
            .or_else(|| key.user_comment())
            .unwrap_or(KEY_NAME)
            .to_owned()
    }

    /// `key` for prompts and logs: its name and fingerprint.
    pub(crate) fn describe_derived(&self, key: &DerivedKey) -> String {
        format!(
            "{} ({})",
            display::shown(&self.derived_name(key), MAX_COMMENT_CHARS),
            key.fingerprint()
        )
    }

    /// How long the PIN of `key`'s credential is cached by `key`'s own
    /// `--pin-policy` rule (or the default). A PIN its credential's keys
    /// share is kept under the strictest of theirs
    /// ([`Signer::derived_limit`]).
    #[must_use]
    pub fn policy_for_derived(&self, key: &DerivedKey) -> CachePolicy {
        policy_for(
            self.default_policy,
            &self.pin_policies,
            SSH_DERIVED_RP_ID,
            &key.fingerprint(),
        )
    }

    /// The policy a credential the derived keys `keys` share keeps its PIN
    /// under: the strictest of theirs. `None` without keys.
    #[must_use]
    pub fn derived_limit<'a>(
        &self,
        keys: impl IntoIterator<Item = &'a DerivedKey>,
    ) -> Option<CachePolicy> {
        keys.into_iter()
            .map(|key| self.policy_for_derived(key))
            .reduce(CachePolicy::stricter)
    }

    /// The same signer, keeping the PIN of each credential `keys` are
    /// derived from under the strictest of their policies
    /// ([`crate::pin_cache::PinCache::limit`]): for an agent that starts
    /// with them.
    #[must_use]
    pub fn with_derived(mut self, keys: &DerivedKeys) -> Self {
        let limits: Vec<(CredentialKey, Option<CachePolicy>)> = keys
            .credentials()
            .iter()
            .map(|(credential, _)| {
                let key = CredentialKey::new(SSH_DERIVED_RP_ID, credential.id());
                let limit = self.derived_limit(keys.of_credential(&key));
                (key, limit)
            })
            .collect();
        let now = Instant::now();
        let state = self.state.get_mut();
        for (key, limit) in limits {
            state.cache.limit(&key, limit, now);
        }
        self
    }

    /// Keeps the PIN of the credential `key` under `limit` from now on: the
    /// strictest policy of the keys derived from it, `None` without keys
    /// ([`crate::pin_cache::PinCache::limit`]).
    pub async fn limit_derived(&self, key: &CredentialKey, limit: Option<CachePolicy>) {
        self.state
            .lock()
            .await
            .cache
            .limit(key, limit, Instant::now());
    }

    /// Forgets what goes with the derived key `key` after its removal: its
    /// requests are revoked, and its credential's PIN is kept under
    /// `limit`, the strictest policy of the keys left on it. With none
    /// left (`None`), the credential's PIN, binding and last failure go
    /// too, as with an sk key's removal. Returns whether a PIN was dropped.
    pub async fn forget_derived(&self, key: &DerivedKey, limit: Option<CachePolicy>) -> bool {
        let mut state = self.state.lock().await;
        let mut bindings = self.router.bindings().await;
        // No awaits from here on: a cancelled caller can't stop halfway.
        // Dropping the sender closes the channel, which revokes.
        state.revocations.remove(&key.key_id());
        state.unlocks.end(&key.key_id(), UnlockEnded::Removed);
        let credential = key.key();
        state.cache.limit(&credential, limit, Instant::now());
        if limit.is_some() {
            return false;
        }
        bindings.forget(&credential);
        state.last_failure.remove(&credential);
        state.cache.evict(&credential)
    }

    /// Authorizes a request for `key`, see [`Signer::ticket_for`].
    pub async fn ticket_for_derived(&self, key: &DerivedKey) -> SigningTicket {
        self.ticket_for_key(key.key_id()).await
    }

    /// Signs `data` with `key` for `purpose`: the security key derives its
    /// secret (the PIN, a touch), the key is derived from it, checked, signs
    /// and is wiped. The PIN of its credential is cached under the
    /// strictest of its keys' policies, whatever this one's is.
    ///
    /// # Errors
    ///
    /// Returns an error where [`Signer::sign`] does, if the answer doesn't
    /// fit what is known of the key ([`AnswerMismatch`]), and for a
    /// forwarded request the configuration refuses.
    pub async fn sign_derived(
        &self,
        key: &DerivedKey,
        data: &[u8],
        ticket: SigningTicket,
        (purpose, caller, reach): (&Purpose, Option<&Caller>, Reach),
    ) -> Result<Signature> {
        // A touch, always: what `forwarded` can say is whether to refuse.
        let settings = Settings {
            verify_required: true,
            logins: Touch::Always,
            data: Touch::Always,
            forwarded: self
                .config
                .key(&key.fingerprint())
                .and_then(|configured| configured.forwarded)
                .unwrap_or_default(),
        };
        if touchless::decide(settings, Kind::of(purpose), reach) == Decision::Refuse {
            bail!(
                "{} refuses requests through a forwarded agent (forwarded = \"refuse\" in the \
                 configuration)",
                self.describe_derived(key)
            );
        }
        let job = DerivedSignJob {
            key,
            data,
            purpose,
            caller,
            credential: key.key(),
            popup_key: self.derived_popup_key(key),
            described: self.describe_derived(key),
            // Notifications show it: as safe as an sk key's name.
            name: display::shown(&self.derived_name(key), MAX_COMMENT_CHARS),
            policy: self.policy_for_derived(key),
        };
        self.run(&job, ticket).await
    }

    /// Creates a derived key with the policy `touch` and the derivation id
    /// `id` on a security key, picked like a load picks it: asks for its PIN,
    /// creates the credential SSH keys are derived from if the key holds
    /// none (a touch, `user_id` its random user id) and derives the key (a
    /// touch). A credential the security key lists has to have the public
    /// key `known` holds for it, if `known` holds it. Nothing is remembered
    /// before [`Signer::commit_created_ssh`].
    ///
    /// # Errors
    ///
    /// Returns an error if selection, the PIN prompt or the security key
    /// fails, the security key lists several credentials SSH keys are
    /// derived from or one with another public key than the one known, the
    /// answer isn't signed by the credential, or the request is revoked or
    /// cancelled.
    pub(crate) async fn create_ssh_key(
        &self,
        (user_id, id): ([u8; AGE_USER_ID_BYTES], DerivationId),
        known: &[(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])],
        ticket: SigningTicket,
    ) -> Result<CreatedSshKey> {
        let key = Key {
            emoji: None,
            label: "New SSH key".to_owned(),
            fingerprint: String::new(),
        };
        let queued = Queued {
            key: Some(key.clone()),
        };
        let mut session = self.popup_session(&ticket, queued).await?;
        if let Some(session) = session.as_mut() {
            show_best_effort(
                session,
                Shown::Finding {
                    key: key.clone(),
                    request: Request::CreateSshKey,
                    // Whichever security key is plugged in.
                    security_key: None,
                },
            );
        }
        let mut security_key = None;
        let created = self
            .create_ssh_on_device(
                (user_id, id),
                known,
                &ticket,
                &key,
                session.as_mut(),
                &mut security_key,
            )
            .await;
        match created {
            Ok(mut created) => {
                created.popup = session;
                created.security_key = security_key;
                Ok(created)
            }
            Err(error) => {
                if let Some(session) = session.as_mut()
                    && let Some(state) = final_state(
                        &error,
                        &ticket,
                        Some(key),
                        security_key,
                        Some(Request::CreateSshKey),
                    )
                {
                    show_best_effort(session, state);
                }
                Err(error)
            }
        }
    }

    async fn create_ssh_on_device(
        &self,
        (user_id, id): ([u8; AGE_USER_ID_BYTES], DerivationId),
        known: &[(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])],
        ticket: &SigningTicket,
        key: &Key,
        mut session: Option<&mut PopupSession>,
        security_key: &mut Option<skagent_popup::SecurityKey>,
    ) -> Result<CreatedSshKey> {
        let creating = Creating {
            request: Request::CreateSshKey,
            what: "a new SSH key",
            purpose: "create it (the key blinks once, or twice the first time)",
        };
        // Looking takes the PIN and no touch: a wrong PIN, or a credential
        // that isn't the one known, never asks for one.
        let known = known.to_vec();
        let Unlocked {
            routed,
            pin,
            listed,
            pairing,
        } = self
            .unlock_to_create(
                ticket,
                session.as_deref_mut(),
                (key, &creating),
                security_key,
                Arc::new(move |device, pin| {
                    let listed = device.ssh_credentials(pin)?;
                    derived::listed_credential(listed, &known)
                }),
            )
            .await?;
        let shown = Touches {
            ticket,
            key,
            creating: &creating,
            security_key: security_key.clone(),
        };
        let (routed, pin, (credential, credential_key), again) = if let Some(found) = listed {
            (routed, pin, found, false)
        } else {
            let (routed, pin, made) = shown
                .run(
                    session.as_deref_mut(),
                    false,
                    routed,
                    pin,
                    move |device, pin| device.create_ssh_credential(&user_id, pin),
                )
                .await
                .context("creating the credential SSH keys are derived from")?;
            tracing::info!(
                "created the credential SSH keys are derived from; touch the security key once \
                 more for the key"
            );
            (routed, pin, made, true)
        };

        let salt = derived::salt(Policy::Touch, &id);
        let derived_from = credential.clone();
        let (routed, pin, (answer, retries)) = shown
            .run(session, again, routed, pin, move |device, pin| {
                let answer = device.derive_ssh(&derived_from, &salt, pin)?;
                let retries = device.pin_retries()?;
                Ok((answer, retries))
            })
            .await
            .context("deriving the new SSH key")?;
        routed
            .identity
            .ensure_present()
            .context("after creating an SSH key")?;
        if !signed_by(&answer, &credential_key) {
            return Err(anyhow::Error::new(AnswerMismatch::Signature))
                .context("deriving the new SSH key");
        }
        let public = Ed25519Seed::from_device_output(&answer.secret)?.public_key()?;
        drop(answer);
        Ok(CreatedSshKey {
            credential,
            credential_key,
            public,
            pin,
            routed,
            retries,
            accepted_at: Instant::now(),
            ticket: ticket.clone(),
            pairing,
            popup: None,
            popup_key: key.clone(),
            security_key: None,
        })
    }

    /// Remembers what creating `created` showed: which security key holds
    /// its credential, and the PIN it accepted. `limit`: the strictest
    /// policy of the keys derived from the credential, the new one's
    /// included, which the credential's PIN is kept under from now on.
    /// `note`: the caller's own step, which makes the key known; it runs
    /// once everything here that can fail passed, and nothing here changes
    /// unless it succeeds. The caller holds the agent's state lock.
    ///
    /// # Errors
    ///
    /// Returns an error if the request was revoked meanwhile, the security
    /// key is gone, locked memory for the PIN can't be had, or `note`
    /// fails.
    pub(crate) async fn commit_created_ssh(
        &self,
        created: &mut CreatedSshKey,
        limit: CachePolicy,
        note: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let key = CredentialKey::new(SSH_DERIVED_RP_ID, created.credential.id());
        let mut state = self.state.lock().await;
        let mut bindings = self.router.bindings().await;
        // No awaits from here on: a cancelled caller can't stop halfway.
        created.ticket.check()?;
        let device = &created.routed.identity;
        device
            .ensure_present()
            .context("before remembering the new SSH key")?;
        let cached =
            if state.caching == Caching::Available && state.cache.effective(&key, limit).caches() {
                Some(
                    SecretBuffer::from_slice(created.pin.expose())
                        .context("allocating the new key's cached PIN")?,
                )
            } else {
                None
            };
        note()?;
        // Nothing fails from here on.
        let now = Instant::now();
        state.cache.limit(&key, Some(limit), now);
        bindings.bind(
            &key,
            device.clone(),
            created.routed.serial,
            created.pairing.take(),
        );
        created.pin.clear();
        if let Some(pin) = cached {
            state.cache.store(
                key,
                pin,
                device.clone(),
                created.retries,
                created.accepted_at,
                limit,
            );
        }
        Ok(())
    }
}
