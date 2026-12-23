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
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use skagent_fido::{
    AGE_PUBLIC_KEY_BYTES, AGE_USER_ID_BYTES, Confirmation, Derivation, PairingCredential,
    SSH_DERIVED_RP_ID, SshCredential,
};
use skagent_popup::{Caller, CommandLine, Key, Queued, Request, State as Shown};
use skagent_secret::SecretBuffer;
use ssh_agent_lib::ssh_key::Signature;
use ssh_agent_lib::ssh_key::public::KeyData;

use super::batch::{KeptForBatch, SshOffer};
use super::create::{Creating, Opened, Touches};
use super::{
    Asked, Caching, Candidate, Connection, Job, Signer, Signing, SigningTicket, Touchless, Work,
    final_state, log_started, popup_request, show_best_effort, still_plugged_in,
};
use crate::age::{AnswerMismatch, confirmed_by, signed_by};
use crate::derived;
use crate::derived::descriptor::{Descriptor, Mode};
use crate::derived::machine::{BootState, Inputs};
use crate::derived::store::{DerivedKey, DerivedKeys};
use crate::destination::{Purpose, Reach};
use crate::device::Present as _;
use crate::errors;
use crate::peer;
use crate::popup::PopupSession;
use crate::routing::RoutedDevice;
use skagent_core::batch::{Keeping, Member, Signed as BatchSigned};
use skagent_core::device::DeviceIdentity;
use skagent_core::display::{self, MAX_COMMENT_CHARS};
use skagent_core::pin_cache::{CachePolicy, CredentialKey, policy_for};
use skagent_core::seed::DerivedSeed;
use skagent_core::touchless::{self, Decision, Scope, Settings, Touch};
use skagent_core::unlocked::{Ended as UnlockEnded, Signed, Unlocked};

/// How a derived key is called where it has neither a label nor a comment.
const KEY_NAME: &str = "derived SSH key";

/// What a request of a key that unlocks offers to unlock, as its prompt
/// says it: what the unlock covers, for how long at most, and whether
/// unplugging the security key ends it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct UnlockOffer {
    covers: Scope,
    lifetime: Duration,
    detached: bool,
}

impl UnlockOffer {
    /// What an unlock grants, as the popup's card says it.
    fn shown(self) -> skagent_popup::Grant {
        skagent_popup::Grant {
            what: skagent_popup::Granted::Unlock {
                scope: skagent_popup::Scope {
                    logins: self.covers.logins,
                    signatures: self.covers.data,
                    forwarded: self.covers.forwarded,
                },
                detached: self.detached,
            },
            lasts_ms: u64::try_from(self.lifetime.as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// What an unlock grants, as the prompt that offers it says.
    fn grants(self) -> String {
        let (unplugged, ends) = if self.detached {
            (
                ", also while the security key is unplugged",
                "a lock, sleep or skagent forget",
            )
        } else {
            ("", "a lock, sleep, skagent forget or an unplug")
        };
        let whence = if self.covers.forwarded {
            "from this machine and from the hosts you forward your agent to"
        } else {
            "from this machine"
        };
        format!(
            "for up to {} it signs {} {whence} without a touch{unplugged}, until {ends} ends it",
            display::about(self.lifetime.as_secs()),
            Scope {
                forwarded: false,
                ..self.covers
            }
        )
    }
}

/// What a request does with a derived key.
enum Task<'a> {
    /// Signs `data` for `purpose`, which `caller` asks for.
    Sign {
        data: &'a [u8],
        purpose: &'a Purpose,
        caller: Option<&'a Caller>,
    },
    /// Unlocks the key and signs nothing (`skagent ssh unlock`), for the
    /// command the user ran, if known.
    Unlock { command: Option<&'a CommandLine> },
}

impl Task<'_> {
    /// What the popup asks for it.
    fn shown(&self) -> Request {
        match *self {
            Self::Sign {
                purpose, caller, ..
            } => popup_request(purpose, caller),
            Self::Unlock { command } => Request::Unlock {
                command: command.cloned(),
            },
        }
    }
}

/// A derivation of a derived SSH key: for a signature, or to unlock it.
struct DerivedJob<'a> {
    key: &'a DerivedKey,
    task: Task<'a>,
    /// What the request offers to unlock, if it does.
    unlock: Option<UnlockOffer>,
    /// What the request starts for a batch, if it is a member's first with
    /// the key.
    batch: Option<SshOffer>,
    credential: CredentialKey,
    popup_key: Key,
    described: String,
    name: String,
    policy: CachePolicy,
    /// What the security key is asked for, and a per-host key's mix.
    inputs: Inputs,
    /// For a login: the keys ssh offers after this one.
    next: &'a [Candidate],
}

/// What a derivation gives: the signature it was for, if any, and the seed
/// with the plug-in it came from where the request offered to unlock the
/// key or to keep it for a batch, to be kept if the user saw that.
struct Derived {
    signature: Option<Signature>,
    kept: Option<(DerivedSeed, DeviceIdentity)>,
}

impl Job for DerivedJob<'_> {
    type Raw = Derivation;
    type Done = Derived;

    fn credential(&self) -> &CredentialKey {
        &self.credential
    }

    fn description(&self) -> super::Description<'_> {
        super::Description {
            key: &self.popup_key,
            described: &self.described,
            name: &self.name,
            doing: match self.task {
                Task::Sign { .. } => "signing",
                Task::Unlock { .. } => "unlocking",
            },
        }
    }

    fn popup_request(&self) -> Request {
        self.task.shown()
    }

    fn purpose(&self) -> String {
        let purpose = match self.task {
            Task::Sign {
                purpose,
                caller: Some(caller),
                ..
            } => format!("{purpose} (asked by {})", peer::described(caller)),
            Task::Sign { purpose, .. } => purpose.to_string(),
            Task::Unlock { .. } => "unlock it".to_owned(),
        };
        match (self.unlock, &self.task, &self.batch) {
            (Some(offer), Task::Sign { .. }, _) => {
                format!(
                    "{purpose}, and then keep the key unlocked: {}",
                    offer.grants()
                )
            }
            (Some(offer), Task::Unlock { .. }, _) => format!("{purpose}: {}", offer.grants()),
            (None, Task::Sign { .. }, Some(batch)) => format!("{purpose}{}", batch.grants()),
            (None, _, _) => purpose,
        }
    }

    fn needs_pin(&self) -> bool {
        // The credential is unusable without it (credProtect 3).
        true
    }

    fn policy(&self) -> CachePolicy {
        self.policy
    }

    fn work(&self, _touch: bool) -> Work<Derivation> {
        // Always with a touch: the security key refuses hmac-secret without
        // one, and is never asked (`skagent_fido::Device::derive_ssh`).
        let credential = self.key.credential().clone();
        let salt = self.inputs.salt.clone();
        Box::new(move |device, pin| {
            let pin = pin.context("a derived key is never used without the PIN")?;
            device.derive_ssh(&credential, &salt, pin)
        })
    }

    fn accept(&self, answer: Derivation, asked: Asked, device: &DeviceIdentity) -> Result<Derived> {
        ensure!(asked.pin, "a derived key was used without the PIN");
        // Before the PIN is cached, a binding made, anything signed or kept.
        if !signed_by(&answer, self.key.credential_key()) {
            return Err(anyhow::Error::new(AnswerMismatch::Signature));
        }
        let descriptor = self.key.descriptor();
        let seed = DerivedSeed::derive(
            descriptor.key_type,
            &answer.secret,
            self.inputs.mix.as_ref(),
        )?;
        drop(answer);
        if seed.public_key()? != *self.key.public() {
            return Err(key_mismatch(descriptor, self.key.boot()));
        }
        let signature = match self.task {
            Task::Sign { data, .. } => Some(seed.sign(data)?),
            Task::Unlock { .. } => None,
        };
        Ok(Derived {
            signature,
            kept: (self.unlock.is_some() || self.batch.is_some()).then(|| (seed, device.clone())),
        })
    }

    fn done(&self, security_key: Option<skagent_popup::SecurityKey>) -> Shown {
        Shown::Signed {
            key: self.popup_key.clone(),
            request: self.popup_request(),
            security_key,
            grant: None,
        }
    }

    fn grant(&self) -> Option<skagent_popup::Grant> {
        match (self.unlock, &self.batch) {
            (Some(offer), _) => Some(offer.shown()),
            (None, Some(batch)) => Some(batch.shown()),
            (None, None) => None,
        }
    }

    fn gives_way_to(&self) -> &[Candidate] {
        self.next
    }
}

impl DerivedJob<'_> {
    /// What `unlocked`, which this job began, grants now, as the popup's
    /// last screen says it: until when it lasts at most from now.
    fn unlocked_receipt(&self, unlocked: &Unlocked) -> Option<skagent_popup::Grant> {
        let ends_at = unlocked.progress.borrow().ends_at?;
        let mut receipt = self.unlock?.shown();
        let left = ends_at.saturating_duration_since(Instant::now());
        receipt.lasts_ms = u64::try_from(left.as_millis()).unwrap_or(u64::MAX);
        Some(receipt)
    }
}

/// A confirming touch for a request the seed an unlock holds answers, which
/// the unlock doesn't cover (`docs/ssh-derived.md`, consent): what the
/// request is for, and where a remote host uses the key, a warning the user
/// sees before they touch.
struct ConfirmJob<'a> {
    key: &'a DerivedKey,
    purpose: &'a Purpose,
    caller: Option<&'a Caller>,
    /// The request comes through a forwarded agent, or a connection nobody
    /// vouches for: a remote host uses a key held in memory.
    remote: bool,
    credential: CredentialKey,
    popup_key: Key,
    described: String,
    name: String,
    policy: CachePolicy,
}

impl Job for ConfirmJob<'_> {
    type Raw = Confirmation;
    type Done = ();

    fn credential(&self) -> &CredentialKey {
        &self.credential
    }

    fn description(&self) -> super::Description<'_> {
        super::Description {
            key: &self.popup_key,
            described: &self.described,
            name: &self.name,
            doing: "confirming",
        }
    }

    fn popup_request(&self) -> Request {
        popup_request(self.purpose, self.caller)
    }

    fn purpose(&self) -> String {
        let purpose = match self.caller {
            Some(caller) => format!("{} (asked by {})", self.purpose, peer::described(caller)),
            None => self.purpose.to_string(),
        };
        if self.remote {
            format!(
                "{purpose}, with the key unlocked in this machine's memory: a remote host is \
                 using it"
            )
        } else {
            format!("{purpose}, with the key unlocked in memory")
        }
    }

    fn needs_pin(&self) -> bool {
        // The credential is unusable without it (credProtect 3).
        true
    }

    fn policy(&self) -> CachePolicy {
        self.policy
    }

    fn work(&self, _touch: bool) -> Work<Confirmation> {
        // Always with a touch: it stands in for one.
        let credential = self.key.credential().clone();
        Box::new(move |device, pin| {
            let pin = pin.context("a derived key is never used without the PIN")?;
            device.confirm_ssh(&credential, pin)
        })
    }

    fn accept(&self, answer: Confirmation, asked: Asked, _device: &DeviceIdentity) -> Result<()> {
        ensure!(
            asked.pin && asked.touch,
            "a confirming touch went without the PIN or the touch"
        );
        // The credential's own signature over this request's challenge:
        // nothing else stands in for the touch.
        if !confirmed_by(&answer, self.key.credential_key()) {
            return Err(anyhow::Error::new(AnswerMismatch::Signature));
        }
        Ok(())
    }

    fn done(&self, security_key: Option<skagent_popup::SecurityKey>) -> Shown {
        Shown::Signed {
            key: self.popup_key.clone(),
            request: self.popup_request(),
            security_key,
            grant: None,
        }
    }

    fn warning(&self) -> Option<skagent_popup::Warning> {
        self.remote
            .then_some(skagent_popup::Warning::RemoteUsesUnlocked)
    }
}

/// What `skagent ssh new` or `skagent ssh recover` asks of a security key.
#[derive(Debug, Clone)]
pub(crate) enum Making {
    /// A new key. Where the security key holds no credential, one is
    /// created with this random user id as `create` allows, and the request
    /// refused if it doesn't ([`NoCredentialOn`]).
    New {
        user_id: [u8; AGE_USER_ID_BYTES],
        create: Create,
    },
    /// A key made before, derived again: the credential has to be there.
    /// Its public key, if the user named it: the key has to be that one.
    Recover(Option<KeyData>),
}

/// How the popup shows a key being made: its comment, which names it, and
/// the command it was asked for with.
#[derive(Debug, Clone, Default)]
pub(crate) struct MadeAs {
    /// Its comment, if it has one.
    pub comment: Option<String>,
    /// The command the user ran, as the process list has it.
    pub command: Option<CommandLine>,
}

/// Whether a new key may create the credential SSH keys are derived from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Create {
    /// No: a security key without it makes nothing.
    Not,
    /// On whichever security key is chosen (`--create-credential`).
    Anywhere,
    /// Only on this plug-in, which a refusal named and the user confirmed
    /// creating it on (with its name): no other security key is asked
    /// anything.
    On(crate::permits::Named),
}

/// Another security key than the one named was chosen to create the
/// credential on: nothing was asked of it.
#[derive(Debug)]
pub(crate) struct OtherThanNamed {
    /// The security key that was named, as the refusal named it.
    pub named: String,
}

impl std::fmt::Display for OtherThanNamed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "another security key than {} was chosen",
            display::shown(&self.named, MAX_COMMENT_CHARS)
        )
    }
}

impl std::error::Error for OtherThanNamed {}

/// A per-host key derived as another key than the one known: this
/// machine's TPM was cleared, or the key was made on another machine, or,
/// for a key bound to the boot state that this machine didn't know it
/// for, its Secure Boot state changed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MachineKeyChanged {
    /// Bound to the boot state, without knowing which.
    pub boot_unknown: bool,
}

impl std::error::Error for MachineKeyChanged {}

impl std::fmt::Display for MachineKeyChanged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "a per-host key: this machine's TPM was cleared since it was made, or it was made on \
             another machine",
        )?;
        if self.boot_unknown {
            formatter.write_str(", or this machine's Secure Boot state changed")?;
        }
        Ok(())
    }
}

/// The refusal of a new key on the plug-in `device` of the security key
/// `security_key`, which holds no credential SSH keys are derived from,
/// where creating one wasn't asked for: before any touch.
#[derive(Debug)]
pub(crate) struct NoCredentialOn {
    pub security_key: String,
    pub device: DeviceIdentity,
}

impl std::fmt::Display for NoCredentialOn {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} holds no credential SSH keys are derived from, and creating one wasn't asked for",
            display::shown(&self.security_key, MAX_COMMENT_CHARS)
        )
    }
}

impl std::error::Error for NoCredentialOn {}

impl Making {
    /// Whether it may create the credential SSH keys are derived from: a
    /// new key that asked to.
    fn may_create(&self) -> bool {
        matches!(
            self,
            Self::New {
                create: Create::Anywhere | Create::On(_),
                ..
            }
        )
    }

    /// The one plug-in it may happen on, where it names one, and its name.
    fn only_on(&self) -> Option<(&DeviceIdentity, &str)> {
        match self {
            Self::New {
                create: Create::On((device, named)),
                ..
            } => Some((device, named)),
            Self::New { .. } | Self::Recover(_) => None,
        }
    }

    fn request(&self, command: Option<CommandLine>) -> Request {
        match self {
            Self::New { .. } => Request::CreateSshKey { command },
            Self::Recover(_) => Request::RecoverSshKey { command },
        }
    }

    /// What is made, as its prompt and errors say it, and the popup as
    /// `request`; `recovered`: the key a recovery is of, in words.
    fn creating<'a>(&self, recovered: &'a str, request: Request) -> Creating<'a> {
        match self {
            Self::New { .. } => Creating {
                request,
                what: "a new SSH key",
                doing: "creating",
                done: "created",
                wanted: "to create a new SSH key on",
                purpose: "create it (touch the key each time it blinks)",
            },
            Self::Recover(_) => Creating {
                request,
                what: recovered,
                doing: "recovering",
                done: "recovered",
                wanted: "to recover an SSH key from",
                purpose: "recover it (the key blinks once)",
            },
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
    pub public: KeyData,
    /// For a key bound to the boot state: the one it was made in.
    pub boot: Option<BootState>,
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
    /// Made or recovered, as the popup shows it.
    request: Request,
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
                    request: self.request.clone(),
                    security_key: self.security_key.clone(),
                    grant: None,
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
            kind: Some(key.descriptor().shown_kind()),
        }
    }

    /// `key` as one of several keys any of which will do.
    pub(crate) fn derived_candidate(&self, key: &DerivedKey) -> Candidate {
        Candidate {
            key: key.key(),
            popup: self.derived_popup_key(key),
            label: display::shown(&self.derived_name(key), MAX_COMMENT_CHARS),
        }
    }

    /// `key`'s name: its label, else its comment, else what it is.
    pub(crate) fn derived_name(&self, key: &DerivedKey) -> String {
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
    /// ([`skagent_core::pin_cache::PinCache::limit`]): for an agent that starts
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
            state.limit_credential(&key, limit, now);
        }
        self
    }

    /// Keeps the PIN of the credential `key` under `limit` from now on: the
    /// strictest policy of the keys derived from it, `None` without keys
    /// ([`skagent_core::pin_cache::PinCache::limit`]).
    pub async fn limit_derived(&self, key: &CredentialKey, limit: Option<CachePolicy>) {
        self.state
            .lock()
            .await
            .limit_credential(key, limit, Instant::now());
    }

    /// Lets go of everything the derived key `key` holds, as its removal
    /// begins and whatever comes of writing it down: its requests are
    /// revoked, its unlock ends, and batches let go of its seed. Its PIN and
    /// binding stay with its credential ([`Signer::forget_derived`] decides
    /// about those once the removal is written down). Returns whether it was
    /// unlocked.
    pub async fn release_derived(&self, key: &DerivedKey) -> bool {
        let mut state = self.state.lock().await;
        // No awaits from here on: a cancelled caller can't stop halfway.
        state.revocations.remove(&key.key_id());
        state.batches.forget(&key.key_id());
        state.unlocks.end(&key.key_id(), UnlockEnded::Removed)
    }

    /// Forgets what goes with the derived key `key` after its removal: its
    /// requests are revoked, its unlock ends, batches let go of its seed,
    /// and its credential's PIN is kept under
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
        state.batches.forget(&key.key_id());
        let credential = key.key();
        state.limit_credential(&credential, limit, Instant::now());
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

    /// The destinations the configuration names for derived keys, by their
    /// fingerprints.
    pub(crate) fn configured_destinations(
        &self,
    ) -> &std::collections::BTreeMap<String, Vec<crate::destination::ConfiguredDestination>> {
        self.config.derived_destinations()
    }

    /// Why a setting the configuration has for `key` can't apply to it, if
    /// one can't ([`crate::config::inapplicable`]): what its policy allows
    /// is all it gets.
    #[must_use]
    pub fn inapplicable_settings(&self, key: &DerivedKey) -> Option<String> {
        let configured = self.config.key(&key.fingerprint())?;
        crate::config::inapplicable(key.descriptor().policy, configured)
    }

    /// The derived keys the configuration names.
    pub(crate) fn configured_derived(&self) -> Vec<crate::config::ConfiguredDerived> {
        self.config.derived_keys()
    }

    /// The derived key the configuration names with `descriptor`, if any.
    pub(crate) fn configured_derived_key(
        &self,
        descriptor: &derived::descriptor::Descriptor,
    ) -> Option<crate::config::ConfiguredDerived> {
        self.config.derived_key(descriptor)
    }

    /// What `key` may do without a touch, as its policy and its
    /// configuration offer it. A key of the policy `touch`: logins in
    /// batches unless `touch-logins = "always"`, signed data in batches
    /// where `touch-signatures` says so; its policy is the most it may do,
    /// so `"local"` counts as `"batch"`, and its forwarded requests always
    /// take a touch (batches are this machine's). One that unlocks: logins
    /// from this machine and signed data where `touch-signatures = "local"`
    /// says so, and
    /// with `forwarded = "allow"` the same through forwarded agents, which
    /// its unlock then covers; batches play no part.
    fn derived_settings(&self, key: &DerivedKey) -> Settings {
        let configured = self.config.key(&key.fingerprint());
        let unlocks = key.descriptor().policy.unlocks();
        let touch_signatures = configured.and_then(|configured| configured.touch_signatures);
        let (logins, data) = if unlocks {
            (
                Touch::Local,
                touch_signatures
                    .filter(|data| *data == Touch::Local)
                    .unwrap_or(Touch::Always),
            )
        } else {
            let logins = configured
                .and_then(|configured| configured.touch_logins)
                .unwrap_or(Touch::Batch);
            (
                logins.min(Touch::Batch),
                touch_signatures.unwrap_or(Touch::Always).min(Touch::Batch),
            )
        };
        Settings {
            verify_required: true,
            logins,
            data,
            forwarded: configured
                .and_then(|configured| configured.forwarded)
                .unwrap_or_default(),
        }
    }

    /// What a request of `key` on a connection that is `reach` offers to
    /// unlock, if anything: decided before its prompt, which says it, and
    /// kept to when the security key is asked. Only for a key whose policy
    /// unlocks and that isn't unlocked already, from this machine, by an agent that
    /// changes `ssh.toml` (`may_hold`), with a prompt or the popup that says
    /// it, while PINs can be cached and the key's own policy keeps one.
    async fn unlock_offer(
        &self,
        key: &DerivedKey,
        reach: Reach,
        may_hold: bool,
    ) -> Option<UnlockOffer> {
        let policy = key.descriptor().policy;
        if !policy.unlocks()
            || reach != Reach::Local
            || !may_hold
            || (self.popup().is_none() && self.prompt().is_none())
        {
            return None;
        }
        let kept = self.policy_for_derived(key);
        let state = self.state.lock().await;
        // Kept where its credential's PIN would be, under the strictest
        // policy of the keys on it; for as long as its own policy says.
        if !state.keeps(&key.key(), kept)
            || state
                .unlocks
                .is_held(&key.key_id(), Instant::now(), still_plugged_in)
        {
            return None;
        }
        Some(UnlockOffer {
            covers: self.derived_settings(key).offers(),
            lifetime: kept.lifetime,
            detached: policy.detached(),
        })
    }

    /// Signs `data` with `key` for `purpose`. A key that is unlocked signs
    /// what its grant covers with the seed it holds, without a touch.
    /// Otherwise the security key derives its secret (the PIN, a touch),
    /// the key is derived from it, checked, signs and is wiped, unless the
    /// request offered to unlock it (`Signer::unlock_offer`) and the user
    /// saw that: then it is held. The PIN of its credential is cached under
    /// the strictest of its keys' policies, whatever this one's is.
    /// `may_hold`: whether this agent may hold seeds, see
    /// [`crate::derived::store::DerivedKeys::owns_file`]. `connection`: the client
    /// (its pid, and a pidfd of it), whose batch a key of the policy `touch`
    /// signs for ([`Signer::sign`]), and the batch keeps the key's seed; for
    /// a login, the keys ssh offers next, which a wait takes too.
    ///
    /// # Errors
    ///
    /// Returns an error where [`Signer::sign`] does, if the answer doesn't
    /// fit what is known of the key ([`AnswerMismatch`]), and for a
    /// forwarded request the configuration refuses.
    pub async fn sign_derived(
        &self,
        key: &DerivedKey,
        signing: Signing<'_>,
        ticket: SigningTicket,
        may_hold: bool,
        connection: Connection<'_>,
    ) -> Result<(Signature, Option<Unlocked>)> {
        let Signing {
            data,
            purpose,
            caller,
            reach,
        } = signing;
        let peer = connection.peer;
        match touchless::decide(self.derived_settings(key), purpose.kind(), reach) {
            Decision::Refuse => bail!(
                "{} refuses requests through a forwarded agent (forwarded = \"refuse\" in the \
                 configuration)",
                self.describe_derived(key)
            ),
            Decision::Touchless { needs, .. } => {
                if let Signed::Signature(signature) = self.sign_unlocked(key, needs, data).await? {
                    tracing::info!(
                        key = %self.describe_derived(key),
                        "signed with the unlocked key, without a touch"
                    );
                    return Ok((signature, None));
                }
            }
            // A batch's seed is held like an unlock's: only by the agent
            // that writes the key's removal down.
            Decision::Batch { needs, offers } if may_hold => {
                let member = match self
                    .signing_batch(peer, &key.key(), self.policy_for_derived(key))
                    .await
                {
                    Ok(member) => member,
                    Err(error) => {
                        self.fail_before_asking(
                            &ticket,
                            self.derived_popup_key(key),
                            popup_request(purpose, caller),
                            &key.key(),
                            &error,
                        )
                        .await;
                        return Err(error);
                    }
                };
                if let Some(member) = member {
                    let task = Task::Sign {
                        data,
                        purpose,
                        caller,
                    };
                    let signature = Box::pin(self.sign_derived_as_member(
                        key,
                        task,
                        data,
                        ticket,
                        &member,
                        Touchless { needs, offers },
                    ))
                    .await?;
                    return Ok((signature, None));
                }
            }
            Decision::Batch { .. } | Decision::Touch => {}
        }
        // Unlocked, and not for this: a confirming touch, and the held seed
        // signs. Never a derivation of what is held.
        if self.is_unlocked(&key.key_id()).await {
            let signature = Box::pin(self.confirm_and_sign(key, signing, &ticket)).await?;
            return Ok((signature, None));
        }
        let task = Task::Sign {
            data,
            purpose,
            caller,
        };
        let unlock = self.unlock_offer(key, reach, may_hold).await;
        let mut job = self.derived_job(key, task, unlock, None, &ticket).await?;
        job.next = connection.next;
        let (Derived { signature, kept }, last_word) =
            self.run_open(&job, ticket.clone(), None).await?;
        let signature = signature.context("a signature's derivation signed nothing")?;
        let mut last_word = last_word;
        let unlocked = self
            .unlocked(&job, kept, last_word.granted(), &ticket)
            .await?;
        last_word.granting(
            unlocked
                .as_ref()
                .and_then(|unlocked| job.unlocked_receipt(unlocked)),
        );
        last_word.done();
        Ok((signature, unlocked))
    }

    /// Signs `data` with the seed `key`'s unlock holds, for a request the
    /// unlock doesn't cover (a forwarded one, signed data), once a
    /// confirming touch vouched for it: the PIN and a touch, and where a
    /// remote host uses the key, a warning before the touch. The security
    /// key has to be there, also for an `unlocked-detached` key.
    ///
    /// # Errors
    ///
    /// Returns an error where [`Signer::sign`] does, if the confirmation
    /// isn't the credential's ([`AnswerMismatch`]), and if the unlock ended
    /// meanwhile: nothing is signed then.
    async fn confirm_and_sign(
        &self,
        key: &DerivedKey,
        signing: Signing<'_>,
        ticket: &SigningTicket,
    ) -> Result<Signature> {
        let Signing {
            data,
            purpose,
            caller,
            reach,
        } = signing;
        let job = ConfirmJob {
            key,
            purpose,
            caller,
            remote: reach != Reach::Local,
            credential: key.key(),
            popup_key: self.derived_popup_key(key),
            described: self.describe_derived(key),
            name: display::shown(&self.derived_name(key), MAX_COMMENT_CHARS),
            policy: self.policy_for_derived(key),
        };
        let ((), last_word) = self.run_open(&job, ticket.clone(), None).await?;
        let Signed::Signature(signature) = self.sign_confirmed(key, data, ticket).await? else {
            bail!(
                "{} was locked while its use was confirmed: nothing is signed, and its next \
                 signature derives it again",
                job.described
            );
        };
        tracing::info!(
            key = %job.described,
            remote = job.remote,
            "signed with the unlocked key after a confirming touch"
        );
        last_word.done();
        Ok(signature)
    }

    /// What deriving the key `descriptor` describes needs besides its
    /// security key ([`Descriptor::inputs`]): for a per-host key asked of
    /// this machine's TPM, on a blocking thread, before anything is asked of
    /// the user or a security key; for one bound to the boot state, in the
    /// boot state `boot` it was made in, where that is known.
    ///
    /// # Errors
    ///
    /// Returns an error for a per-host key if this signer has no TPM or the
    /// TPM fails, the machine is in another boot state than `boot`, or a
    /// key bound to it is made without Secure Boot.
    async fn derivation_inputs(
        &self,
        descriptor: Descriptor,
        boot: Option<BootState>,
    ) -> Result<Inputs> {
        if !descriptor.mode.per_host() {
            return descriptor.inputs(None, None);
        }
        let machine = self.machine.clone().with_context(|| {
            format!("{descriptor} is a per-host key, and this agent asks no TPM")
        })?;
        let inputs = tokio::task::spawn_blocking(move || descriptor.inputs(Some(&*machine), boot))
            .await
            .context("asking this machine's TPM")?;
        // The TPM answered where the boot state refuses, or it has no bank
        // to bind to: it is no TPM that couldn't be asked.
        inputs.map_err(|error| {
            let boot = errors::has::<skagent_tpm::BootStateChanged>(&error)
                || errors::has::<skagent_tpm::NoSecureBoot>(&error)
                || errors::has::<skagent_tpm::NoSha256Bank>(&error)
                || errors::has::<derived::machine::OtherBootPcr>(&error);
            if boot {
                error
            } else {
                error.context(super::TpmUnavailable)
            }
        })
    }

    /// A derivation of `key` for `task`, which offers `unlock` or starts
    /// `batch`, if either.
    ///
    /// # Errors
    ///
    /// Returns an error where [`Signer::derivation_inputs`] does.
    async fn derived_job<'a>(
        &self,
        key: &'a DerivedKey,
        task: Task<'a>,
        unlock: Option<UnlockOffer>,
        batch: Option<SshOffer>,
        ticket: &SigningTicket,
    ) -> Result<DerivedJob<'a>> {
        let inputs = match self.derivation_inputs(*key.descriptor(), key.boot()).await {
            Ok(inputs) => inputs,
            Err(error) => {
                // The popup would have opened: it says why it didn't ask.
                self.fail_before_asking(
                    ticket,
                    self.derived_popup_key(key),
                    task.shown(),
                    &key.key(),
                    &error,
                )
                .await;
                return Err(error);
            }
        };
        Ok(DerivedJob {
            key,
            task,
            unlock,
            batch,
            credential: key.key(),
            popup_key: self.derived_popup_key(key),
            described: self.describe_derived(key),
            // Notifications show it: as safe as an sk key's name.
            name: display::shown(&self.derived_name(key), MAX_COMMENT_CHARS),
            policy: self.policy_for_derived(key),
            inputs,
            next: &[],
        })
    }

    /// Signs `data` with `key` for `task`, for `member` of a batch whose
    /// kept seed has to cover what `batch_grant` needs: with that seed and
    /// without the security key if it does, else as the member's first with
    /// the key, whose seed the batch keeps to sign what `batch_grant` offers
    /// if the user saw that. Members that ask meanwhile wait for it.
    ///
    /// # Errors
    ///
    /// Returns an error where [`Signer::sign_derived`] does, and if the
    /// batch made its signatures.
    async fn sign_derived_as_member(
        &self,
        key: &DerivedKey,
        task: Task<'_>,
        data: &[u8],
        ticket: SigningTicket,
        member: &Member,
        batch_grant: Touchless,
    ) -> Result<Signature> {
        let Touchless { needs, offers } = batch_grant;
        let key_id = key.key_id();
        let mut turn = None;
        loop {
            match self.sign_in_batch(member.id, &key_id, needs, data).await? {
                BatchSigned::UsedUp => {
                    let error = anyhow::Error::new(super::batch::Spent::of(member));
                    self.fail_before_asking(
                        &ticket,
                        self.derived_popup_key(key),
                        task.shown(),
                        &key.key(),
                        &error,
                    )
                    .await;
                    return Err(error);
                }
                BatchSigned::Signature(signature) => {
                    tracing::info!(
                        key = %self.describe_derived(key),
                        batch = %member.id,
                        command = %member.command,
                        "signed in a batch with its seed, without a touch"
                    );
                    return Ok(signature);
                }
                BatchSigned::Granted => {
                    bail!(
                        "a batch kept a grant for a derived key, which has none: nothing is signed"
                    )
                }
                BatchSigned::NotKept if turn.is_none() => {
                    turn = Some(Self::batch_turn(member, &ticket).await?);
                }
                BatchSigned::NotKept => break,
            }
        }
        let offer = SshOffer::of(member, offers);
        let job = self
            .derived_job(key, task, None, Some(offer.clone()), &ticket)
            .await?;
        let (Derived { signature, kept }, mut last_word) =
            self.run_open(&job, ticket.clone(), None).await?;
        let signature = signature.context("a signature's derivation signed nothing")?;
        let granted = last_word.granted() && last_word.touched();
        let kept = match kept {
            Some((seed, device)) => {
                self.keep_for_batch(
                    KeptForBatch {
                        batch: member.id,
                        key: key_id,
                        keeping: Keeping::Seed(&seed),
                        covers: offers,
                        device,
                        credential: &job.credential,
                        policy: job.policy,
                    },
                    &ticket,
                    granted,
                )
                .await?
            }
            None => false,
        };
        log_started(&job.described, member, kept, granted);
        last_word.granting(kept.then(|| offer.shown()));
        last_word.done();
        drop(turn);
        Ok(signature)
    }

    /// Holds what `job` kept, if the user saw that its touch unlocks the
    /// key (`granted`), see [`Signer::keep_unlocked`].
    async fn unlocked(
        &self,
        job: &DerivedJob<'_>,
        kept: Option<(DerivedSeed, DeviceIdentity)>,
        granted: bool,
        ticket: &SigningTicket,
    ) -> Result<Option<Unlocked>> {
        let (Some(offer), Some((seed, device))) = (job.unlock, kept) else {
            return Ok(None);
        };
        let unlocked = self
            .keep_unlocked(job.key, &seed, device, offer.covers, granted, ticket)
            .await?;
        if unlocked.is_some() {
            tracing::info!(
                key = %job.described,
                covers = %offer.covers,
                detached = offer.detached,
                "unlocked the key: it signs without a touch until the unlock ends"
            );
        } else {
            tracing::info!(
                key = %job.described,
                granted,
                "the key isn't unlocked: its next signature takes a touch"
            );
        }
        Ok(unlocked)
    }

    /// Unlocks `key` ahead of its first use (`skagent ssh unlock`): the
    /// derivation of a signature, on a prompt that says what the unlock
    /// grants, and nothing signed. Returns when the unlock ends at the
    /// latest, and the unlock if it began now (a key that is unlocked
    /// already stays as it is).
    ///
    /// # Errors
    ///
    /// Returns an error naming why the key can't be unlocked (its policy,
    /// this agent, the popup, no prompt, PINs that can't be cached), where
    /// [`Signer::sign`] does, or if nothing was kept.
    pub async fn unlock_derived(
        &self,
        key: &DerivedKey,
        ticket: SigningTicket,
        may_hold: bool,
        command: Option<CommandLine>,
    ) -> Result<(Instant, Option<Unlocked>)> {
        let policy = key.descriptor().policy;
        ensure!(
            policy.unlocks(),
            "{} is of the policy {policy}: it takes a touch for every signature, and `skagent ssh \
             new --policy unlocked` makes a key that unlocks",
            self.describe_derived(key)
        );
        ensure!(
            may_hold,
            "this agent doesn't keep the derived keys' file (another skagent does, or it has no \
             place for it), so it unlocks none"
        );
        ensure!(
            self.popup().is_some() || self.prompt().is_some(),
            "unlocking a key takes a prompt that says so (--popup, --pinentry or --askpass)"
        );
        if let Some(ends) = self.unlock_ends(&key.key_id()).await {
            return Ok((ends, None));
        }
        let offer = self
            .unlock_offer(key, Reach::Local, may_hold)
            .await
            .context(
                "PINs can't be cached now (lock and sleep aren't watched), or the --pin-policy \
                 of a key on its credential keeps none: nothing can be unlocked",
            )?;
        let job = self
            .derived_job(
                key,
                Task::Unlock {
                    command: command.as_ref(),
                },
                Some(offer),
                None,
                &ticket,
            )
            .await?;
        let (Derived { kept, .. }, mut last_word) =
            self.run_open(&job, ticket.clone(), None).await?;
        let unlocked = self
            .unlocked(&job, kept, last_word.granted(), &ticket)
            .await?
            .context("nothing showed that the touch unlocks the key, so nothing is kept")?;
        last_word.granting(job.unlocked_receipt(&unlocked));
        last_word.done();
        // From the unlock itself, without another await: nothing may come
        // between holding the seed and handing the unlock to its watcher.
        let ends = unlocked
            .progress
            .borrow()
            .ends_at
            .context("the unlock ended right away")?;
        Ok((ends, Some(unlocked)))
    }

    /// Makes the derived key `descriptor` names (its policy, its id) on a
    /// security key, picked like a load picks it: asks for its PIN, for a
    /// new key creates the credential SSH keys are derived from if the
    /// security key holds none (a touch), and derives the key (a touch). A
    /// credential the security key lists has to have the public key `known`
    /// holds for it, if `known` holds it; a recovered key has to be the one
    /// the user named, if they named its public key. Nothing is remembered
    /// before [`Signer::commit_created_ssh`].
    ///
    /// # Errors
    ///
    /// Returns an error if selection, the PIN prompt or the security key
    /// fails, the security key lists several credentials SSH keys are
    /// derived from or one with another public key than the one known, or
    /// none to recover a key from, the answer isn't signed by the
    /// credential, a recovered key isn't the one named, or the request is
    /// revoked or cancelled.
    pub(crate) async fn create_ssh_key(
        &self,
        making: Making,
        descriptor: Descriptor,
        known: &[(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])],
        ticket: SigningTicket,
        made_as: MadeAs,
    ) -> Result<CreatedSshKey> {
        let request = making.request(made_as.command);
        // A per-host key's TPM, before anything is asked or shown: one bound
        // to the boot state is made (or recovered) in the one the machine
        // is in.
        let inputs = self.derivation_inputs(descriptor, None).await?;
        // Named by its comment, where it has one, and its kind.
        let key = Key {
            emoji: None,
            label: made_as.comment.map_or_else(
                || {
                    match making {
                        Making::New { .. } => "New SSH key",
                        Making::Recover(_) => "SSH key",
                    }
                    .to_owned()
                },
                |comment| display::plain(&comment, MAX_COMMENT_CHARS),
            ),
            fingerprint: String::new(),
            kind: Some(descriptor.shown_kind()),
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
                    request: request.clone(),
                    // Whichever security key is plugged in.
                    security_key: None,
                },
            );
        }
        let mut security_key = None;
        let created = self
            .create_ssh_on_device(
                making,
                descriptor,
                inputs,
                known,
                &request,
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
                    && let Some(state) =
                        final_state(&error, &ticket, Some(key), security_key, Some(request))
                {
                    show_best_effort(session, state);
                }
                Err(error)
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "a creation's steps take what is made, the request's ticket and its popup \
                  (key, session, security key): one struct would hold borrows of all of them"
    )]
    async fn create_ssh_on_device(
        &self,
        making: Making,
        descriptor: Descriptor,
        inputs: Inputs,
        known: &[(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])],
        request: &Request,
        ticket: &SigningTicket,
        key: &Key,
        mut session: Option<&mut PopupSession>,
        security_key: &mut Option<skagent_popup::SecurityKey>,
    ) -> Result<CreatedSshKey> {
        let recovered = format!("the SSH key {descriptor}");
        let creating = making.creating(&recovered, request.clone());
        // Looking takes the PIN and no touch: a wrong PIN, or a credential
        // that isn't the one known, never asks for one.
        let known = known.to_vec();
        let only = making.only_on();
        let may_create = making.may_create();
        let Opened {
            routed,
            pin,
            listed,
            pairing,
        } = self
            .open_to_create(
                ticket,
                session.as_deref_mut(),
                key,
                &creating,
                security_key,
                only,
                Arc::new(move |device, pin| {
                    let listed = device.ssh_credentials(pin)?;
                    derived::store::listed_credential(listed, &known)
                }),
                // Without the credential, and without creating it, the
                // request is refused next.
                move |listed: &Option<_>| listed.is_some() || may_create,
            )
            .await?;
        let shown = Touches {
            ticket,
            key,
            creating: &creating,
            security_key: security_key.clone(),
        };
        let (routed, pin, (credential, credential_key), again) = match (listed, &making) {
            (Some(found), _) => (routed, pin, found, false),
            (None, Making::Recover(_)) => {
                return Err(derived::control::RecoveryRefusal::MissingCredential.into());
            }
            (
                None,
                Making::New {
                    create: Create::Not,
                    ..
                },
            ) => {
                return Err(no_credential(security_key.as_ref(), &routed.identity));
            }
            (None, &Making::New { user_id, .. }) => {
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
            }
        };

        let salt = inputs.salt.clone();
        let derived_from = credential.clone();
        let (routed, pin, (answer, retries)) = shown
            .run(session, again, routed, pin, move |device, pin| {
                let answer = device.derive_ssh(&derived_from, &salt, pin)?;
                let retries = device.pin_retries()?;
                Ok((answer, retries))
            })
            .await
            .context("deriving the SSH key")?;
        routed
            .identity
            .ensure_present()
            .context("after deriving an SSH key")?;
        let public = made_key(answer, credential_key, &making, &descriptor, &inputs)?;
        Ok(CreatedSshKey {
            credential,
            credential_key,
            public,
            boot: inputs.boot,
            pin,
            routed,
            retries,
            accepted_at: Instant::now(),
            ticket: ticket.clone(),
            pairing,
            popup: None,
            popup_key: key.clone(),
            request: creating.request.clone(),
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
        state.limit_credential(&key, Some(limit), now);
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

/// A derivation that gave another key than `descriptor`'s known one: for a
/// per-host key, also what a cleared TPM, or another machine's, gives.
/// `boot`: the boot state it was derived for, as known.
fn key_mismatch(descriptor: &Descriptor, boot: Option<BootState>) -> anyhow::Error {
    let mismatch = anyhow::Error::new(AnswerMismatch::Key);
    match descriptor.mode {
        Mode::Portable => mismatch,
        Mode::Host | Mode::HostAnyBoot => mismatch.context(MachineKeyChanged {
            boot_unknown: descriptor.mode == Mode::Host && boot.is_none(),
        }),
    }
}

/// The refusal of a new key on `security_key`, which holds no credential SSH
/// keys are derived from, where creating one wasn't asked for: before any
/// touch. It names the plug-in, `device`, which a permit binds a request
/// that creates it to.
fn no_credential(
    security_key: Option<&skagent_popup::SecurityKey>,
    device: &DeviceIdentity,
) -> anyhow::Error {
    let security_key =
        security_key.map_or_else(|| "the security key".to_owned(), |known| known.name.clone());
    tracing::info!(
        %security_key,
        "the security key holds no credential SSH keys are derived from, and creating one \
         wasn't asked for: nothing is made"
    );
    anyhow::Error::new(NoCredentialOn {
        security_key,
        device: device.clone(),
    })
}

/// The public key of what `answer` derives for `descriptor` with `inputs`,
/// once the credential whose public key is `credential_key` signed it, and
/// for a recovery of a named key, that key: nothing is made or recovered
/// of anything else.
///
/// # Errors
///
/// Returns an error if the credential didn't sign the answer
/// ([`AnswerMismatch`]), the key can't be derived, or a recovery derives
/// another key than the one named (another security key, or another
/// descriptor than the line's).
fn made_key(
    answer: Derivation,
    credential_key: [u8; AGE_PUBLIC_KEY_BYTES],
    making: &Making,
    descriptor: &Descriptor,
    inputs: &Inputs,
) -> Result<KeyData> {
    if !signed_by(&answer, &credential_key) {
        return Err(anyhow::Error::new(AnswerMismatch::Signature)).context("deriving the SSH key");
    }
    let public = DerivedSeed::derive(descriptor.key_type, &answer.secret, inputs.mix.as_ref())?
        .public_key()?;
    drop(answer);
    if let Making::Recover(Some(expected)) = making
        && public != *expected
    {
        return Err(anyhow::Error::new(
            derived::control::RecoveryRefusal::DifferentKey,
        ))
        .with_context(|| {
            format!("this security key derives another key than the line's for {descriptor}")
        });
    }
    Ok(public)
}
