//! Signing with an sk key on its security key, with the PIN cache.
//!
//! One operation per device and per credential. Bound devices can sign in
//! parallel; touch selection is exclusive across devices.
//!
//! The way from a request to the security key's answer is the same for
//! whatever is asked of a credential: routing, the PIN from the cache or the
//! user, the touch, the checks before anything is returned or cached. A
//! [`Job`] is what differs: a signature with an SSH key here, the secret of
//! an age identity in [`crate::age`].

mod age;
mod batch;
mod create;
mod granted;
mod indicator;
mod ssh;
mod unlocked;

pub use age::Plan as AgePlan;
pub use age::purpose as decryption_purpose;
pub(crate) use age::{Derived, Offer};
pub use batch::BatchOutcome;
use batch::SshOffer;
pub use granted::NewGrant;
pub(crate) use ssh::{Create, MadeAs, Making, NoCredentialOn};

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::os::fd::OwnedFd;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use sha2::{Digest as _, Sha256};
use signature::Verifier as _;
use skagent_fido::{
    AgeCredential, AssertRequest, ErrorKind, PairingCredential, ResidentCredential, Statement,
    error_kind,
};
use skagent_popup::{
    Caller, Failure, Forwarded, Grant as PopupGrant, Granted, Host, Key, Mistake, Queued,
    ReplugStep, Request, SecurityKey, State as Shown, Wait,
};
use skagent_secret::SecretBuffer;
use ssh_agent_lib::ssh_key::{Algorithm, Signature};
use tokio::sync::{Mutex, watch};

use crate::age::AnswerMismatch;
use crate::ancestry::Proc;
use crate::batch::{Batches, Ended as BatchEnded, Keeping, Member, Signed};
use crate::bindings::{
    Bindings, Missing, NotPluggedIn, Presence, SerialClaimedTwice, Unrecognized, present_first,
};
use crate::cancel::{DeviceInterrupt, Ended};
use crate::config::{Config, Seen};
use crate::destination::{Destination, Purpose, Reach, Remote};
use crate::device::{DeviceGone, DeviceIdentity};
use crate::display::{self, MAX_COMMAND_CHARS, MAX_COMMENT_CHARS};
use crate::identities::SkIdentity;
use crate::loading::PreparedLoad;
use crate::notify::{Notification, Notifier};
use crate::peer;
use crate::pin_cache::{
    CachePolicy, CredentialKey, Granting, KeyId, KeyPinPolicy, Lookup, Miss, PinCache, policy_for,
};
use crate::popup::{CancelledInPopup, Popup, PopupSession, cancelled_in_popup};
use crate::prompt::{ConfirmRequest, PinPrompt, PinRequest};
use crate::routing::{
    DeviceSource, OnSelect, OnWait, Plugged, QUEUE_TIMEOUT, RoutedDevice, Router, SELECTION_TIMEOUT,
};
use crate::touchless::{self, Decision, Kind, Scope, Settings};
use crate::unlocked::{Ended as UnlockEnded, UnlockedKeys};

/// Length of an Ed25519 signature.
const ED25519_SIGNATURE_BYTES: usize = 64;

/// The longest a batch of decryptions lasts unless `--batch-lifetime` says
/// otherwise.
pub const DEFAULT_BATCH_LIFETIME: Duration = Duration::from_mins(10);

/// Signs, asking for PINs and caching them.
#[derive(Debug)]
pub struct Signer {
    prompt: Option<PinPrompt>,
    state: Mutex<State>,
    router: Router,
    invalidation: watch::Sender<()>,
    /// Shows "touch your security key" while an assertion waits.
    notifier: Option<Arc<Notifier>>,
    /// Shows the batches that decrypt without a touch, with a button to
    /// stop them.
    standing_notifier: Option<Arc<Notifier>>,
    /// Told of every grant to sign without a touch that begins, for its
    /// notification.
    grants: Option<tokio::sync::mpsc::UnboundedSender<NewGrant>>,
    /// The cache policy of keys no rule in `pin_policies` matches.
    default_policy: CachePolicy,
    /// Per-key overrides (`--pin-policy`); the first match wins.
    pin_policies: Vec<KeyPinPolicy>,
    /// Labels and names the user gave keys (`--config`).
    config: Arc<Config>,
    /// skagent's own popup (`--popup`), which replaces the prompt and the
    /// notifications.
    popup: Option<Arc<Popup>>,
    /// Whether to pair with security keys on first use (`--no-pairing`).
    pairing: bool,
    /// Plug-ins pairing failed on or the user declined it for: not asked
    /// again until replugged.
    pairing_skipped: std::sync::Mutex<HashSet<DeviceIdentity>>,
    /// This machine's TPM, which per-host derived keys take; none unless
    /// given, and they are refused then.
    machine: Option<Arc<dyn crate::derived::MachineKey>>,
}

/// A plugged-in security key, as the log names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluggedIn {
    /// Its device node, `/dev/hidraw…`.
    pub device: String,
    /// Its YubiKey serial, if it reports one.
    pub serial: Option<u32>,
    /// A YubiKey's model, another make's product string.
    pub make: Option<String>,
}

/// Captured while the agent authorizes a request, before it queues for the
/// device. Revoked by evictions that cover it: every global one (lock,
/// forget, remove-all, sleep, monitoring changes), and the removal or expiry
/// of its own credential. Revocation cancels prompts and queued work, and a
/// revoked request never returns a signature or refills the cache.
#[derive(Debug, Clone)]
pub struct SigningTicket {
    all: watch::Receiver<()>,
    /// Closed (sender dropped) when this key is removed: one key, not its
    /// credential, which derived keys share ([`KeyId`]).
    key: Option<watch::Receiver<()>>,
    /// When the request was authorized: how long its steps took is logged
    /// from here (debug).
    issued: Instant,
}

impl SigningTicket {
    /// When the request was authorized.
    #[must_use]
    pub fn issued(&self) -> Instant {
        self.issued
    }

    /// Milliseconds since the request was authorized, for logs.
    #[must_use]
    pub fn elapsed_ms(&self) -> u64 {
        crate::logging::millis(self.issued.elapsed())
    }

    /// Refuses a request authorized before an eviction that covers it.
    ///
    /// # Errors
    /// Returns an error once the ticket is revoked.
    pub fn check(&self) -> Result<()> {
        // A closed channel is an error, and an error means revoked.
        let revoked = self.all.has_changed().unwrap_or(true)
            || self
                .key
                .as_ref()
                .is_some_and(|key| key.has_changed().unwrap_or(true));
        ensure!(
            !revoked,
            "request cancelled by PIN eviction or key removal; request it again"
        );
        Ok(())
    }

    /// Completes when the ticket is revoked. Cancel-safe.
    ///
    /// Waits on copies of the receivers: `changed()` marks the value seen,
    /// and on the ticket's own receivers that would make a later
    /// [`SigningTicket::check`] pass again after a global revocation.
    pub async fn revoked(&self) {
        let mut all = self.all.clone();
        match self.key.clone() {
            Some(mut key) => {
                tokio::select! {
                    _ = all.changed() => {}
                    _ = key.changed() => {}
                }
            }
            None => {
                let _changed_or_closed = all.changed().await;
            }
        }
    }
}

#[derive(Debug)]
struct State {
    cache: PinCache,
    /// Shown with the next prompt for that credential, e.g. "wrong PIN".
    last_failure: HashMap<CredentialKey, String>,
    caching: Caching,
    /// Per-key revocation; dropping a sender revokes its tickets.
    revocations: HashMap<KeyId, watch::Sender<()>>,
    /// The batches of decryptions, with the seeds they keep: here, so that
    /// whatever evicts PINs ends them under the same lock.
    batches: Batches<Proc>,
    /// The derived keys that are unlocked, with the seeds they hold: here
    /// too, so that whatever evicts PINs ends them under the same lock.
    unlocks: UnlockedKeys,
}

impl State {
    /// Whether a grant for `job` can be kept: PINs are cached at all (lock
    /// and sleep are watched), and its credential's PIN under the policy it
    /// would be stored with. A grant lives on the PIN; where none is kept,
    /// the request is an ordinary one, with a touch.
    fn grantable<J: Job>(&self, job: &J) -> bool {
        self.keeps(job.credential(), job.policy())
    }

    /// Whether what lives with a PIN of `credential` cached under `policy`
    /// can be kept: PINs are cached at all, and that one under the policy
    /// in effect for it. A grant or a batch's seed or grant is kept under
    /// no other conditions.
    fn keeps(&self, credential: &CredentialKey, policy: CachePolicy) -> bool {
        self.caching == Caching::Available && self.cache.effective(credential, policy).caches()
    }

    /// Keeps the PINs of `credential` under `limit` from `now` on
    /// ([`PinCache::limit`]). Where that keeps no PIN, what lives with one
    /// goes with it at once: the unlocks of the keys on the credential end,
    /// and batches let go of what they keep for them. Every change of a
    /// credential's limit goes through here.
    fn limit_credential(
        &mut self,
        credential: &CredentialKey,
        limit: Option<CachePolicy>,
        now: Instant,
    ) {
        self.cache.limit(credential, limit, now);
        if limit.is_some_and(|limit| !limit.caches()) {
            let ended = self
                .unlocks
                .end_credential(credential, UnlockEnded::NotKept);
            let forgotten = self.batches.forget_credential(credential);
            if ended > 0 || forgotten > 0 {
                tracing::info!(
                    ended,
                    batches = forgotten,
                    "a key on the credential keeps no PIN: its unlocks ended, and batches let \
                     go of what they kept for it"
                );
            }
        }
    }
}

/// Whether PINs may be cached, which depends on watching logind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Caching {
    /// Not watching yet: the agent just started. Requests run uncached.
    Pending,
    /// Lock and sleep events are watched.
    Available,
    /// Watching failed, or the machine is about to sleep.
    Unavailable,
}

/// What a request waits for a security key for, as the wait shows it.
pub(crate) enum WaitingFor {
    /// Loading keys: any security key.
    Load,
    /// A request for `key`, named `label` in notifications.
    Key {
        key: Key,
        label: String,
        request: Request,
    },
    /// Creating or recovering something (shown as `key` in the popup) on
    /// any security key, `what` saying which one after "The one": "to
    /// create a new SSH key on".
    Create {
        key: Key,
        what: String,
        request: Request,
    },
}

/// Where the PIN for one signature came from.
enum PinSource {
    None,
    /// Cached, with what the user granted on it to sign without a touch.
    Cache(SecretBuffer, Scope),
    /// Typed, into a prompt that said it grants what it names, if it did
    /// ([`State::grantable`]).
    User(SecretBuffer, Option<Scope>),
}

impl PinSource {
    fn pin(&self) -> Option<&SecretBuffer> {
        match self {
            Self::None => None,
            Self::Cache(pin, _) | Self::User(pin, _) => Some(pin),
        }
    }
}

/// What a request asked the security key for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Asked {
    /// The PIN went with it.
    pub pin: bool,
    /// A touch (`up=true`).
    pub touch: bool,
}

/// A request that may go without a touch (see [`crate::touchless`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Touchless {
    /// What a grant has to cover for it to go without one.
    needs: Scope,
    /// What a grant given with this request covers.
    offers: Scope,
}

/// `scope` as the popup says it.
fn shown_scope(scope: Scope) -> skagent_popup::Scope {
    skagent_popup::Scope {
        logins: scope.logins,
        signatures: scope.data,
        forwarded: scope.forwarded,
    }
}

/// `duration` in whole milliseconds, for the popup.
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// What a request that offers `offers` says it asks for besides `purpose`.
fn with_grant(purpose: &str, offers: Scope) -> String {
    let what = Scope {
        forwarded: false,
        ..offers
    };
    let forwarded = if offers.forwarded {
        ", also for the hosts you forward your agent to,"
    } else {
        ""
    };
    format!("{purpose}, and then sign {what}{forwarded} without a touch until the PIN is forgotten")
}

/// The security key's part of a [`Job`], run in the device thread with the
/// PIN, if the credential needs one.
pub(crate) type Work<T> =
    Box<dyn FnOnce(&mut skagent_fido::Device, Option<&SecretBuffer>) -> Result<T> + Send>;

/// What one request asks of a credential on a security key.
/// [`Signer::run`] takes it from routing to the result.
pub(crate) trait Job: Sync {
    /// What the security key hands back.
    type Raw: Send + 'static;
    /// What the request yields, once [`Job::accept`] checked it.
    type Done;

    /// The credential on the security key.
    fn credential(&self) -> &CredentialKey;
    /// The key as the popup shows it.
    fn popup_key(&self) -> Key;
    /// What the request is for, as the popup shows it.
    fn popup_request(&self) -> Request;
    /// The key for prompts and logs: its name and what identifies it.
    fn described(&self) -> &str;
    /// The key's name alone, for notifications.
    fn name(&self) -> &str;
    /// What the request is for, for prompts, notifications and logs.
    fn purpose(&self) -> String;
    /// Whether the credential needs the PIN.
    fn needs_pin(&self) -> bool;
    /// How long its PIN is cached.
    fn policy(&self) -> CachePolicy;
    /// What is done with the key, for errors and logs: "signing".
    fn doing(&self) -> &'static str;
    /// The security key's part, with a touch or (`touch` false) without.
    fn work(&self, touch: bool) -> Work<Self::Raw>;
    /// Checks what the security key `device` returned for what was
    /// `asked`. Nothing is returned to the client or cached before this
    /// passed.
    fn accept(&self, raw: Self::Raw, asked: Asked, device: &DeviceIdentity) -> Result<Self::Done>;
    /// What the popup shows last, after the request succeeded on
    /// `security_key`.
    fn done(&self, security_key: Option<SecurityKey>) -> Shown;
    /// Whether the request follows another one that was just touched for:
    /// then the popup asks to touch once more.
    fn again(&self) -> bool {
        false
    }
    /// Whether the touch grants more than this request, e.g. a batch that
    /// keeps what it derives. Then it grants it only if the user saw that
    /// before the touch ([`Signer::run_open`] says whether they did).
    fn grants(&self) -> bool {
        false
    }
    /// Whether the popup says what the touch grants beyond the request
    /// ([`Job::grants`]): it does for a batch. Where it doesn't, the
    /// request goes through the popup as an ordinary one, and grants
    /// nothing.
    fn popup_shows_grant(&self) -> bool {
        true
    }
    /// Whether the request may go without a touch, once granted.
    fn touchless(&self) -> Option<Touchless> {
        None
    }
    /// Whether a batch the client is a member of granted the request: no
    /// touch, whatever else says ([`Signer::touchless`]).
    fn granted_by_batch(&self) -> bool {
        false
    }
    /// Whether the user has to see what the request's purpose says before
    /// they touch: a remote host uses a key held in memory. Then a cached
    /// PIN takes a confirmation first, and a no ends the request
    /// ([`Signer::confirm_warning`]).
    fn warns(&self) -> bool {
        false
    }
    /// What the popup's PIN and touch screens say the job's touch grants
    /// beyond the request ([`Job::grants`]), for as long as it lasts from
    /// now: an unlock, a batch.
    fn popup_grant(&self) -> Option<PopupGrant> {
        None
    }
    /// What the popup's PIN and touch screens warn of ([`Job::warns`]).
    fn popup_warning(&self) -> Option<skagent_popup::Warning> {
        None
    }
    /// For a login: the keys ssh offers after this one on the same
    /// connection, any of which would do. A wait for this key's security
    /// key takes theirs too, and the request gives way to one at hand
    /// ([`crate::bindings::GaveWay`]).
    fn gives_way_to(&self) -> &[Candidate] {
        &[]
    }
}

/// A request's popup once the security key did its part, for a caller that
/// learns only then how the request ends: what the popup shows last is the
/// caller's to say. Dropped without a word, the popup just goes.
#[derive(Debug)]
pub(crate) struct LastWord {
    session: Option<PopupSession>,
    key: Key,
    request: Request,
    security_key: Option<SecurityKey>,
    /// A security key was touched for the request: one that goes on from
    /// it asks to touch once more.
    touched: bool,
    /// The user saw what the touch grants beyond the request (see
    /// [`Job::grants`]) before they touched.
    granted: bool,
    /// What the request granted that is in place now: the last screen says
    /// until when, and how to end it sooner.
    receipt: Option<PopupGrant>,
}

impl LastWord {
    /// What the request granted, in place now: the last screen says until
    /// when.
    pub fn granting(&mut self, receipt: Option<PopupGrant>) {
        if receipt.is_some() {
            self.receipt = receipt;
        }
    }

    /// The request did what was asked.
    pub fn done(mut self) {
        if let Some(session) = self.session.as_mut() {
            show_best_effort(
                session,
                Shown::Signed {
                    key: self.key,
                    request: self.request,
                    security_key: self.security_key,
                    grant: self.receipt,
                },
            );
        }
    }

    /// The security key did its part, and the request still came to
    /// nothing, for `reason`.
    pub fn failed(mut self, reason: Failure) {
        if let Some(session) = self.session.as_mut() {
            show_best_effort(
                session,
                Shown::Failed {
                    key: Some(self.key),
                    security_key: self.security_key,
                    reason,
                    request: Some(self.request),
                    named: None,
                    used_up: None,
                },
            );
        }
    }

    /// The popup, for a request that follows this one at once.
    pub(crate) fn into_session(self) -> Option<PopupSession> {
        self.session
    }

    /// A request's popup (if any) that is still open for `key` and
    /// `request`, whose last word comes later. `touched`: whether a
    /// security key was touched for the request already.
    pub(crate) fn open(
        session: Option<PopupSession>,
        key: Key,
        request: Request,
        touched: bool,
    ) -> Self {
        Self {
            session,
            key,
            request,
            security_key: None,
            touched,
            granted: false,
            receipt: None,
        }
    }

    /// Whether a security key was touched for the request.
    pub(crate) fn touched(&self) -> bool {
        self.touched
    }

    /// Whether the touch grants what the request's job offered beyond
    /// itself (see [`Job::grants`]): the user saw it before they touched.
    pub(crate) fn granted(&self) -> bool {
        self.granted
    }
}

/// One of several keys, any of which will do: for `skagent
/// git-signing-key` ([`Signer::any_at_hand`]), and the keys ssh offers
/// after the one a login asks for ([`Connection::next`]).
#[derive(Debug, Clone)]
pub struct Candidate {
    /// Its credential.
    pub key: CredentialKey,
    /// How the popup shows it.
    pub popup: Key,
    /// How a notification names it.
    pub label: String,
}

/// What the agent knows of the connection a signature request came on,
/// besides the request.
#[derive(Debug, Clone, Copy, Default)]
pub struct Connection<'a> {
    /// The client's uid and pidfd, for batches.
    pub peer: Option<(u32, &'a OwnedFd)>,
    /// For a login: the keys listed to this connection after the one asked
    /// for that ssh hasn't asked for yet, in that order. ssh offers them
    /// next, in the agent's order.
    pub next: &'a [Candidate],
}

/// A signature of a batch's member.
#[derive(Debug, Clone)]
enum InBatch {
    /// The batch's grant for the key covers it: no touch. The batch's
    /// command, which a PIN prompt names.
    Granted(String),
    /// The member's first with the key: its touch starts the batch for the
    /// key, if the user saw that.
    Offered(SshOffer),
}

/// A signature with an SSH key.
struct SignJob<'a> {
    identity: &'a SkIdentity,
    data: &'a [u8],
    purpose: &'a Purpose,
    /// Who asks, as the process list tells.
    caller: Option<&'a Caller>,
    credential: CredentialKey,
    popup_key: Key,
    described: String,
    name: String,
    policy: CachePolicy,
    touchless: Option<Touchless>,
    /// For a batch's member: whether the batch granted it, or what this
    /// signature's touch starts.
    batch: Option<InBatch>,
    /// For a login: the keys ssh offers after this one.
    next: &'a [Candidate],
}

impl Job for SignJob<'_> {
    type Raw = Statement;
    /// The signature, and the plug-in that made it.
    type Done = (Signature, DeviceIdentity);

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
        let purpose = match self.caller {
            Some(caller) => format!("{} (asked by {})", self.purpose, peer::described(caller)),
            None => self.purpose.to_string(),
        };
        match &self.batch {
            Some(InBatch::Offered(offer)) => format!("{purpose}{}", offer.grants()),
            Some(InBatch::Granted(command)) => format!(
                "{purpose}, without a touch: you started the batch for \"{}\" with this key",
                display::shown(command, MAX_COMMAND_CHARS)
            ),
            None => purpose,
        }
    }

    fn needs_pin(&self) -> bool {
        self.identity.requires_pin()
    }

    fn policy(&self) -> CachePolicy {
        self.policy
    }

    fn doing(&self) -> &'static str {
        "signing"
    }

    fn work(&self, touch: bool) -> Work<Statement> {
        let request = OwnedAssertRequest {
            rp_id: self.identity.application().to_owned(),
            client_data_hash: Sha256::digest(self.data).into(),
            key_handle: self.identity.key_handle().to_vec(),
            user_presence: touch,
        };
        Box::new(move |device, pin| {
            device.assert(
                &AssertRequest {
                    rp_id: &request.rp_id,
                    client_data_hash: request.client_data_hash,
                    key_handle: &request.key_handle,
                    user_presence: request.user_presence,
                },
                pin,
            )
        })
    }

    fn accept(
        &self,
        statement: Statement,
        asked: Asked,
        device: &DeviceIdentity,
    ) -> Result<(Signature, DeviceIdentity)> {
        // Neither returned nor cached unless it is the identity's own
        // signature: the device may hold another credential under that
        // handle, or the identity's public key may not be the one the
        // handle belongs to.
        let signature = verified_signature(self.identity, self.data, &statement)?;
        check_statement_flags(asked.touch, asked.pin, &statement)?;
        Ok((signature, device.clone()))
    }

    fn touchless(&self) -> Option<Touchless> {
        self.touchless
    }

    fn grants(&self) -> bool {
        matches!(self.batch, Some(InBatch::Offered(_)))
    }

    fn popup_grant(&self) -> Option<PopupGrant> {
        match &self.batch {
            Some(InBatch::Offered(offer)) => Some(offer.shown()),
            Some(InBatch::Granted(_)) | None => None,
        }
    }

    fn granted_by_batch(&self) -> bool {
        matches!(self.batch, Some(InBatch::Granted(_)))
    }

    fn gives_way_to(&self) -> &[Candidate] {
        self.next
    }

    fn done(&self, security_key: Option<SecurityKey>) -> Shown {
        Shown::Signed {
            key: self.popup_key(),
            request: self.popup_request(),
            security_key,
            grant: None,
        }
    }
}

impl Default for Signer {
    fn default() -> Self {
        Self::new(None, CachePolicy::default())
    }
}

impl Signer {
    /// A signer that asks through `prompt` and caches with `policy`. Without
    /// a prompt, keys that need a PIN can't sign.
    ///
    /// Caching starts disabled ([`Self::caching_pending`]): PINs are only
    /// cached once lock and sleep events are watched and
    /// [`Self::set_caching_available`] says so.
    #[must_use]
    pub fn new(prompt: Option<PinPrompt>, policy: CachePolicy) -> Self {
        Self {
            prompt,
            state: Mutex::new(State {
                cache: PinCache::new(policy),
                last_failure: HashMap::new(),
                caching: Caching::Pending,
                revocations: HashMap::new(),
                batches: Batches::new(Proc, DEFAULT_BATCH_LIFETIME),
                unlocks: UnlockedKeys::default(),
            }),
            router: Router::default(),
            invalidation: watch::channel(()).0,
            notifier: None,
            standing_notifier: None,
            grants: None,
            default_policy: policy,
            pin_policies: Vec::new(),
            config: Arc::default(),
            popup: None,
            pairing: true,
            pairing_skipped: std::sync::Mutex::default(),
            machine: None,
        }
    }

    /// The same signer, deriving per-host keys with `machine`: this
    /// machine's TPM.
    #[must_use]
    pub fn with_machine_key(mut self, machine: Arc<dyn crate::derived::MachineKey>) -> Self {
        self.machine = Some(machine);
        self
    }

    /// The same signer, pairing with security keys on first use or not.
    /// Pairings made before are checked either way.
    #[must_use]
    pub fn with_pairing(mut self, pairing: bool) -> Self {
        self.pairing = pairing;
        self
    }

    /// The same signer, showing every request in `popup`: one request at a
    /// time, the others wait for it.
    #[must_use]
    pub fn with_popup(mut self, popup: Arc<Popup>) -> Self {
        self.popup = Some(popup);
        self
    }

    /// `identity` as the popup shows it.
    /// `identity` as one of several keys any of which will do.
    pub(crate) fn candidate(&self, identity: &SkIdentity) -> Candidate {
        Candidate {
            key: credential_key(identity),
            popup: self.popup_key(identity),
            label: shown_name(identity, self.label(identity)),
        }
    }

    pub(crate) fn popup_key(&self, identity: &SkIdentity) -> Key {
        let fingerprint = identity.fingerprint();
        let configured = self.config.key(&fingerprint);
        Key {
            emoji: configured.and_then(|key| key.emoji.clone()),
            label: display::plain(
                self.label(identity).unwrap_or(identity.comment()),
                MAX_COMMENT_CHARS,
            ),
            fingerprint,
            kind: Some(skagent_popup::KeyKind {
                // The only kind of key on a security key skagent holds.
                algorithm: "sk-ssh-ed25519@openssh.com".to_owned(),
                post_quantum: false,
                this_machine: false,
                any_boot: false,
                touch: None,
            }),
        }
    }

    /// The routed security key as the popup shows it: as the configuration
    /// names it by its serial or its pairing, else a YubiKey by its serial,
    /// another by what its maker calls it. `None` if nothing tells.
    fn security_key(&self, routed: &RoutedDevice) -> Option<SecurityKey> {
        self.config.security_key(Seen {
            serial: routed.serial,
            pairing: routed.pairing,
            model: routed
                .serial
                .and_then(|serial| self.router.model_of(serial)),
            make: routed
                .serial
                .is_none()
                .then(|| self.router.make_of(&routed.identity))
                .flatten(),
        })
    }

    /// A security key known by its `serial` and its `pairing` (a binding's),
    /// as the popup shows it.
    fn seen(&self, serial: Option<u32>, pairing: Option<[u8; 32]>) -> Option<SecurityKey> {
        self.config.security_key(Seen {
            serial,
            pairing,
            model: serial.and_then(|serial| self.router.model_of(serial)),
            make: None,
        })
    }

    /// What `skagent list` shows: `keys` (the agent's, each with its
    /// credential) under the security keys holding them, with the PINs
    /// cached for them. Learns what plugged-in security keys say they are,
    /// as a request would, without waiting long for a busy one.
    pub(crate) async fn listing(
        &self,
        keys: Vec<(CredentialKey, crate::listing::Held)>,
    ) -> crate::listing::Listing {
        use crate::listing::{Holder, Plugged};
        let (devices, plugged): (Vec<DeviceIdentity>, Vec<Plugged>) = self
            .router
            .plugged_in()
            .await
            .into_iter()
            .map(|(device, plugged)| {
                (
                    device,
                    Plugged {
                        serial: plugged.serial,
                        make: plugged.make,
                        pairing: plugged.pairing,
                    },
                )
            })
            .unzip();
        let placed: Vec<(CredentialKey, crate::listing::Held)> = {
            let bindings = self.router.bindings().await;
            keys.into_iter()
                .map(|(key, held)| {
                    let holder = Holder {
                        plugged: bindings.device_of(&key).and_then(|device| {
                            devices.iter().position(|plugged| plugged == device)
                        }),
                        serial: bindings.serial_of(&key),
                        pairing: bindings.pairing_of(&key).map(|pairing| pairing.public_key),
                    };
                    (key, held.held_by(holder))
                })
                .collect()
        };
        let held = {
            let state = self.state.lock().await;
            let (now, wall) = (Instant::now(), std::time::SystemTime::now());
            placed
                .into_iter()
                .map(|(key, held)| {
                    let kept = state
                        .cache
                        .kept(&key, now)
                        .map(|kept| crate::listing::unix_at(wall, kept));
                    held.pin_kept_until(kept)
                })
                .collect()
        };
        crate::listing::group(&self.config, &plugged, held, |serial| {
            self.router.model_of(serial)
        })
    }

    /// The security keys holding `keys`, as far as their bindings know them.
    async fn holders(&self, keys: &[CredentialKey]) -> Vec<Option<SecurityKey>> {
        let bindings = self.router.bindings().await;
        keys.iter()
            .map(|key| {
                self.seen(
                    bindings.serial_of(key),
                    bindings.pairing_of(key).map(|pairing| pairing.public_key),
                )
            })
            .collect()
    }

    /// The security key holding `key`, as far as its binding knows it.
    async fn bound(&self, key: &CredentialKey) -> Option<SecurityKey> {
        let (serial, pairing) = {
            let bindings = self.router.bindings().await;
            (
                bindings.serial_of(key),
                bindings.pairing_of(key).map(|pairing| pairing.public_key),
            )
        };
        self.seen(serial, pairing)
    }

    /// The YubiKey with `serial` as the popup shows it: its configured name
    /// or its serial, and its model if it was plugged in while the agent
    /// ran.
    fn yubikey(&self, serial: u32) -> SecurityKey {
        self.config.yubikey(serial, self.router.model_of(serial))
    }

    /// The same signer, showing keys and YubiKeys with the labels and names
    /// in `config`.
    #[must_use]
    pub fn with_config(mut self, config: Arc<Config>) -> Self {
        self.config = config;
        self
    }

    /// The configured label of `identity`, if any.
    fn label(&self, identity: &SkIdentity) -> Option<&str> {
        self.config.label(&identity.fingerprint())
    }

    /// `identity`'s configured label, else its comment, whole and as it
    /// is: for `skagent list`, which makes it safe where it prints it.
    pub(crate) fn listed_label(&self, identity: &SkIdentity) -> String {
        self.label(identity)
            .unwrap_or(identity.comment())
            .to_owned()
    }

    /// How the routed security key is named in prompts and logs: the
    /// YubiKey's name, or its device path if it reports no serial.
    fn device_name(&self, routed: &RoutedDevice) -> String {
        self.security_key(routed).map_or_else(
            || routed.identity.path().to_owned(),
            |security_key| security_key.name,
        )
    }

    /// Tells the user which security key to plug in while a request waits
    /// for it: in the popup if there is one, else in a notification. `key`:
    /// the SSH key, its label and what is asked, unless loading. `wanted`:
    /// the security key bound to it, if known.
    fn on_wait(
        &self,
        session: Option<&PopupSession>,
        waiting: WaitingFor,
        wanted: Option<SecurityKey>,
    ) -> Result<Option<OnWait>> {
        if let Some(session) = session {
            let shown = match &waiting {
                WaitingFor::Load => None,
                WaitingFor::Key { key, request, .. } | WaitingFor::Create { key, request, .. } => {
                    Some((key.clone(), request.clone()))
                }
            };
            return Ok(Some(wait_in_popup(
                session,
                shown,
                wanted,
                (Arc::clone(&self.config), self.router.models()),
                self.router.plug_in_timeout,
            )?));
        }
        Ok(self.notifier.as_ref().map(|notifier| {
            wait_notified(
                Arc::clone(notifier),
                waiting,
                wanted.map(|wanted| wanted.name),
                Arc::clone(&self.config),
            )
        }))
    }

    /// What `job` does while it waits for its security key, `wanted`: tell
    /// the user (in the popup, else in a notification), and for a login
    /// also wait for the security keys of the keys ssh offers next, which a
    /// wait can tell when they come, one for each other security key. Their
    /// credentials come back with it.
    ///
    /// # Errors
    ///
    /// Returns an error if the popup exited.
    async fn waiting_for_key<J: Job>(
        &self,
        job: &J,
        session: Option<&PopupSession>,
        wanted: Option<SecurityKey>,
    ) -> Result<(Option<OnWait>, Vec<CredentialKey>)> {
        let next = self
            .also_waited_for(job.gives_way_to(), wanted.as_ref())
            .await;
        if next.is_empty() {
            let on_wait = self.on_wait(
                session,
                WaitingFor::Key {
                    key: job.popup_key(),
                    label: job.name().to_owned(),
                    request: job.popup_request(),
                },
                wanted,
            )?;
            return Ok((on_wait, Vec::new()));
        }
        let on_wait = self.on_wait_any(session, job, (wanted, &next))?;
        let instead = next
            .iter()
            .map(|(candidate, _)| candidate.key.clone())
            .collect();
        Ok((on_wait, instead))
    }

    /// Of `next`, the keys ssh offers after a login's, those a wait for the
    /// security key `wanted` waits for too: each on a security key its
    /// binding knows (one a wait can tell when it comes), other than
    /// `wanted`, and the first of each. None where `wanted` isn't known: such
    /// a request doesn't wait.
    async fn also_waited_for(
        &self,
        next: &[Candidate],
        wanted: Option<&SecurityKey>,
    ) -> Vec<(Candidate, SecurityKey)> {
        let Some(wanted) = wanted.filter(|_| !next.is_empty()) else {
            return Vec::new();
        };
        let keys: Vec<CredentialKey> = next.iter().map(|candidate| candidate.key.clone()).collect();
        let holders = self.holders(&keys).await;
        let mut kept: Vec<(Candidate, SecurityKey)> = Vec::new();
        for (candidate, holder) in next.iter().zip(holders) {
            let Some(holder) = holder else { continue };
            let seen = same_security_key(&holder, wanted)
                || kept
                    .iter()
                    .any(|(_, other)| same_security_key(&holder, other));
            if !seen {
                kept.push((candidate.clone(), holder));
            }
        }
        kept
    }

    /// [`Signer::on_wait`] for a login whose wait takes the security keys of
    /// the keys ssh offers next too (`next`, with their security keys): the
    /// popup's `any-key`, else a notification naming them all.
    fn on_wait_any<J: Job>(
        &self,
        session: Option<&PopupSession>,
        job: &J,
        (wanted, next): (Option<SecurityKey>, &[(Candidate, SecurityKey)]),
    ) -> Result<Option<OnWait>> {
        if let Some(session) = session {
            let keys = std::iter::once(job.popup_key())
                .chain(next.iter().map(|(candidate, _)| candidate.popup.clone()))
                .collect();
            let holders = std::iter::once(wanted)
                .chain(next.iter().map(|(_, holder)| Some(holder.clone())))
                .collect();
            return Ok(Some(wait_any_in_popup(
                session,
                (keys, holders),
                job.popup_request(),
                self.router.plug_in_timeout,
            )?));
        }
        let labels: Vec<String> = std::iter::once(job.name().to_owned())
            .chain(next.iter().map(|(candidate, _)| candidate.label.clone()))
            .collect();
        Ok(self
            .notifier
            .as_ref()
            .map(|notifier| wait_any_notified(Arc::clone(notifier), labels)))
    }

    /// Passes routing's outcome on. If routing failed over the security key
    /// bound to the request's key (not plugged in, its serial claimed twice
    /// or without the pairing), the result names it: as `wanted`, else by
    /// the serial the failure names.
    fn waited_for(
        &self,
        routed: Result<RoutedDevice>,
        wanted: Option<&SecurityKey>,
        security_key: &mut Option<SecurityKey>,
    ) -> Result<RoutedDevice> {
        routed.inspect_err(|error| {
            let failed_over = error.chain().find_map(|cause| {
                cause
                    .downcast_ref::<NotPluggedIn>()
                    .map(|missing| missing.serial)
                    .or_else(|| {
                        cause
                            .downcast_ref::<SerialClaimedTwice>()
                            .map(|claimed| claimed.serial)
                    })
                    .or_else(|| {
                        cause
                            .downcast_ref::<Unrecognized>()
                            .map(|unrecognized| Some(unrecognized.serial))
                    })
            });
            if let Some(serial) = failed_over {
                let named = wanted
                    .cloned()
                    .or_else(|| serial.map(|serial| self.yubikey(serial)));
                if named.is_some() {
                    *security_key = named;
                }
            }
        })
    }

    /// [`describe`] with the configured label.
    fn describe(&self, identity: &SkIdentity) -> String {
        describe(identity, self.label(identity))
    }

    /// The same signer, caching the PINs of some keys differently: the first
    /// rule matching a key's application or fingerprint wins.
    #[must_use]
    pub fn with_pin_policies(mut self, rules: Vec<KeyPinPolicy>) -> Self {
        self.pin_policies = rules;
        self
    }

    /// How long the PIN of `identity` is cached.
    #[must_use]
    pub fn policy_for(&self, identity: &SkIdentity) -> CachePolicy {
        policy_for(
            self.default_policy,
            &self.pin_policies,
            identity.application(),
            &identity.fingerprint(),
        )
    }

    /// The same signer, starting from `bindings` (e.g. remembered in a file).
    #[must_use]
    pub fn with_bindings(mut self, bindings: Bindings) -> Self {
        self.router = self.router.with_bindings(bindings);
        self
    }

    /// The same signer, waiting up to `timeout` for a request's security key
    /// to be plugged in. Zero fails such requests right away.
    #[must_use]
    pub fn with_plug_in_timeout(mut self, timeout: Duration) -> Self {
        self.router.plug_in_timeout = timeout;
        self
    }

    /// The same signer, finding no security key ever: for tests, which must
    /// not reach one that happens to be plugged into the machine running
    /// them.
    #[must_use]
    pub fn without_security_keys(mut self) -> Self {
        self.router.source = DeviceSource::Nowhere;
        self
    }

    /// The same signer, showing desktop notifications while a key waits for
    /// a touch, or to be plugged in.
    #[must_use]
    pub fn with_notifier(mut self, notifier: Arc<Notifier>) -> Self {
        self.router.notifier = Some(Arc::clone(&notifier));
        self.notifier = Some(notifier);
        self
    }

    /// Authorizes a request that isn't about one credential (loading),
    /// revoked by global evictions only.
    #[must_use]
    pub fn ticket(&self) -> SigningTicket {
        SigningTicket {
            all: self.invalidation.subscribe(),
            key: None,
            issued: Instant::now(),
        }
    }

    /// Authorizes a request for `identity`, also revoked when that identity
    /// is removed or expires.
    pub async fn ticket_for(&self, identity: &SkIdentity) -> SigningTicket {
        self.ticket_for_key(KeyId::of(credential_key(identity)))
            .await
    }

    /// Authorizes a request for the key `key`, see [`Signer::ticket_for`].
    async fn ticket_for_key(&self, key: KeyId) -> SigningTicket {
        let mut state = self.state.lock().await;
        state
            .revocations
            .retain(|_, sender| sender.receiver_count() > 0);
        let revoked = state
            .revocations
            .entry(key)
            .or_insert_with(|| watch::channel(()).0)
            .subscribe();
        SigningTicket {
            all: self.invalidation.subscribe(),
            key: Some(revoked),
            issued: Instant::now(),
        }
    }

    /// What every eviction of all PINs does, under the state lock: revokes
    /// every ticket, ends every batch (wiping its seeds) and drops every
    /// PIN. Returns how many PINs there were.
    fn evict(&self, state: &mut State) -> usize {
        self.invalidation.send_replace(());
        state.batches.end_all(BatchEnded::PinsEvicted);
        state.unlocks.end_all(UnlockEnded::PinsEvicted);
        state.cache.clear()
    }

    /// Drops all cached PINs, ends all batches and unlocks, and invalidates
    /// outstanding requests.
    pub async fn forget_all(&self) -> usize {
        let mut state = self.state.lock().await;
        self.evict(&mut state)
    }

    /// After every SSH key was removed: forgets the bindings and limits of
    /// their `credentials` (the age identities stay, and keep theirs),
    /// every last failure, and drops every PIN, revoking every request.
    /// Returns how many PINs were cached.
    pub async fn remove_all(&self, credentials: &[CredentialKey]) -> usize {
        let mut state = self.state.lock().await;
        let mut bindings = self.router.bindings().await;
        // No awaits from here on: a cancelled caller can't stop halfway.
        let now = Instant::now();
        for credential in credentials {
            bindings.forget(credential);
            state.limit_credential(credential, None, now);
        }
        state.last_failure.clear();
        state.revocations.clear();
        self.evict(&mut state)
    }

    /// Disables caching while logind cannot be watched. Signing still works,
    /// but asks every time. Changes also invalidate in-flight requests, so
    /// none spans a lost connection or a suspend. Except the first change
    /// after [`Self::caching_pending`]: requests that came in before logind
    /// was watched for the first time missed no event.
    pub async fn set_caching_available(&self, available: bool) {
        let mut state = self.state.lock().await;
        let next = if available {
            Caching::Available
        } else {
            Caching::Unavailable
        };
        let revoke = state.caching != next && state.caching != Caching::Pending;
        state.caching = next;
        if revoke {
            self.evict(&mut state);
        }
    }

    /// Disables caching until logind is watched, for agent startup: requests
    /// meanwhile run uncached, and the first [`Self::set_caching_available`]
    /// doesn't revoke them. Leaving another state revokes and evicts like
    /// losing logind.
    pub async fn caching_pending(&self) {
        let mut state = self.state.lock().await;
        if state.caching != Caching::Pending {
            state.caching = Caching::Pending;
            self.evict(&mut state);
        }
    }

    /// Forgets everything about `identity` after its removal or expiry: its
    /// PIN, device binding and last failure, what batches keep for it, and
    /// revokes its in-flight requests. Other credentials' requests continue.
    /// Returns whether a PIN was cached.
    pub async fn forget(&self, identity: &SkIdentity) -> bool {
        let mut state = self.state.lock().await;
        let mut bindings = self.router.bindings().await;
        // No awaits from here on: a cancelled caller can't stop halfway.
        let key = credential_key(identity);
        // Dropping the sender closes the channel, which revokes. The key's
        // tickets only; the PIN and the binding go with the credential's
        // last key, and every key today is its credential's own.
        let key_id = KeyId::of(key.clone());
        state.revocations.remove(&key_id);
        state.batches.forget(&key_id);
        bindings.forget(&key);
        state.last_failure.remove(&key);
        state.cache.evict(&key)
    }

    /// Drops PINs whose lifetime or idle timeout ended, returning how many,
    /// and PINs of security keys that were unplugged (or replugged) since.
    /// Ends the batches whose time is up, whose tool is gone or whose
    /// security key was unplugged.
    pub async fn expire(&self, now: Instant) -> usize {
        let mut state = self.state.lock().await;
        let expired = state.cache.expire(now);
        let unplugged = state.cache.evict_absent(still_plugged_in);
        if unplugged > 0 {
            tracing::info!(
                unplugged,
                "dropped the cached PINs of unplugged security keys"
            );
        }
        // Whoever watches a batch or an unlock logs its end.
        state.batches.sweep(now, still_plugged_in);
        state.unlocks.sweep(now, still_plugged_in);
        expired
    }

    /// Number of cached PINs.
    pub async fn cached(&self) -> usize {
        self.state.lock().await.cache.len()
    }

    /// Authenticates and lists one selected device, without mutating
    /// identities. With a popup, the prepared load keeps its session, to
    /// show the result once the agent committed it.
    pub(crate) async fn prepare_load(&self, ticket: SigningTicket) -> Result<PreparedLoad> {
        let mut session = self.popup_session(&ticket, Queued { key: None }).await?;
        let mut security_key = None;
        let prepared = self
            .prepare_load_on_device(&ticket, session.as_mut(), &mut security_key)
            .await;
        match prepared {
            Ok(mut prepared) => {
                prepared.security_key = security_key;
                prepared.popup = session;
                Ok(prepared)
            }
            Err(error) => {
                if let Some(session) = session.as_mut()
                    && let Some(state) = final_state(&error, &ticket, None, security_key, None)
                {
                    show_best_effort(session, state);
                }
                Err(error)
            }
        }
    }

    async fn prepare_load_on_device(
        &self,
        ticket: &SigningTicket,
        mut session: Option<&mut PopupSession>,
        security_key: &mut Option<SecurityKey>,
    ) -> Result<PreparedLoad> {
        let on_select = match session.as_deref() {
            Some(session) => Some(select_in_popup(session, None, Arc::clone(&self.config))?),
            None => None,
        };
        let on_wait = self.on_wait(session.as_deref(), WaitingFor::Load, None)?;
        let mut routed = tokio::select! {
            biased;
            () = ticket.revoked() => bail!("resident loading cancelled by PIN eviction"),
            () = popup_cancelled(session.as_deref_mut()) => return Err(anyhow::Error::new(CancelledInPopup)),
            routed = self.router.for_load(ticket.clone(), on_select, on_wait) => {
                self.waited_for(routed, None, security_key)?
            }
        };
        *security_key = self.security_key(&routed);
        let mut wrong_pin = false;
        loop {
            let (back, retries) = read_retries(routed, true).await?;
            routed = back;
            let retries = retries.context("missing PIN retry counter")?;
            if retries == 0 {
                return Err(anyhow::Error::new(TriesLeft(0))
                    .context("the selected security key's PIN is blocked"));
            }
            let mistake = wrong_pin.then_some(Mistake::wrong(retries));
            let device_name = self.device_name(&routed);
            let pin = self
                .load_pin(
                    ticket,
                    session.as_deref_mut(),
                    &device_name,
                    security_key.clone(),
                    mistake,
                    retries,
                )
                .await?;
            ticket.check()?;
            let (back, pin, outcome) = list_resident(routed, pin, ticket.clone()).await?;
            routed = back;
            if outcome
                .as_ref()
                .err()
                .and_then(error_kind)
                .is_some_and(ErrorKind::invalidates_pin)
            {
                self.state.lock().await.cache.evict_device(&routed.identity);
            }
            let (credentials, age, ssh, retries) = match outcome {
                Ok(listed) => listed,
                Err(error) => {
                    // In the popup the user just types it again.
                    wrong_pin =
                        session.is_some() && error_kind(&error) == Some(ErrorKind::PinInvalid);
                    if wrong_pin {
                        continue;
                    }
                    return Err(error.context(
                        "loading resident SSH credentials; the PIN is never retried automatically",
                    ));
                }
            };
            ticket.check()?;
            routed
                .identity
                .ensure_present()
                .context("during resident loading")?;
            // The PIN worked and the key holds keys of ours: pair with it,
            // once.
            let (routed, pairing) = if credentials.is_empty() && age.is_empty() && ssh.is_empty() {
                (routed, None)
            } else {
                self.pair(None, ticket, session.as_deref_mut(), routed, &pin)
                    .await?
            };
            ticket.check()?;
            return Ok(PreparedLoad {
                identities: credentials.iter().map(SkIdentity::from_resident).collect(),
                age,
                ssh,
                pin,
                pairing,
                routed,
                retries,
                accepted_at: Instant::now(),
                ticket: ticket.clone(),
                popup: None,
                security_key: None,
            });
        }
    }

    /// Asks for the PIN to load resident keys: in the popup, or with the
    /// configured prompt.
    async fn load_pin(
        &self,
        ticket: &SigningTicket,
        session: Option<&mut PopupSession>,
        device_name: &str,
        security_key: Option<SecurityKey>,
        mistake: Option<Mistake>,
        retries: u32,
    ) -> Result<SecretBuffer> {
        if let Some(session) = session {
            let state = Shown::LoadPin {
                security_key,
                mistake,
            };
            return tokio::select! {
                biased;
                () = ticket.revoked() => bail!("resident PIN prompt cancelled by PIN eviction"),
                pin = session.ask_pin(state) => pin,
            };
        }
        let prompt = self
            .prompt
            .as_ref()
            .context("resident loading needs a PIN prompt (--pinentry, --askpass or --popup)")?;
        let label = format!("resident SSH credentials on {device_name}");
        let request = PinRequest {
            key: &label,
            retries: Some(retries),
            error: None,
            then_touch: false,
            purpose: None,
        };
        tokio::select! {
            biased;
            () = ticket.revoked() => bail!("resident PIN prompt cancelled by PIN eviction"),
            pin = prompt.ask(&request) => pin,
        }
    }

    /// Commits bindings and verified PINs. `derived_key`: the credential SSH
    /// keys are derived from on the security key with its limit, if keys
    /// derived from it are known, which binds it and caches its PIN too.
    /// `note`: the caller's own step, which runs once everything here that
    /// can fail passed; nothing here changes unless it succeeds. The caller
    /// holds the agent state lock and inserts the identities right
    /// afterwards, without awaiting.
    pub(crate) async fn prime_loaded(
        &self,
        loaded: &mut PreparedLoad,
        identities: &[SkIdentity],
        (derived_key, note): (
            Option<(CredentialKey, CachePolicy)>,
            impl FnOnce() -> Result<()>,
        ),
    ) -> Result<()> {
        let mut state = self.state.lock().await;
        let mut bindings = self.router.bindings().await;
        // No awaits from here on: a cancelled caller can't stop halfway.
        loaded.ticket.check()?;
        let device = &loaded.routed.identity;
        device
            .ensure_present()
            .context("before committing resident credentials")?;
        // Allocate every copy before modifying state. An mlock failure cannot
        // leave a partially primed cache or partially loaded identity list.
        let age_keys: Vec<CredentialKey> = loaded
            .age
            .iter()
            .map(|(credential, _)| CredentialKey::new(skagent_fido::AGE_RP_ID, credential.id()))
            .collect();
        let mut pins = Vec::new();
        if state.caching == Caching::Available {
            // An age identity always needs the PIN.
            let policy = self.age_policy();
            if policy.caches() {
                for key in &age_keys {
                    pins.push((
                        key.clone(),
                        SecretBuffer::from_slice(loaded.pin.expose())
                            .context("allocating an age identity's cached PIN")?,
                        policy,
                    ));
                }
            }
            for identity in identities.iter().filter(|identity| identity.requires_pin()) {
                let policy = self.policy_for(identity);
                if !policy.caches() {
                    continue;
                }
                pins.push((
                    credential_key(identity),
                    SecretBuffer::from_slice(loaded.pin.expose())
                        .context("allocating a resident credential's cached PIN")?,
                    policy,
                ));
            }
            if let Some((key, limit)) = &derived_key
                && state.cache.effective(key, *limit).caches()
            {
                pins.push((
                    key.clone(),
                    SecretBuffer::from_slice(loaded.pin.expose())
                        .context("allocating the derived keys' cached PIN")?,
                    *limit,
                ));
            }
        }
        note()?;
        // Nothing fails from here on.
        if let Some((key, limit)) = &derived_key {
            state.limit_credential(key, Some(*limit), Instant::now());
        }
        for key in identities
            .iter()
            .map(credential_key)
            .chain(age_keys)
            .chain(derived_key.map(|(key, _)| key))
        {
            bindings.bind(
                &key,
                device.clone(),
                loaded.routed.serial,
                loaded.pairing.clone(),
            );
        }
        loaded.pin.clear();
        for (key, pin, policy) in pins {
            state.last_failure.remove(&key);
            state.cache.store(
                key,
                pin,
                device.clone(),
                loaded.retries,
                loaded.accepted_at,
                policy,
            );
        }
        Ok(())
    }

    /// Signs `data` with `identity`.
    ///
    /// Uses the credential's bound device, or asks for selection by touch.
    /// Uses a cached PIN only on the device it was verified on. With a popup,
    /// the request waits for it first and shows every step there; a wrong
    /// PIN typed in the popup is asked for again.
    ///
    /// # Errors
    ///
    /// Returns an error if device selection or the PIN prompt fails,
    /// or the device refuses (wrong PIN, no touch, unknown credential).
    ///
    /// `connection`: the client (its pid, and a pidfd of it), whose batch a
    /// key with `touch-logins = "batch"` signs for: the first signature with the
    /// key takes a touch on a prompt that says it starts the batch for the
    /// key, the following ones none. For a login, the keys ssh offers after
    /// this one: a wait for this key's security key takes theirs too, and
    /// one of theirs at hand ends the request so that ssh goes on to it
    /// ([`crate::bindings::GaveWay`]).
    pub async fn sign(
        &self,
        identity: &SkIdentity,
        data: &[u8],
        ticket: SigningTicket,
        (purpose, caller, reach): (&Purpose, Option<&Caller>, Reach),
        connection: Connection<'_>,
    ) -> Result<Signature> {
        let peer = connection.peer;
        let (touchless, batch) =
            match touchless::decide(self.touch_settings(identity), Kind::of(purpose), reach) {
                Decision::Touch => (None, None),
                Decision::Touchless { needs, offers } => (Some(Touchless { needs, offers }), None),
                Decision::Batch { needs, offers } => {
                    let credential = credential_key(identity);
                    let member = match self
                        .signing_batch(peer, (&credential, self.policy_for(identity)))
                        .await
                    {
                        Ok(member) => member,
                        Err(error) => {
                            let shown = (self.popup_key(identity), popup_request(purpose, caller));
                            self.fail_before_asking(&ticket, shown, (&credential, &error))
                                .await;
                            return Err(error);
                        }
                    };
                    (None, member.map(|member| (member, needs, offers)))
                }
                Decision::Refuse => bail!(
                    "{} refuses requests through a forwarded agent (forwarded = \"refuse\" in the \
                 configuration)",
                    self.describe(identity)
                ),
            };
        let job = SignJob {
            identity,
            data,
            purpose,
            caller,
            credential: credential_key(identity),
            popup_key: self.popup_key(identity),
            described: self.describe(identity),
            name: shown_name(identity, self.label(identity)),
            policy: self.policy_for(identity),
            touchless,
            batch: None,
            next: connection.next,
        };
        match batch {
            None => Ok(self.run(&job, ticket).await?.0),
            Some((member, needs, offers)) => {
                Box::pin(self.sign_as_member(job, ticket, &member, (needs, offers))).await
            }
        }
    }

    /// Signs `job` for `member` of a batch, whose grant for the key has to
    /// cover `needs`: without a touch if it does, else as the member's
    /// first with the key, whose touch grants the batch `offers` if the
    /// user saw that. Members that ask meanwhile wait for it.
    ///
    /// # Errors
    ///
    /// Returns an error where [`Signer::sign`] does, if the batch made its
    /// signatures, and if it ended while the security key signed what it
    /// granted.
    async fn sign_as_member(
        &self,
        mut job: SignJob<'_>,
        ticket: SigningTicket,
        member: &Member,
        (needs, offers): (Scope, Scope),
    ) -> Result<Signature> {
        let key = KeyId::of(job.credential.clone());
        let mut turn = None;
        loop {
            match self.sign_in_batch(member.id, &key, needs, job.data).await? {
                Signed::UsedUp => {
                    let error = anyhow::Error::new(self::batch::Spent::of(member));
                    let shown = (job.popup_key(), job.popup_request());
                    self.fail_before_asking(&ticket, shown, (&job.credential, &error))
                        .await;
                    return Err(error);
                }
                Signed::Signature(_) => {
                    bail!("a batch kept a seed for a key that has none: nothing is signed")
                }
                Signed::Granted => {
                    job.batch = Some(InBatch::Granted(member.command.clone()));
                    let ((signature, _), last_word) =
                        self.run_open(&job, ticket.clone(), None).await?;
                    self.batch_still_serves(member.id, &ticket).await?;
                    tracing::info!(
                        key = %job.described,
                        batch = %member.id,
                        command = %member.command,
                        "signed in a batch, without a touch"
                    );
                    last_word.done();
                    return Ok(signature);
                }
                Signed::NotKept if turn.is_none() => {
                    turn = Some(Self::batch_turn(member, &ticket).await?);
                }
                Signed::NotKept => break,
            }
        }
        let offer = SshOffer::of(member, offers);
        job.batch = Some(InBatch::Offered(offer.clone()));
        let ((signature, device), mut last_word) =
            self.run_open(&job, ticket.clone(), None).await?;
        let granted = last_word.granted() && last_word.touched();
        let kept = self
            .keep_for_batch(
                (member.id, key),
                (Keeping::Grant, offers),
                (device, (&job.credential, job.policy)),
                &ticket,
                granted,
            )
            .await?;
        log_started(&job.described, member, kept, granted);
        last_word.granting(kept.then(|| offer.shown()));
        last_word.done();
        drop(turn);
        Ok(signature)
    }

    /// When `identity` may sign without a touch: its configuration, else
    /// its flags.
    fn touch_settings(&self, identity: &SkIdentity) -> Settings {
        let configured = self
            .config
            .key(&identity.fingerprint())
            .map_or((None, None, None), |key| {
                (key.touch_logins, key.touch_signatures, key.forwarded)
            });
        Settings::of(
            identity.requires_pin(),
            identity.requires_presence(),
            configured,
        )
    }

    /// Takes `job` from routing to its result, see [`Signer::sign`].
    ///
    /// # Errors
    ///
    /// Returns an error if device selection or the PIN prompt fails, the
    /// device refuses, or the job doesn't accept what the device returned.
    pub(crate) async fn run<J: Job>(&self, job: &J, ticket: SigningTicket) -> Result<J::Done> {
        let (done, mut last_word) = self.run_open(job, ticket, None).await?;
        if let Some(session) = last_word.session.as_mut() {
            let mut last = job.done(last_word.security_key.clone());
            if let Shown::Signed { grant, .. } = &mut last {
                *grant = last_word.receipt.take().or(grant.take());
            }
            show_best_effort(session, last);
        }
        Ok(done)
    }

    /// [`Signer::run`] up to the security key's answer: the popup comes
    /// back with it, still showing the touch, and the caller says how the
    /// request ended. A failure on the way is shown here, like `run` does.
    /// `follows`: the popup of a request this one follows at once, to go on
    /// in the same window.
    ///
    /// # Errors
    ///
    /// Returns an error where [`Signer::run`] does.
    pub(crate) async fn run_open<J: Job>(
        &self,
        job: &J,
        ticket: SigningTicket,
        follows: Option<LastWord>,
    ) -> Result<(J::Done, LastWord)> {
        // What the user was told about a wait that just ran out stands:
        // no window of its own, no second wait behind it.
        if let Some(refused) = self.router.ran_out_for(job.credential()).await {
            return Err(refused);
        }
        // A login whose security key isn't plugged in, and one of the keys
        // ssh offers next is: on to that one, without a window.
        let instead: Vec<CredentialKey> = job
            .gives_way_to()
            .iter()
            .map(|candidate| candidate.key.clone())
            .collect();
        if let Some(gave_way) = self.router.gives_way(job.credential(), &instead).await {
            return Err(gave_way);
        }
        let mut session = if let Some(session) = follows.and_then(LastWord::into_session) {
            Some(session)
        } else if self.goes_quietly(job).await {
            // What the user granted covers it: nothing on the screen.
            None
        } else {
            let queued = Queued {
                key: Some(job.popup_key()),
            };
            let mut session = self.popup_session(&ticket, queued).await?;
            if let Some(session) = session.as_mut() {
                tracing::debug!(elapsed_ms = ticket.elapsed_ms(), "the popup is ready");
                // The security key bound to the key, if skagent knows it.
                let bound = self.bound(job.credential()).await;
                // On the screen while the security key is looked for: the
                // window opens meanwhile, which can take a GPU's wake-up.
                show_best_effort(
                    session,
                    Shown::Finding {
                        key: job.popup_key(),
                        request: job.popup_request(),
                        security_key: bound,
                    },
                );
            }
            session
        };
        let mut security_key = None;
        let done = self
            .run_on_device(job, &ticket, session.as_mut(), &mut security_key)
            .await;
        tracing::debug!(
            elapsed_ms = ticket.elapsed_ms(),
            succeeded = done.is_ok(),
            "{} ended",
            job.doing()
        );
        match done {
            Ok((done, consent)) => Ok((
                done,
                LastWord {
                    session,
                    key: job.popup_key(),
                    request: job.popup_request(),
                    security_key,
                    touched: consent.touch,
                    granted: consent.batch,
                    receipt: consent.receipt,
                },
            )),
            Err(error) => {
                if let Some(session) = session.as_mut() {
                    if let Some(state) = self.handed_over(job, &error).await {
                        show_best_effort(session, state);
                    } else if let Some(state) = final_state(
                        &error,
                        &ticket,
                        Some(job.popup_key()),
                        security_key,
                        Some(job.popup_request()),
                    ) {
                        show_best_effort(session, state);
                    }
                }
                Err(error)
            }
        }
    }

    /// What the popup shows for a login that gave way to a key ssh offers
    /// next, whose security key was plugged in while it waited (design
    /// v7.3): that key, looked for, at once. The next request goes on from
    /// the same screen.
    async fn handed_over<J: Job>(&self, job: &J, error: &anyhow::Error) -> Option<Shown> {
        let gave_way = error.downcast_ref::<crate::bindings::GaveWay>()?;
        let next = job
            .gives_way_to()
            .iter()
            .find(|candidate| candidate.key == gave_way.next)?;
        Some(Shown::Finding {
            key: next.popup.clone(),
            request: job.popup_request(),
            security_key: self.bound(&next.key).await,
        })
    }

    /// Shows `error` in the popup, for a request of `key` for `request` on
    /// `credential` that would have opened it and fails before anything is
    /// asked (design v7.2): a per-host key whose TPM can't be asked, a
    /// batch's number reached. Only for failures the user has to act on;
    /// others stay with the client, as they did.
    pub(crate) async fn fail_before_asking(
        &self,
        ticket: &SigningTicket,
        (key, request): (Key, Request),
        (credential, error): (&CredentialKey, &anyhow::Error),
    ) {
        if self.popup.is_none() || to_act_on(error).is_none() {
            return;
        }
        let queued = Queued {
            key: Some(key.clone()),
        };
        let Ok(Some(mut session)) = self.popup_session(ticket, queued).await else {
            return;
        };
        let security_key = self.bound(credential).await;
        if let Some(state) = final_state(error, ticket, Some(key), security_key, Some(request)) {
            show_best_effort(&mut session, state);
        }
    }

    /// Whether `job` goes without anything on the screen: its credential's
    /// PIN is cached for a security key that is plugged in, and what was
    /// granted on it covers the request. Then the popup doesn't open; if
    /// something does need the user after all, whatever evicted the PIN
    /// revoked the request too.
    async fn goes_quietly<J: Job>(&self, job: &J) -> bool {
        let state = self.state.lock().await;
        if state.caching != Caching::Available {
            return false;
        }
        let now = Instant::now();
        let key = job.credential();
        let covered = job.granted_by_batch()
            || job
                .touchless()
                .is_some_and(|Touchless { needs, .. }| state.cache.granted(key, now).covers(needs));
        covered
            && state
                .cache
                .device_for(key, now)
                .is_some_and(still_plugged_in)
    }

    /// Waits for the popup, if there is one, and starts it.
    async fn popup_session(
        &self,
        ticket: &SigningTicket,
        queued: Queued,
    ) -> Result<Option<PopupSession>> {
        let Some(popup) = &self.popup else {
            return Ok(None);
        };
        let mut session = tokio::select! {
            biased;
            () = ticket.revoked() => bail!("request cancelled by PIN eviction or key removal while waiting for the popup"),
            session = popup.session(QUEUE_TIMEOUT, queued) => session?.timed_from(ticket.issued()),
        };
        tokio::select! {
            biased;
            () = ticket.revoked() => bail!("request cancelled by PIN eviction or key removal while starting the popup"),
            started = session.start() => started?,
        }
        Ok(Some(session))
    }

    /// The job on the security key that holds its credential, with the PIN
    /// and a touch unless a grant covers it, and what the user agreed to:
    /// whether there was a touch, and whether it grants what the job offers
    /// beyond itself.
    async fn run_on_device<J: Job>(
        &self,
        job: &J,
        ticket: &SigningTicket,
        mut session: Option<&mut PopupSession>,
        security_key: &mut Option<SecurityKey>,
    ) -> Result<(J::Done, Consent)> {
        let key = job.credential().clone();
        let _credential = tokio::select! {
            biased;
            () = ticket.revoked() => bail!("queued signature cancelled by PIN eviction or key removal"),
            guard = self.router.credentials.lock_within(key.clone(), QUEUE_TIMEOUT) => guard?,
        };
        ticket.check()?;
        tracing::info!(key = %job.described(), "resolving the signing device");
        let on_select = match session.as_deref() {
            Some(session) => Some(select_in_popup(
                session,
                Some((job.popup_key(), job.popup_request())),
                Arc::clone(&self.config),
            )?),
            None => None,
        };
        let wanted = self.bound(&key).await;
        let (on_wait, instead) = self
            .waiting_for_key(job, session.as_deref(), wanted.clone())
            .await?;
        let routed = tokio::select! {
            biased;
            () = ticket.revoked() => bail!("device selection cancelled by PIN eviction or key removal"),
            () = popup_cancelled(session.as_deref_mut()) => return Err(anyhow::Error::new(CancelledInPopup)),
            routed = self.router.route((&key, &instead), ticket.clone(), job.described(), on_select, on_wait) => {
                self.waited_for(routed, wanted.as_ref(), security_key)?
            }
        };
        *security_key = self.security_key(&routed);
        tracing::debug!(
            elapsed_ms = ticket.elapsed_ms(),
            by_touch = routed.selected_by_touch,
            "found the security key"
        );
        tracing::info!(
            key = %job.described(),
            security_key = %self.device_name(&routed),
            serial = routed.serial,
            "{} on the security key",
            job.doing()
        );
        let running = Running {
            job,
            ticket,
            device: routed.identity.clone(),
            serial: routed.serial,
            key,
            security_key: security_key.clone(),
        };
        let round = Round {
            again: routed.selected_by_touch || job.again(),
            wrong_pin: false,
            kept: None,
            replugged: false,
        };
        Box::pin(self.attempts(running, session, routed, round, security_key)).await
    }

    /// Attempts of `running` on `routed`, starting with `round`, until one
    /// is done or fails for good: a wrong PIN asked again, a touch timeout
    /// offered to try again, a reinsertion waited for, in the popup.
    async fn attempts<J: Job>(
        &self,
        mut running: Running<'_, J>,
        mut session: Option<&mut PopupSession>,
        mut routed: RoutedDevice,
        mut round: Round,
        security_key: &mut Option<SecurityKey>,
    ) -> Result<(J::Done, Consent)> {
        let (job, ticket) = (running.job, running.ticket);
        loop {
            round = match self
                .attempt(&running, session.as_deref_mut(), routed, round)
                .await?
            {
                Attempt::Done(done, consent) => return Ok((done, consent)),
                Attempt::WrongPin(back) => {
                    routed = back;
                    Round {
                        again: false,
                        wrong_pin: true,
                        kept: None,
                        replugged: false,
                    }
                }
                Attempt::Reinsert(back, tries_left) => {
                    let session = session
                        .as_deref_mut()
                        .context("a security key wants reinserting without a popup")?;
                    // Free for the replug: this plug-in is going.
                    drop(back);
                    routed = Box::pin(self.reinserted(&running, session, tries_left)).await?;
                    *security_key = self.security_key(&routed);
                    running = Running {
                        device: routed.identity.clone(),
                        serial: routed.serial,
                        security_key: security_key.clone(),
                        ..running
                    };
                    Round {
                        again: false,
                        wrong_pin: false,
                        kept: None,
                        replugged: true,
                    }
                }
                Attempt::TimedOut(back, source) => {
                    routed = back;
                    let session = session
                        .as_deref_mut()
                        .context("a touch timed out without a popup")?;
                    let state = Shown::Timeout {
                        key: Some(job.popup_key()),
                        security_key: running.security_key.clone(),
                        request: Some(job.popup_request()),
                    };
                    tokio::select! {
                        biased;
                        () = ticket.revoked() => bail!("request cancelled by PIN eviction or key removal after a touch timeout"),
                        retried = session.ask_retry(state) => retried?,
                    }
                    // The PIN was accepted: it isn't asked for again.
                    Round {
                        again: false,
                        wrong_pin: false,
                        kept: Some(source),
                        replugged: false,
                    }
                }
            };
        }
    }

    /// Waits, in the popup, for the security key of `running` to be
    /// unplugged and plugged back in after three wrong PINs in a row:
    /// `replug`, one step at a time, both within one plug-in wait. Returns
    /// it routed again, as at first: the same security key, as a replug is
    /// recognized.
    ///
    /// # Errors
    ///
    /// Returns [`NotReplugged`] if the wait runs out, and an error if the
    /// user cancels in the popup or the request is revoked.
    async fn reinserted<J: Job>(
        &self,
        running: &Running<'_, J>,
        session: &mut PopupSession,
        tries_left: Option<u32>,
    ) -> Result<RoutedDevice> {
        let (job, ticket) = (running.job, running.ticket);
        let total = self.router.plug_in_timeout;
        let started = Instant::now();
        let replug = |step, left| Shown::Replug {
            key: Some(job.popup_key()),
            security_key: running.security_key.clone(),
            tries_left,
            request: Some(job.popup_request()),
            step,
            wait: Some(Wait::of(total, left)),
        };
        tracing::info!(
            key = %job.described(),
            device = running.device.path(),
            "three wrong PINs in a row: waiting for the security key to be unplugged and plugged \
             back in"
        );
        session.show(replug(ReplugStep::Unplug, total))?;
        let ran_out = tokio::time::sleep(total);
        tokio::pin!(ran_out);
        tokio::select! {
            biased;
            () = ticket.revoked() => bail!("waiting for a reinsertion cancelled by PIN eviction or key removal"),
            () = popup_cancelled(Some(&mut *session)) => return Err(anyhow::Error::new(CancelledInPopup)),
            () = &mut ran_out => return Err(anyhow::Error::new(NotReplugged)),
            _gone = unplugged(&running.device) => {}
        }
        tracing::info!(
            device = running.device.path(),
            "unplugged: waiting for it to be plugged back in"
        );
        session.show(replug(
            ReplugStep::PlugIn,
            total.saturating_sub(started.elapsed()),
        ))?;
        let on_select = Some(select_in_popup(
            session,
            Some((job.popup_key(), job.popup_request())),
            Arc::clone(&self.config),
        )?);
        let routed = tokio::select! {
            biased;
            () = ticket.revoked() => bail!("waiting for a reinsertion cancelled by PIN eviction or key removal"),
            () = popup_cancelled(Some(&mut *session)) => return Err(anyhow::Error::new(CancelledInPopup)),
            () = &mut ran_out => return Err(anyhow::Error::new(NotReplugged)),
            routed = self.router.route((&running.key, &[]), ticket.clone(), job.described(), on_select, None) => routed?,
        };
        tracing::info!(
            device = routed.identity.path(),
            serial = routed.serial,
            "plugged back in: asking for the PIN again"
        );
        Ok(routed)
    }

    /// One try at the job on the routed device: PIN (unless cached or kept
    /// from the previous round), touch, result.
    async fn attempt<J: Job>(
        &self,
        running: &Running<'_, J>,
        mut session: Option<&mut PopupSession>,
        routed: RoutedDevice,
        round: Round,
    ) -> Result<Attempt<J::Done>> {
        let (job, ticket) = (running.job, running.ticket);
        let Round {
            again,
            wrong_pin,
            kept,
            replugged,
        } = round;
        let (mut routed, retries) = read_retries(routed, job.needs_pin()).await?;
        if retries.is_some() {
            tracing::debug!(
                elapsed_ms = ticket.elapsed_ms(),
                "read the PIN retry counter"
            );
        }
        let source = match (kept, retries) {
            (Some(kept), _) => kept,
            (None, Some(retries)) => {
                let mistake = if replugged {
                    Some(Mistake {
                        tries_left: retries,
                        replugged: true,
                    })
                } else {
                    wrong_pin.then_some(Mistake::wrong(retries))
                };
                let popup = session.as_deref_mut().map(|session| PopupPin {
                    session,
                    security_key: running.security_key.clone(),
                    mistake,
                });
                tokio::select! {
                    biased;
                    () = ticket.revoked() => bail!("PIN prompt cancelled by PIN eviction or key removal"),
                    // Not after the user typed a PIN for a key that is gone.
                    gone = unplugged(&running.device) => {
                        tracing::info!(
                            device = running.device.path(),
                            "the security key was unplugged while its PIN was asked for"
                        );
                        return Err(gone.context("the security key was unplugged while its PIN was asked for"));
                    }
                    source = self.pin_for(job, &running.device, retries, popup) => source?,
                }
            }
            (None, None) => PinSource::None,
        };

        // A typed PIN is checked before the touch is asked for, so a wrong
        // one never shows "touch your key" first.
        let (back, source, checked) = check_typed_pin(routed, source).await?;
        routed = back;
        ticket.check()?;
        if let Err(error) = checked {
            return self
                .attempt_failed(running, session.is_some(), routed, source, error)
                .await;
        }

        let (consent, notification) = self
            .consent(running, session.as_deref_mut(), &source, again)
            .await
            .with_context(|| format!("{} with {}", job.doing(), job.described()))?;
        let work = job.work(consent.touch);
        ticket.check()?;
        let retry_guard = matches!(source, PinSource::Cache(..))
            .then_some(retries)
            .flatten();
        // Revocation, a cancel in the popup or a dropped request cancels the
        // request on the device, which ends the wait for a touch and with
        // it the PIN copy.
        let (interrupt, finished) = DeviceInterrupt::new(routed.device.canceller());
        let worker = {
            let device = running.device.clone();
            let doing = job.doing();
            tokio::task::spawn_blocking(move || {
                let _finished = finished;
                let outcome = work_on(&mut routed, &device, work, source.pin(), retry_guard, doing);
                (routed, source, outcome)
            })
        };
        let ((routed, source, outcome), ended) = interrupt
            .run(worker, ticket, popup_cancelled(session.as_deref_mut()))
            .await?;
        drop(notification);
        if ended == Ended::Stopped {
            return Err(anyhow::Error::new(CancelledInPopup));
        }

        // Revoked meanwhile: never return the result or refill the cache.
        ticket.check()?;
        match outcome {
            Ok(answer) => {
                self.succeeded(running, session, routed, source, answer, consent)
                    .await
            }
            Err(error) => {
                self.attempt_failed(running, session.is_some(), routed, source, error)
                    .await
            }
        }
    }

    /// After the security key answered an attempt of `running` with
    /// `answer` and the retry counter after it: checks the answer, pairs
    /// with a key a typed PIN just worked on, and remembers the PIN and what
    /// the user granted.
    async fn succeeded<J: Job>(
        &self,
        running: &Running<'_, J>,
        session: Option<&mut PopupSession>,
        routed: RoutedDevice,
        source: PinSource,
        (raw, retries_after): (J::Raw, Option<u32>),
        consent: Consent,
    ) -> Result<Attempt<J::Done>> {
        let job = running.job;
        let asked = Asked {
            pin: source.pin().is_some(),
            touch: consent.touch,
        };
        let done = job
            .accept(raw, asked, &running.device)
            .with_context(|| format!("{} with {}", job.doing(), job.described()))?;
        // The key just proved it holds the credential with a PIN the user
        // typed: the moment to pair with it, once.
        let pairing = match &source {
            PinSource::User(pin, _) => {
                self.pair(Some(&running.key), running.ticket, session, routed, pin)
                    .await?
                    .1
            }
            PinSource::Cache(..) | PinSource::None => None,
        };
        let receipt = self
            .remember(running, (source, &consent), retries_after, pairing)
            .await?;
        Ok(Attempt::Done(done, Consent { receipt, ..consent }))
    }

    /// After an attempt failed with `error`: notes it, and in the popup
    /// (`in_popup`) asks again after a wrong typed PIN, or offers to try
    /// again after a touch timeout.
    async fn attempt_failed<J: Job>(
        &self,
        running: &Running<'_, J>,
        in_popup: bool,
        routed: RoutedDevice,
        source: PinSource,
        error: anyhow::Error,
    ) -> Result<Attempt<J::Done>> {
        let job = running.job;
        self.record_failure(job.described(), &running.key, &source, &error)
            .await;
        if in_popup {
            match error_kind(&error) {
                // The user just types it again.
                Some(ErrorKind::PinInvalid) if matches!(source, PinSource::User(..)) => {
                    return Ok(Attempt::WrongPin(routed));
                }
                Some(ErrorKind::TouchTimeout) => {
                    tracing::info!(key = %job.described(), "nobody touched the security key in time");
                    return Ok(Attempt::TimedOut(routed, source));
                }
                // The popup waits for the reinsertion, then asks again.
                Some(ErrorKind::PinAuthBlocked) if matches!(source, PinSource::User(..)) => {
                    // A context: found by its type, not in the chain of sources.
                    let tries_left = error.downcast_ref::<TriesLeft>().map(|tries| tries.0);
                    return Ok(Attempt::Reinsert(routed, tries_left));
                }
                _ => {}
            }
        }
        Err(error.context(format!("{} with {}", job.doing(), job.described())))
    }

    /// Whether the user sees what the touch of `running` grants beyond its
    /// request before they touch. In the popup they do: its touch screen
    /// names it, and the key isn't asked before the popup said `SHOWN`. A
    /// PIN they typed was asked for with it. With a cached PIN, the
    /// configured prompt asks them to confirm it. A notification doesn't
    /// count: it may never show.
    ///
    /// Returns `false` only where nothing can show it: no prompt at all.
    /// The request is an ordinary one then.
    ///
    /// # Errors
    ///
    /// Returns [`crate::prompt::Declined`] if the user doesn't confirm, and
    /// another error if the prompt fails or the request is revoked: the
    /// request ends, it isn't tried without the grant.
    async fn confirm_grant<J: Job>(
        &self,
        running: &Running<'_, J>,
        in_popup: bool,
        source: &PinSource,
    ) -> Result<bool> {
        let job = running.job;
        // In the popup, only what its screens say: a grant without a card
        // is no grant.
        if in_popup {
            return Ok(job.popup_shows_grant() && job.popup_grant().is_some());
        }
        // The prompt it was typed into said what the touch grants.
        if matches!(source, PinSource::User(..)) {
            return Ok(true);
        }
        let Some(prompt) = &self.prompt else {
            tracing::info!(
                key = %job.described(),
                "no prompt can show what this touch is for: it is an ordinary one"
            );
            return Ok(false);
        };
        self.confirm_in(prompt, running, &job.purpose()).await?;
        Ok(true)
    }

    /// Makes sure the user saw what `running` warns of before they touch
    /// ([`Job::warns`]): a PIN they typed was asked for with it, and the
    /// popup's touch screen says it (the key isn't asked before it is on
    /// the screen, and Esc ends the request); with a cached PIN, the
    /// configured prompt asks them to confirm it. Without a prompt the
    /// touch notification says it, the only place left.
    ///
    /// # Errors
    ///
    /// Returns an error where [`Signer::confirm_grant`] does: a no ends the
    /// request.
    async fn confirm_warning<J: Job>(
        &self,
        running: &Running<'_, J>,
        in_popup: bool,
        source: &PinSource,
    ) -> Result<()> {
        let job = running.job;
        if in_popup || matches!(source, PinSource::User(..)) {
            return Ok(());
        }
        let Some(prompt) = &self.prompt else {
            tracing::info!(
                key = %job.described(),
                "no prompt can show the warning: only the touch notification says it"
            );
            return Ok(());
        };
        self.confirm_in(prompt, running, &job.purpose()).await
    }

    /// Asks the user in `prompt` to confirm `purpose` for `running`'s key.
    ///
    /// # Errors
    ///
    /// Returns [`crate::prompt::Declined`] if they don't, and another error
    /// if the prompt fails or the request is revoked meanwhile.
    async fn confirm_in<J: Job>(
        &self,
        prompt: &PinPrompt,
        running: &Running<'_, J>,
        purpose: &str,
    ) -> Result<()> {
        let job = running.job;
        let request = ConfirmRequest {
            key: job.described(),
            purpose,
        };
        tokio::select! {
            biased;
            () = running.ticket.revoked() => bail!("the confirmation was cancelled by PIN eviction or key removal"),
            confirmed = prompt.confirm(&request) => confirmed?,
        }
        tracing::info!(key = %job.described(), %purpose, "the user confirmed");
        Ok(())
    }

    /// What the user agrees to with this attempt, right before the security
    /// key is asked: what a batch's touch grants ([`Signer::confirm_grant`]),
    /// whether there is a touch at all and what it grants
    /// ([`Signer::touchless`]). The security key blinks once the user was
    /// told what for: the touch is shown, and its notification comes back
    /// with it, to last while the key waits.
    async fn consent<J: Job>(
        &self,
        running: &Running<'_, J>,
        session: Option<&mut PopupSession>,
        source: &PinSource,
        again: bool,
    ) -> Result<(Consent, Option<Notification>)> {
        let job = running.job;
        let in_popup = session.is_some();
        if job.warns() {
            self.confirm_warning(running, in_popup, source).await?;
        }
        let batch = job.grants() && self.confirm_grant(running, in_popup, source).await?;
        let (touch, mut touchless) = self.touchless(running, in_popup, source).await?;
        // What the popup's touch screen says the touch grants: for as long
        // as the cached PIN lasts. A grant it can't say isn't given.
        let mut shown = None;
        if in_popup
            && touch
            && let Some(offers) = touchless
        {
            let lasts = self
                .state
                .lock()
                .await
                .cache
                .lasts(&running.key, Instant::now());
            shown = lasts.map(|lasts| PopupGrant {
                what: Granted::NoTouch {
                    scope: shown_scope(offers),
                },
                lasts_ms: millis(lasts),
            });
            touchless = touchless.filter(|_| shown.is_some());
        }
        // What the job's touch grants: the touch screen says it, the touch
        // agrees ([`Signer::confirm_grant`]).
        if in_popup && batch && shown.is_none() {
            shown = job.popup_grant();
        }
        let notification = if touch {
            tokio::select! {
                biased;
                () = running.ticket.revoked() => bail!("the request was cancelled by PIN eviction or key removal"),
                shown = self.show_touch(running, session, (again, shown)) => shown?,
            }
        } else {
            tracing::info!(key = %job.described(), "{} without a touch, as the user granted", job.doing());
            None
        };
        Ok((
            Consent {
                batch,
                touch,
                touchless,
                receipt: None,
            },
            notification,
        ))
    }

    /// Whether `running` asks for a touch, and what the user grants with
    /// it (see [`crate::touchless`]). None where a grant covers the request.
    /// Else a touch, which grants what the key offers if the user saw that:
    /// a PIN they typed was asked for with it, and with a cached PIN the
    /// configured prompt asks them to confirm it, or the popup's touch
    /// screen says it (`docs/pinentry.md`, design v7.2): there the touch is
    /// the agreement.
    ///
    /// # Errors
    ///
    /// Returns [`crate::prompt::Declined`] if the user doesn't confirm, and
    /// another error if the prompt fails or the request is revoked: the
    /// request ends, it isn't signed with a touch instead.
    async fn touchless<J: Job>(
        &self,
        running: &Running<'_, J>,
        in_popup: bool,
        source: &PinSource,
    ) -> Result<(bool, Option<Scope>)> {
        let job = running.job;
        if job.granted_by_batch() {
            return Ok((false, None));
        }
        let Some(Touchless { needs, offers }) = job.touchless() else {
            return Ok((true, None));
        };
        match source {
            PinSource::Cache(_, granted) if granted.covers(needs) => Ok((false, None)),
            // The prompt it was typed into said what it grants (the popup's
            // PIN screen too): decided there, not again, so what the user
            // agreed to is what happens.
            PinSource::User(_, Some(offered)) => Ok((false, Some(*offered))),
            PinSource::User(_, None) | PinSource::None => Ok((true, None)),
            PinSource::Cache(..) => {
                // Nothing to agree to for a grant that can't be kept.
                let grantable = self.state.lock().await.grantable(job);
                if !grantable {
                    return Ok((true, None));
                }
                // The popup's touch screen says what the touch grants, and
                // the key isn't asked before it is on the screen.
                if in_popup {
                    return Ok((true, Some(offers)));
                }
                let Some(prompt) = &self.prompt else {
                    return Ok((true, None));
                };
                let purpose = with_grant(&job.purpose(), offers);
                self.confirm_in(prompt, running, &purpose).await?;
                Ok((true, Some(offers)))
            }
        }
    }

    /// Tells the user to touch the key: in the popup, which has it on the
    /// screen when this returns, or with a desktop notification that lasts
    /// until the returned guard is dropped.
    async fn show_touch<J: Job>(
        &self,
        running: &Running<'_, J>,
        session: Option<&mut PopupSession>,
        (again, grant): (bool, Option<PopupGrant>),
    ) -> Result<Option<Notification>> {
        let job = running.job;
        if let Some(session) = session {
            session
                .show_visibly(Shown::Touch {
                    key: job.popup_key(),
                    request: job.popup_request(),
                    security_key: running.security_key.clone(),
                    timeout_ms: millis(TOUCH_TIMEOUT_HINT),
                    again,
                    grant,
                    warning: job.popup_warning(),
                })
                .await?;
            return Ok(None);
        }
        Ok(self.notifier.as_ref().map(|notifier| {
            notifier.show(
                "Touch your security key",
                &format!("{}: {}", job.name(), job.purpose()),
            )
        }))
    }

    /// `keys` (each with its credential), the ones on a plugged-in security
    /// key first, then those skagent can't place, then those on a security
    /// key that isn't plugged in, otherwise in their order: of two keys a
    /// server accepts, ssh then signs with the one at hand.
    pub async fn present_first<T>(&self, keys: Vec<(CredentialKey, T)>) -> Vec<T> {
        let (credentials, items): (Vec<CredentialKey>, Vec<T>) = keys.into_iter().unzip();
        if items.len() < 2 {
            return items;
        }
        let presence = self.router.presence(&credentials).await;
        present_first(items, &presence)
    }

    /// Where the security key of each of `keys` is right now, see
    /// [`crate::routing::Router::presence`].
    pub(crate) async fn presence(&self, keys: &[CredentialKey]) -> Vec<Presence> {
        self.router.presence(keys).await
    }

    /// Which of `identities` (in the order the user prefers them) is at
    /// hand, see [`Signer::any_at_hand`]. The popup closes a moment later
    /// unless the signature that follows takes it.
    ///
    /// # Errors
    ///
    /// Returns an error where [`Signer::any_at_hand`] does.
    pub async fn key_at_hand(
        &self,
        identities: &[SkIdentity],
        ticket: &SigningTicket,
    ) -> Result<usize> {
        let candidates: Vec<Candidate> = identities
            .iter()
            .map(|identity| Candidate {
                key: credential_key(identity),
                popup: self.popup_key(identity),
                label: shown_name(identity, self.label(identity)),
            })
            .collect();
        let signature = Request::Sign {
            namespace: "git".to_owned(),
            by: None,
            from: None,
        };
        let (index, _session) = self
            .any_at_hand(&candidates, ticket, None, signature)
            .await?;
        Ok(index)
    }

    /// Which of `candidates` (in the order they are preferred) is at hand,
    /// see [`crate::at_hand::choose`]. If none is, asks for any of them to
    /// be plugged in, in the popup (`follows`, the popup of a request this
    /// one goes on from, else a new one) or with a notification, and takes
    /// the first that comes. Returns its index, and the popup if it was
    /// asked in one. `request`: what it is for, which the popup says if none
    /// comes in time.
    ///
    /// # Errors
    ///
    /// Returns an error if none is plugged in within the plug-in timeout,
    /// the user cancels in the popup, or `ticket` is revoked.
    pub(crate) async fn any_at_hand(
        &self,
        candidates: &[Candidate],
        ticket: &SigningTicket,
        follows: Option<PopupSession>,
        request: Request,
    ) -> Result<(usize, Option<PopupSession>)> {
        let keys: Vec<CredentialKey> = candidates
            .iter()
            .map(|candidate| candidate.key.clone())
            .collect();
        let started = Instant::now();
        let mut session = follows;
        // Held to keep the notification open until this returns.
        let mut _notification: Option<Notification> = None;
        let mut asked = false;
        loop {
            let presence = self.presence(&keys).await;
            let connected = self.router.any_connected().await;
            if let Some(index) = crate::at_hand::choose(&presence, connected) {
                tracing::debug!(
                    index,
                    elapsed_ms = ticket.elapsed_ms(),
                    "found the key at hand"
                );
                return Ok((index, session));
            }
            if started.elapsed() >= self.router.plug_in_timeout {
                if let Some(session) = session.as_mut() {
                    show_best_effort(
                        session,
                        Shown::Failed {
                            // Any of them would have done: none is shown as
                            // the one missing.
                            key: match candidates {
                                [only] => Some(only.popup.clone()),
                                _ => None,
                            },
                            security_key: None,
                            reason: Failure::NotPluggedIn,
                            request: Some(request),
                            named: None,
                            used_up: None,
                        },
                    );
                }
                // Told as a timeout: nobody plugged one in.
                return Err(
                    anyhow::Error::new(NotPluggedIn { serial: None }).context(format!(
                        "none of the {} security keys asked for was plugged in within {} s",
                        keys.len(),
                        self.router.plug_in_timeout.as_secs()
                    )),
                );
            }
            if !asked {
                asked = true;
                tracing::info!(
                    keys = keys.len(),
                    "waiting for a security key holding one of the keys asked for"
                );
                let holders = self.holders(&keys).await;
                let names = crate::at_hand::names_of_all(&holders, Clone::clone);
                if session.is_none() {
                    let queued = Queued {
                        key: candidates.first().map(|candidate| candidate.popup.clone()),
                    };
                    session = self.popup_session(ticket, queued).await?;
                }
                if let Some(session) = session.as_mut() {
                    show_best_effort(
                        session,
                        Shown::AnyKey {
                            keys: candidates
                                .iter()
                                .map(|candidate| candidate.popup.clone())
                                .collect(),
                            security_keys: names,
                            holders,
                            request: Some(request.clone()),
                            wait: Some(Wait::of(
                                self.router.plug_in_timeout,
                                self.router
                                    .plug_in_timeout
                                    .saturating_sub(started.elapsed()),
                            )),
                        },
                    );
                } else if let Some(notifier) = &self.notifier {
                    let labels: Vec<&str> = candidates
                        .iter()
                        .map(|candidate| candidate.label.as_str())
                        .collect();
                    _notification = Some(notifier.show(
                        "Plug in a security key",
                        &format!("One holding {}", labels.join(" or ")),
                    ));
                }
            }
            tokio::select! {
                biased;
                () = ticket.revoked() => bail!("cancelled by PIN eviction or key removal while waiting for a security key"),
                () = popup_cancelled(session.as_mut()) => return Err(anyhow::Error::new(CancelledInPopup)),
                () = tokio::time::sleep(crate::routing::PLUG_IN_POLL) => {}
            }
        }
    }

    /// The plugged-in security keys, after learning their serials and
    /// pairing proofs as a request would: each one's device path, YubiKey
    /// serial and make, for the log.
    pub async fn plugged_in(&self) -> Vec<PluggedIn> {
        self.router
            .plugged_in()
            .await
            .into_iter()
            .map(|(identity, plugged)| PluggedIn {
                device: identity.path().to_owned(),
                serial: plugged.serial,
                make: plugged.make,
            })
            .collect()
    }

    /// Pairs with the security key `routed`, right after a PIN the user
    /// typed worked on it (trust on first use, see `pairing.rs`): finds
    /// skagent's pairing credential there, or creates one, which takes one
    /// more touch. `key`: the SSH key that just signed, skipped if already
    /// paired; `None` when loading. Hands the device back with the pairing.
    ///
    /// Pairing never fails the request: a key it fails on, or that the user
    /// declined it for, isn't asked again until it's replugged.
    ///
    /// # Errors
    ///
    /// Returns an error only if the device thread panicked.
    async fn pair(
        &self,
        key: Option<&CredentialKey>,
        ticket: &SigningTicket,
        session: Option<&mut PopupSession>,
        routed: RoutedDevice,
        pin: &SecretBuffer,
    ) -> Result<(RoutedDevice, Option<PairingCredential>)> {
        let paired = match key {
            Some(key) => self.router.bindings().await.pairing_of(key).is_some(),
            None => false,
        };
        if !self.pairing || paired || self.pairing_skipped(&routed.identity) {
            return Ok((routed, None));
        }
        let pin = match SecretBuffer::from_slice(pin.expose()) {
            Ok(pin) => pin,
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "not pairing: can't copy the PIN");
                return Ok((routed, None));
            }
        };
        // Looking takes only the PIN: on another machine this is all.
        let (routed, pin, found) = tokio::task::spawn_blocking(move || {
            let mut routed = routed;
            let found = routed.device.find_pairing(&pin);
            (routed, pin, found)
        })
        .await
        .context("the pairing thread failed")?;
        match found {
            Ok(Some(pairing)) => {
                let mut routed = routed;
                routed.pairing = Some(pairing.public_key);
                tracing::info!(
                    security_key = %self.device_name(&routed),
                    pairing = %crate::config::pairing_name(&pairing.public_key),
                    "found skagent's pairing on the security key"
                );
                return Ok((routed, Some(pairing)));
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(
                    security_key = %self.device_name(&routed),
                    error = %format!("{error:#}"),
                    "can't look for skagent's pairing; not pairing with this security key"
                );
                self.skip_pairing(&routed.identity);
                return Ok((routed, None));
            }
        }
        self.create_pairing(ticket, session, routed, pin).await
    }

    /// Creates skagent's pairing credential on the security key `routed`,
    /// which takes a touch: the second half of [`Signer::pair`].
    async fn create_pairing(
        &self,
        ticket: &SigningTicket,
        mut session: Option<&mut PopupSession>,
        mut routed: RoutedDevice,
        pin: SecretBuffer,
    ) -> Result<(RoutedDevice, Option<PairingCredential>)> {
        tracing::info!(
            security_key = %self.device_name(&routed),
            "touch the security key once more to pair skagent with it"
        );
        // Like any touch: asked for once the popup says why.
        let (security_key, name) = (self.security_key(&routed), self.device_name(&routed));
        let shown = tokio::select! {
            biased;
            () = ticket.revoked() => return Ok((routed, None)),
            shown = self.show_pair(session.as_deref_mut(), security_key, &name) => shown,
        };
        let notification = match shown {
            Ok(notification) => notification,
            Err(error) if cancelled_in_popup(&error) => {
                tracing::info!("pairing declined in the popup");
                self.skip_pairing(&routed.identity);
                return Ok((routed, None));
            }
            // Not the security key's fault: asked again next time.
            Err(error) => {
                tracing::warn!(
                    security_key = %self.device_name(&routed),
                    error = %format!("{error:#}"),
                    "not pairing: the popup doesn't show the request"
                );
                return Ok((routed, None));
            }
        };
        let (interrupt, finished) = DeviceInterrupt::new(routed.device.canceller());
        let worker = tokio::task::spawn_blocking(move || {
            let _finished = finished;
            let created = routed.device.create_pairing(&pin);
            (routed, created)
        });
        let ((back, created), ended) = interrupt
            .run(worker, ticket, popup_cancelled(session))
            .await?;
        routed = back;
        drop(notification);
        match (created, ended) {
            (Ok(pairing), Ended::Finished) => {
                routed.pairing = Some(pairing.public_key);
                tracing::info!(
                    security_key = %self.device_name(&routed),
                    pairing = %crate::config::pairing_name(&pairing.public_key),
                    "paired with the security key"
                );
                Ok((routed, Some(pairing)))
            }
            // The request's own checks refuse it next.
            (_, Ended::Revoked) => Ok((routed, None)),
            (_, Ended::Stopped) => {
                tracing::info!("pairing declined in the popup");
                self.skip_pairing(&routed.identity);
                Ok((routed, None))
            }
            (Err(error), Ended::Finished) => {
                tracing::warn!(
                    security_key = %self.device_name(&routed),
                    error = %format!("{error:#}"),
                    "pairing with the security key failed"
                );
                self.skip_pairing(&routed.identity);
                Ok((routed, None))
            }
        }
    }

    fn pairing_skipped(&self, device: &DeviceIdentity) -> bool {
        self.pairing_skipped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(device)
    }

    fn skip_pairing(&self, device: &DeviceIdentity) {
        let mut skipped = self
            .pairing_skipped
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Only plug-ins still connected matter; keeps the set small.
        skipped.retain(|skipped| skipped.ensure_present().is_ok());
        skipped.insert(device.clone());
    }

    /// Asks for the pairing touch of the security key `name`: in the
    /// popup, which has it on the screen when this returns, else in a
    /// notification.
    async fn show_pair(
        &self,
        session: Option<&mut PopupSession>,
        security_key: Option<SecurityKey>,
        name: &str,
    ) -> Result<Option<Notification>> {
        if let Some(session) = session {
            session
                .show_visibly(Shown::Pair {
                    security_key,
                    timeout_ms: u64::try_from(TOUCH_TIMEOUT_HINT.as_millis()).unwrap_or(u64::MAX),
                })
                .await?;
            return Ok(None);
        }
        Ok(self.notifier.as_ref().map(|notifier| {
            notifier.show(
                "Touch your security key once more",
                &format!("To pair {name} with skagent. Only this once."),
            )
        }))
    }

    /// The PIN to use: cached if allowed, otherwise asked for, in the popup
    /// if there is one.
    async fn pin_for<J: Job>(
        &self,
        job: &J,
        device: &DeviceIdentity,
        retries: u32,
        popup: Option<PopupPin<'_>>,
    ) -> Result<PinSource> {
        let key = job.credential();
        let (lookup, last_failure, offers) = {
            let mut state = self.state.lock().await;
            if retries == 0 {
                state.cache.evict(key);
                return Err(anyhow::Error::new(TriesLeft(0)).context(format!(
                    "the PIN of the security key at {} is blocked; only a FIDO reset (which wipes the key) helps",
                    device.path()
                )));
            }
            let now = Instant::now();
            let lookup = state.cache.lookup(key, device, retries, now)?;
            // What is granted on that PIN, read with it.
            let lookup = match lookup {
                Lookup::Hit(pin) => Ok((pin, state.cache.granted(key, now))),
                Lookup::Miss(miss) => Err(miss),
            };
            // A grant offered with a typed PIN: only one that can be kept,
            // and for as long as a PIN typed now would be.
            let offers = job
                .touchless()
                .map(|touchless| touchless.offers)
                .filter(|_| state.grantable(job))
                .map(|offers| (offers, state.cache.effective(key, job.policy()).lifetime));
            (lookup, state.last_failure.get(key).cloned(), offers)
        };
        let (offers, lasts) = (
            offers.map(|(offers, _)| offers),
            offers.map(|(_, lasts)| lasts),
        );
        let miss = match lookup {
            Ok((pin, granted)) => {
                tracing::debug!(key = %job.described(), "using the cached PIN");
                return Ok(PinSource::Cache(pin, granted));
            }
            Err(miss) => miss,
        };
        if miss != Miss::NotCached {
            tracing::info!(key = %job.described(), reason = %miss, "asking for the PIN again");
        }

        if let Some(PopupPin {
            session,
            security_key,
            mistake,
        }) = popup
        {
            // The PIN field says what typing it grants, and the popup takes
            // no PIN before that is on the screen: a grant to sign without
            // a touch, or what the job's touch grants (an unlock, a batch).
            let grant = offers
                .zip(lasts)
                .map(|(offers, lasts)| PopupGrant {
                    what: Granted::NoTouch {
                        scope: shown_scope(offers),
                    },
                    lasts_ms: millis(lasts),
                })
                .or_else(|| job.popup_grant().filter(|_| job.grants()));
            let pin = session
                .ask_pin(Shown::Pin {
                    key: job.popup_key(),
                    request: job.popup_request(),
                    security_key,
                    mistake,
                    grant,
                    warning: job.popup_warning(),
                })
                .await?;
            return Ok(PinSource::User(pin, offers));
        }
        let prompt = self.prompt.as_ref().ok_or_else(|| {
            anyhow!(
                "{} needs a PIN, but no PIN prompt is configured (--pinentry, --askpass or --popup)",
                job.described()
            )
        })?;
        // What typing the PIN grants, it has to say.
        let purpose = match offers {
            Some(offers) => with_grant(&job.purpose(), offers),
            None => job.purpose(),
        };
        let pin = prompt
            .ask(&PinRequest {
                key: job.described(),
                retries: Some(retries),
                error: last_failure.as_deref(),
                // Nor where a batch's grant covers it.
                then_touch: offers.is_none() && !job.granted_by_batch(),
                purpose: Some(&purpose),
            })
            .await?;
        Ok(PinSource::User(pin, offers))
    }

    /// After a successful signature: cache a typed PIN, or note the use of a
    /// cached one. Only if the device node is still the one the PIN went to.
    async fn remember<J: Job>(
        &self,
        running: &Running<'_, J>,
        (source, consent): (PinSource, &Consent),
        retries_after: Option<u32>,
        pairing: Option<PairingCredential>,
    ) -> Result<Option<PopupGrant>> {
        let (key, device) = (&running.key, &running.device);
        let (job, policy, grant) = (running.job, running.job.policy(), consent.touchless);
        let mut state = self.state.lock().await;
        let mut bindings = self.router.bindings().await;
        // No awaits from here on: a cancelled caller can't stop halfway.
        running.ticket.check()?;
        state.last_failure.remove(key);
        let still_same_device = still_plugged_in(device);
        if still_same_device {
            bindings.bind(key, device.clone(), running.serial, pairing);
        }
        if state.caching != Caching::Available {
            return Ok(None);
        }
        match source {
            PinSource::None => {}
            PinSource::Cache(..) if still_same_device => state.cache.mark_used(key, Instant::now()),
            PinSource::User(pin, _) if still_same_device => {
                if let Some(retries) = retries_after {
                    state.cache.store(
                        key.clone(),
                        pin,
                        device.clone(),
                        retries,
                        Instant::now(),
                        policy,
                    );
                } else {
                    tracing::warn!(
                        "not caching the PIN: the retry counter couldn't be read after signing"
                    );
                }
            }
            PinSource::Cache(..) | PinSource::User(..) => {
                state.cache.evict(key);
                tracing::warn!(
                    device = device.path(),
                    "the security key changed during the signature, not caching its PIN"
                );
            }
        }
        let now = Instant::now();
        // On the PIN just cached or used: it ends with it.
        let granting = match grant {
            Some(scope) if still_same_device => state.cache.grant(key, device, scope, now),
            _ => Granting::Refused,
        };
        // What went without a touch for what the PIN's grant covers, the
        // first one a typed PIN granted included.
        if let Some(Touchless { needs, .. }) = job.touchless()
            && !consent.touch
            && !job.granted_by_batch()
        {
            state.cache.signed_touchless(key, needs.kind());
        }
        if !granting.granted() {
            return Ok(None);
        }
        let granted = state.cache.granted(key, now);
        tracing::info!(
            key = %job.described(),
            %granted,
            "the key signs this without a touch until its PIN is forgotten"
        );
        if let Granting::Started(progress) = granting {
            self.grant_started(key.clone(), job.name(), progress);
        }
        Ok(state.cache.lasts(key, now).map(|lasts| PopupGrant {
            what: Granted::NoTouch {
                scope: shown_scope(granted),
            },
            lasts_ms: millis(lasts),
        }))
    }

    async fn record_failure(
        &self,
        described: &str,
        key: &CredentialKey,
        source: &PinSource,
        error: &anyhow::Error,
    ) {
        let Some(kind) = error_kind(error) else {
            return;
        };
        let mut state = self.state.lock().await;
        if kind.invalidates_pin() {
            state.cache.evict(key);
        }
        let note = match kind {
            ErrorKind::PinInvalid => "The previous PIN was wrong",
            ErrorKind::PinAuthBlocked => "Too many wrong PINs: unplug the key and plug it back in",
            ErrorKind::PinPolicyViolation => {
                "The key wants a new PIN first: change it with `ykman fido access change-pin`"
            }
            _ => return,
        };
        if matches!(source, PinSource::Cache(..)) {
            // The retry guard should make this impossible, unless the PIN was
            // changed elsewhere without a failed attempt in between.
            tracing::warn!(key = %described, "the device rejected the cached PIN, dropped it");
        }
        state.last_failure.insert(key.clone(), note.to_owned());
    }
}

/// Logs what the first signature of `member` with the key `described` did
/// for its batch: started it for the key (`kept`), or why not.
fn log_started(described: &str, member: &Member, kept: bool, granted: bool) {
    if kept {
        tracing::info!(
            key = %described,
            batch = %member.id,
            command = %member.command,
            seconds = member.remaining.as_secs(),
            "the batch started for the key: its command's further signatures need no touch"
        );
    } else if granted {
        tracing::info!(
            key = %described,
            batch = %member.id,
            "the batch is over, or nothing can be kept right now: further signatures take a touch \
             each"
        );
    } else {
        tracing::info!(
            key = %described,
            batch = %member.id,
            "nothing showed that this touch starts the batch: further signatures take a touch each"
        );
    }
}

/// Whether `device` is still the plug-in it was.
fn still_plugged_in(device: &DeviceIdentity) -> bool {
    DeviceIdentity::of(device.path()).is_ok_and(|current| current == *device)
}

/// About how long a YubiKey waits for a touch, for the popup's countdown.
/// A YubiKey 5.8 gave up 28.6 s after the request went to it
/// (`docs/pinentry.md`).
const TOUCH_TIMEOUT_HINT: Duration = Duration::from_secs(28);

/// A security key that wanted reinserting after three wrong PINs in a row
/// wasn't unplugged and plugged back in while the popup waited for it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NotReplugged;

impl fmt::Display for NotReplugged {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "the security key wasn't unplugged and plugged back in in time after three wrong \
             PINs in a row",
        )
    }
}

impl std::error::Error for NotReplugged {}

/// PIN tries the security key has left, attached to PIN errors.
#[derive(Debug, Clone, Copy)]
struct TriesLeft(u32);

impl fmt::Display for TriesLeft {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} PIN tries left", self.0)
    }
}

impl std::error::Error for TriesLeft {}

/// One request, as it goes through its attempts.
struct Running<'a, J: Job> {
    job: &'a J,
    ticket: &'a SigningTicket,
    key: CredentialKey,
    /// The routed device's plug-in.
    device: DeviceIdentity,
    /// Its YubiKey serial, if it reports one.
    serial: Option<u32>,
    security_key: Option<SecurityKey>,
}

/// What the user agreed to in an attempt, see [`Signer::consent`].
#[derive(Debug, Clone)]
struct Consent {
    /// The touch starts what the job offers beyond itself (a batch).
    batch: bool,
    /// The security key is asked for a touch.
    touch: bool,
    /// What the touch, or the typed PIN, grants to sign without one.
    touchless: Option<Scope>,
    /// What was granted and is now in place, for the popup's last screen.
    receipt: Option<PopupGrant>,
}

/// How an attempt ended, short of an error.
enum Attempt<T> {
    /// The result, and what the user agreed to for it: whether there was a
    /// touch, and what it grants beyond the request.
    Done(T, Consent),
    /// The user typed a wrong PIN in the popup: ask again on this device.
    WrongPin(RoutedDevice),
    /// Nobody touched the key in time: the popup offers to try again with
    /// the same PIN.
    TimedOut(RoutedDevice, PinSource),
    /// Three wrong PINs in a row, typed in the popup: the key takes none
    /// until it was unplugged and plugged back in, which the popup waits
    /// for. Its tries left, if known.
    Reinsert(RoutedDevice, Option<u32>),
}

/// What an attempt starts with.
struct Round {
    /// The device was just selected by touch: this is the second touch.
    again: bool,
    /// The previous attempt's PIN was wrong.
    wrong_pin: bool,
    /// The PIN from the previous attempt, which timed out after accepting it.
    kept: Option<PinSource>,
    /// The key was just unplugged and plugged back in after three wrong
    /// PINs in a row: no PIN was wrong just now.
    replugged: bool,
}

/// Reads the routed device's PIN retry counter if `needs_pin`, in the
/// device thread.
async fn read_retries(
    mut routed: RoutedDevice,
    needs_pin: bool,
) -> Result<(RoutedDevice, Option<u32>)> {
    tokio::task::spawn_blocking(move || {
        let retries = if needs_pin {
            Some(routed.device.pin_retries()?)
        } else {
            None
        };
        Ok::<_, anyhow::Error>((routed, retries))
    })
    .await
    .context("reading the routed security key's PIN retry counter")?
}

/// Checks a PIN the user just typed on the routed device, where that works
/// without a touch. Only PIN errors fail the check: otherwise the assertion
/// checks the PIN anyway. The device and the PIN source come back either way.
async fn check_typed_pin(
    mut routed: RoutedDevice,
    source: PinSource,
) -> Result<(RoutedDevice, PinSource, Result<()>)> {
    tokio::task::spawn_blocking(move || {
        let checked = match &source {
            PinSource::User(pin, _) => check_pin_on(&mut routed, pin),
            PinSource::None | PinSource::Cache(..) => Ok(()),
        };
        (routed, source, checked)
    })
    .await
    .context("checking the PIN in the device thread")
}

fn check_pin_on(routed: &mut RoutedDevice, pin: &SecretBuffer) -> Result<()> {
    let path = routed.identity.path();
    routed
        .identity
        .ensure_present()
        .context("before checking the PIN")?;
    match with_tries_left(&mut routed.device, |device| device.check_pin(pin)) {
        Ok(_) => Ok(()),
        Err(error) if error_kind(&error).is_some_and(ErrorKind::invalidates_pin) => {
            if error_kind(&error) == Some(ErrorKind::PinInvalid) {
                tracing::warn!(device = path, "wrong PIN");
            }
            Err(error)
        }
        Err(error) => {
            tracing::debug!(
                device = path,
                error = %format!("{error:#}"),
                "can't check the PIN before the touch, the assertion will"
            );
            Ok(())
        }
    }
}

/// What listing a security key's credentials yields: the resident SSH
/// credentials, the age credentials and the credentials SSH keys are
/// derived from with their public keys, and the retry counter after listing
/// them.
type Listing = Result<(
    Vec<ResidentCredential>,
    Vec<(AgeCredential, [u8; skagent_fido::AGE_PUBLIC_KEY_BYTES])>,
    Vec<(
        skagent_fido::SshCredential,
        [u8; skagent_fido::AGE_PUBLIC_KEY_BYTES],
    )>,
    u32,
)>;

/// Lists the resident SSH credentials and the age credentials of the routed
/// device with `pin`, in the device thread. The device and the PIN come back
/// either way.
async fn list_resident(
    mut routed: RoutedDevice,
    pin: SecretBuffer,
    ticket: SigningTicket,
) -> Result<(RoutedDevice, SecretBuffer, Listing)> {
    tokio::task::spawn_blocking(move || {
        let outcome = (|| {
            ticket.check()?;
            routed
                .identity
                .ensure_present()
                .context("during the loading prompt")?;
            let credentials =
                with_tries_left(&mut routed.device, |device| device.resident_ssh_keys(&pin))?;
            let age = with_tries_left(&mut routed.device, |device| device.age_credentials(&pin))?;
            let ssh = with_tries_left(&mut routed.device, |device| device.ssh_credentials(&pin))?;
            let retries = routed.device.pin_retries()?;
            Ok((credentials, age, ssh, retries))
        })();
        (routed, pin, outcome)
    })
    .await
    .context("enumerating resident credentials in the device thread")
}

/// Asks for the PIN in the popup.
struct PopupPin<'a> {
    session: &'a mut PopupSession,
    security_key: Option<SecurityKey>,
    mistake: Option<Mistake>,
}

/// Completes when the user cancels in the popup; never without one.
async fn popup_cancelled(session: Option<&mut PopupSession>) {
    match session {
        Some(session) => session.cancelled().await,
        None => std::future::pending().await,
    }
}

/// Shows the selection in the popup once the router starts one, which
/// waits until it is on the screen.
fn select_in_popup(
    session: &PopupSession,
    key: Option<(Key, Request)>,
    config: Arc<Config>,
) -> Result<OnSelect> {
    let shower = session.shower()?;
    let timeout_ms = u64::try_from(SELECTION_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    Ok(Box::new(move |plugged: Vec<Plugged>| {
        let security_keys = plugged
            .into_iter()
            .map(|plugged| {
                // A YubiKey's make is its model.
                let (model, make) = match plugged.serial {
                    Some(_) => (plugged.make, None),
                    None => (None, plugged.make),
                };
                config.security_key(Seen {
                    serial: plugged.serial,
                    pairing: plugged.pairing,
                    model,
                    make,
                })
            })
            .collect::<Vec<_>>();
        let (key, request) = key.map_or((None, None), |(key, request)| (Some(key), Some(request)));
        Box::pin(async move {
            shower
                .show_visibly(Shown::Select {
                    key,
                    devices: security_keys.len(),
                    timeout_ms,
                    security_keys,
                    request,
                })
                .await
                .map(|_seq| ())
        })
    }))
}

/// Shows which security key to plug in, in the popup. `key`: the SSH key,
/// unless loading.
/// `models`: the YubiKey models known by serial.
fn wait_in_popup(
    session: &PopupSession,
    key: Option<(Key, Request)>,
    wanted: Option<SecurityKey>,
    (config, models): (Arc<Config>, HashMap<u32, String>),
    timeout: Duration,
) -> Result<OnWait> {
    let shower = session.shower()?;
    Ok(Box::new(move |missing, left| {
        let wait = Some(Wait::of(timeout, left));
        let name = |serial: u32| config.yubikey(serial, models.get(&serial).cloned());
        // What is waited for is the key's binding: `wanted`.
        let waited_for = wanted.clone().or_else(|| missing.serial().map(name));
        let request = key.as_ref().map(|(_, request)| request.clone());
        let state = match (missing, key.as_ref().map(|(key, _)| key.clone())) {
            (Missing::Elsewhere { other, .. }, Some(key)) => Shown::WrongKey {
                key,
                security_key: waited_for,
                other: other.map(name),
                request,
                wait,
            },
            (_, key) => Shown::NoKey {
                key,
                security_key: waited_for,
                request,
                wait,
            },
        };
        if let Err(error) = shower.show(state) {
            tracing::debug!(error = %format!("{error:#}"), "showing the wait in the popup failed");
        }
    }))
}

/// Shows in the popup that a login waits for any of the security keys
/// `holders` (in that order, its own first) of `keys`: once, since they
/// don't change while it waits.
fn wait_any_in_popup(
    session: &PopupSession,
    (keys, holders): (Vec<Key>, Vec<Option<SecurityKey>>),
    request: Request,
    timeout: Duration,
) -> Result<OnWait> {
    let shower = session.shower()?;
    let mut shown = false;
    Ok(Box::new(move |_missing, left| {
        if std::mem::replace(&mut shown, true) {
            return;
        }
        let state = Shown::AnyKey {
            keys: keys.clone(),
            security_keys: crate::at_hand::names_of_all(&holders, Clone::clone),
            holders: holders.clone(),
            request: Some(request.clone()),
            wait: Some(Wait::of(timeout, left)),
        };
        if let Err(error) = shower.show(state) {
            tracing::debug!(error = %format!("{error:#}"), "showing the wait in the popup failed");
        }
    }))
}

/// Shows that a login waits for a security key holding any of the keys
/// `labels`, in a desktop notification that closes once it stops waiting.
fn wait_any_notified(notifier: Arc<Notifier>, labels: Vec<String>) -> OnWait {
    let mut shown: Option<Notification> = None;
    Box::new(move |_missing, _left| {
        if shown.is_none() {
            shown = Some(notifier.show(
                "Plug in a security key",
                &format!("One holding {}", labels.join(" or ")),
            ));
        }
    })
}

/// Whether `one` and `other` name the same security key.
fn same_security_key(one: &SecurityKey, other: &SecurityKey) -> bool {
    one.name == other.name && one.serial == other.serial
}

/// Shows which security key to plug in, in a desktop notification that
/// closes once the request stops waiting. `label`: the SSH key's, unless
/// loading.
fn wait_notified(
    notifier: Arc<Notifier>,
    waiting: WaitingFor,
    wanted: Option<String>,
    config: Arc<Config>,
) -> OnWait {
    let mut shown: Option<Notification> = None;
    Box::new(move |missing, _left| {
        let summary = wanted
            .clone()
            .or_else(|| missing.serial().map(|serial| config.yubikey_name(serial)))
            .map_or_else(
                || "Plug in your security key".to_owned(),
                |name| format!("Plug in {name}"),
            );
        let body = match (missing, &waiting) {
            (Missing::Elsewhere { other, .. }, WaitingFor::Key { label, .. }) => format!(
                "{} doesn't hold {label}.",
                other.map_or_else(
                    || "The security key plugged in".to_owned(),
                    |other| config.yubikey_name(other)
                )
            ),
            (Missing::Nothing { serial: Some(_) }, WaitingFor::Key { label, .. }) => {
                format!("It holds {label}.")
            }
            (_, WaitingFor::Key { label, .. }) => format!("The one holding {label}."),
            (_, WaitingFor::Load) => "To load its SSH keys into skagent.".to_owned(),
            (_, WaitingFor::Create { what, .. }) => format!("The one {what}."),
        };
        // Replacing the guard closes the previous notification.
        drop(shown.replace(notifier.show(&summary, &body)));
    })
}

/// Completes once the security key `identity` is unplugged, with why:
/// looked at every [`crate::routing::PLUG_IN_POLL`]. Cancel-safe.
async fn unplugged(identity: &DeviceIdentity) -> anyhow::Error {
    loop {
        tokio::time::sleep(crate::routing::PLUG_IN_POLL).await;
        if let Err(gone) = identity.ensure_present() {
            return gone;
        }
    }
}

/// Shows a final state; the request's outcome doesn't depend on it.
fn show_best_effort(session: &mut PopupSession, state: Shown) {
    if let Err(error) = session.show(state) {
        tracing::debug!(error = %format!("{error:#}"), "showing the result in the popup failed");
    }
}

/// What the popup shows after a request failed with `error`: nothing if it
/// was revoked or cancelled in the popup (it closes or moves on).
fn final_state(
    error: &anyhow::Error,
    ticket: &SigningTicket,
    key: Option<Key>,
    security_key: Option<SecurityKey>,
    request: Option<Request>,
) -> Option<Shown> {
    if ticket.check().is_err() || cancelled_in_popup(error) || said_already(error) {
        return None;
    }
    // A context (`with_tries_left`), or the error itself: found by its
    // type, not in the chain of sources.
    let tries_left = error.downcast_ref::<TriesLeft>().map(|tries| tries.0);
    Some(match (error_kind(error), tries_left) {
        (Some(ErrorKind::PinBlocked), _) | (_, Some(0)) => Shown::Locked {
            key,
            security_key,
            request,
        },
        (Some(ErrorKind::PinAuthBlocked), tries_left) => Shown::Replug {
            key,
            security_key,
            tries_left,
            request,
            step: ReplugStep::Unplug,
            wait: None,
        },
        (Some(ErrorKind::PinPolicyViolation), _) => Shown::NewPin {
            key,
            security_key,
            request,
        },
        (Some(ErrorKind::TouchTimeout), _) => Shown::Timeout {
            key,
            security_key,
            request,
        },
        (kind, _) => Shown::Failed {
            key,
            security_key,
            reason: failure(error, kind),
            request,
            // The security key the user agreed to, where another came.
            named: error
                .chain()
                .find_map(|cause| cause.downcast_ref::<self::ssh::OtherThanNamed>())
                .map(|other| SecurityKey::named(other.named.clone())),
            // The batch whose number was reached.
            used_up: error
                .chain()
                .find_map(|cause| cause.downcast_ref::<self::batch::Spent>())
                .map(self::batch::Spent::shown),
        },
    })
}

/// Whether `error` ended a request the popup has nothing to say about: a
/// wait that ran out a moment ago said so for it, and a login that gave way
/// goes on in the next request.
fn said_already(error: &anyhow::Error) -> bool {
    // A context: found by its type, not in the chain of sources.
    error
        .downcast_ref::<crate::bindings::RanOutAMomentAgo>()
        .is_some()
        || error.downcast_ref::<crate::bindings::GaveWay>().is_some()
}

/// Why a request failed, as far as the popup can tell the user.
fn failure(error: &anyhow::Error, kind: Option<ErrorKind>) -> Failure {
    if error
        .chain()
        .any(<dyn std::error::Error>::is::<NotReplugged>)
    {
        return Failure::NotReplugged;
    }
    let gone = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<DeviceGone>());
    if gone.is_some() {
        return Failure::Unplugged;
    }
    let missing = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<NotPluggedIn>());
    if missing.is_some() {
        return Failure::NotPluggedIn;
    }
    let claimed = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<SerialClaimedTwice>());
    if claimed.is_some() {
        return Failure::Duplicate;
    }
    let unrecognized = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<Unrecognized>());
    if unrecognized.is_some() {
        return Failure::Unrecognized;
    }
    if error
        .chain()
        .any(<dyn std::error::Error>::is::<crate::popup::NoRoom>)
    {
        return Failure::NoRoom;
    }
    if let Some(failure) = to_act_on(error) {
        return failure;
    }
    match kind {
        Some(ErrorKind::Transport) => Failure::Unplugged,
        Some(ErrorKind::NoCredentials) => Failure::NotOnKey,
        Some(ErrorKind::PinNotSet) => Failure::NoPin,
        _ => Failure::Other,
    }
}

/// Why a request failed where the user has to do something about it:
/// the popup says what (design v7.2), and the failure stays until closed.
fn to_act_on(error: &anyhow::Error) -> Option<Failure> {
    let any = |is: fn(&(dyn std::error::Error + 'static)) -> bool| error.chain().any(is);
    // A context of a per-host key's mismatch is found by its type.
    if error
        .downcast_ref::<self::ssh::MachineKeyChanged>()
        .is_some()
    {
        return Some(Failure::TpmOtherKey);
    }
    // A key made with Secure Boot on and used without it is one in another
    // state.
    if any(<dyn std::error::Error>::is::<skagent_tpm::BootStateChanged>)
        || any(<dyn std::error::Error>::is::<skagent_tpm::NoSecureBoot>)
    {
        return Some(Failure::BootStateChanged);
    }
    if error.downcast_ref::<TpmUnavailable>().is_some() {
        return Some(Failure::TpmUnavailable);
    }
    if any(<dyn std::error::Error>::is::<self::ssh::OtherThanNamed>) {
        return Some(Failure::OtherSecurityKey);
    }
    if any(<dyn std::error::Error>::is::<self::ssh::NoCredentialOn>) {
        return Some(Failure::NoCredential);
    }
    if any(<dyn std::error::Error>::is::<self::batch::Spent>) {
        return Some(Failure::BatchUsedUp);
    }
    let changed = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<AnswerMismatch>());
    (changed == Some(&AnswerMismatch::Signature)).then_some(Failure::AnswerChanged)
}

/// This machine's TPM, which a per-host key is derived with, couldn't be
/// asked: nothing was asked of the user or the security key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TpmUnavailable;

impl fmt::Display for TpmUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "a per-host key: this machine's TPM couldn't be asked, so nothing was asked of the \
             security key",
        )
    }
}

/// A host as the popup shows it.
#[must_use]
pub fn popup_host(destination: &Destination) -> Host {
    match destination {
        Destination::Named(name) => Host::Named {
            name: name.clone(),
            others: 0,
        },
        Destination::Known { name, others } => Host::Named {
            name: name.clone(),
            others: u32::try_from(*others).unwrap_or(u32::MAX),
        },
        Destination::HostKey(fingerprint) => Host::HostKey {
            fingerprint: fingerprint.clone(),
        },
        Destination::Unverified => Host::Unverified,
    }
}

/// Where a forwarded request comes from, as the popup shows it.
#[must_use]
pub fn popup_remote(remote: &Remote) -> Forwarded {
    Forwarded {
        host: popup_host(&remote.host),
        via: remote.via.as_ref().map(popup_host),
        further: remote.further.iter().map(popup_host).collect(),
    }
}

/// Checks the flags of a signature's statement against what was asked of
/// the security key: a touch (`touch`) has to show as user presence, the
/// PIN (`pin`) as user verification. What wasn't asked may show or not: a
/// key made with `no-touch-required` may still say it saw a touch.
///
/// # Errors
///
/// Returns an error naming the flag that is missing: the signature isn't
/// used.
pub fn check_statement_flags(touch: bool, pin: bool, statement: &Statement) -> Result<()> {
    ensure!(
        !touch || statement.user_present(),
        "the assertion lacks user presence"
    );
    ensure!(
        !pin || statement.user_verified(),
        "the assertion lacks user verification"
    );
    Ok(())
}

/// What a signature is for, as the popup shows it: `purpose`, and who
/// asks for it.
#[must_use]
pub fn popup_request(purpose: &Purpose, caller: Option<&Caller>) -> Request {
    let host = popup_host;
    match purpose {
        Purpose::Login {
            user,
            destination,
            forwarded_to,
            further,
        } => Request::Login {
            user: user.clone(),
            host: host(destination),
            via: forwarded_to.as_ref().map(host),
            further: further.iter().map(host).collect(),
            by: caller.cloned(),
        },
        Purpose::SignData { namespace, from } => Request::Sign {
            namespace: namespace.clone(),
            by: caller.cloned(),
            from: from.as_ref().map(popup_remote),
        },
        Purpose::Unknown { from } => Request::Unknown {
            from: from.as_ref().map(popup_remote),
        },
    }
}

/// Runs `operation` on `device`; if it fails because of the PIN, the error
/// says how many tries are left (reading the counter is free).
fn with_tries_left<T>(
    device: &mut skagent_fido::Device,
    operation: impl FnOnce(&mut skagent_fido::Device) -> Result<T>,
) -> Result<T> {
    operation(device).map_err(|error| {
        if error_kind(&error).is_some_and(ErrorKind::invalidates_pin)
            && let Ok(retries) = device.pin_retries()
        {
            return error.context(TriesLeft(retries));
        }
        error
    })
}

pub(crate) fn credential_key(identity: &SkIdentity) -> CredentialKey {
    CredentialKey::new(identity.application(), identity.key_handle())
}

/// The key as the user knows it, for prompts, notifications and logs: its
/// configured `label`, else its comment, and the fingerprint. A forwarded
/// agent may have added the key, so the text is made safe to show
/// ([`display::shown`]).
#[must_use]
pub fn describe(identity: &SkIdentity, label: Option<&str>) -> String {
    format!(
        "{} ({})",
        shown_name(identity, label),
        identity.fingerprint()
    )
}

/// The configured `label` of `identity`, else its comment, safe to show.
fn shown_name(identity: &SkIdentity, label: Option<&str>) -> String {
    display::shown(label.unwrap_or(identity.comment()), MAX_COMMENT_CHARS)
}

struct OwnedAssertRequest {
    rp_id: String,
    client_data_hash: [u8; 32],
    key_handle: Vec<u8>,
    user_presence: bool,
}

/// Runs `work` on the device at `path`. With a PIN, also returns the retry
/// counter right after, for the cache. `doing`: what the work is, for errors.
fn work_on<T>(
    routed: &mut RoutedDevice,
    expected: &DeviceIdentity,
    work: Work<T>,
    pin: Option<&SecretBuffer>,
    retry_guard: Option<u32>,
    doing: &'static str,
) -> Result<(T, Option<u32>)> {
    let path = expected.path();
    let device = &mut routed.device;
    expected
        .ensure_present()
        .with_context(|| format!("before {doing}"))?;
    if let Some(expected_retries) = retry_guard {
        ensure!(
            device.pin_retries()? == expected_retries,
            "PIN retry counter changed before {doing} at {path}"
        );
    }
    match work(device, pin) {
        Ok(raw) => {
            let retries = pin.and_then(|_| match device.pin_retries() {
                Ok(retries) => Some(retries),
                Err(error) => {
                    tracing::warn!(device = path, error = %format!("{error:#}"), "reading the retry counter after {doing} failed");
                    None
                }
            });
            Ok((raw, retries))
        }
        Err(error) => {
            if error_kind(&error).is_some_and(ErrorKind::invalidates_pin) {
                // Reading the counter is free; it tells the user how close
                // they are to a lockout.
                match device.pin_retries() {
                    Ok(retries) => {
                        if error_kind(&error) == Some(ErrorKind::PinInvalid) {
                            tracing::warn!(device = path, retries, "wrong PIN");
                        }
                        return Err(error.context(TriesLeft(retries)));
                    }
                    Err(retries_error) => tracing::warn!(
                        device = path,
                        error = %format!("{retries_error:#}"),
                        "the PIN was refused, and the retry counter can't be read"
                    ),
                }
            }
            Err(error)
        }
    }
}

/// [`ssh_signature`] of `statement`, checked like a server would check it:
/// against `identity`'s public key and application, over `data`.
///
/// # Errors
///
/// Returns an error if the signature is malformed or doesn't verify.
pub fn verified_signature(
    identity: &SkIdentity,
    data: &[u8],
    statement: &Statement,
) -> Result<Signature> {
    let signature = ssh_signature(statement)?;
    identity
        .key_data()
        .verify(data, &signature)
        .map_err(|_invalid| {
            anyhow!(
                "the security key's signature doesn't verify with the public key of {}; \
                 the key handle belongs to another key",
                identity.fingerprint()
            )
        })?;
    Ok(signature)
}

/// The `sk-ssh-ed25519@openssh.com` signature: Ed25519 signature, then the
/// authenticator flags and the signature counter, which the server needs to
/// rebuild the signed authenticator data.
///
/// # Errors
///
/// Returns an error if the signature isn't 64 bytes.
pub fn ssh_signature(statement: &Statement) -> Result<Signature> {
    if statement.signature.len() != ED25519_SIGNATURE_BYTES {
        bail!(
            "the security key returned a {}-byte signature, Ed25519 has {ED25519_SIGNATURE_BYTES}",
            statement.signature.len()
        );
    }
    let mut bytes = statement.signature.clone();
    bytes.push(statement.flags);
    bytes.extend_from_slice(&statement.counter.to_be_bytes());
    Signature::new(Algorithm::SkEd25519, bytes).context("encoding the sk-ssh-ed25519 signature")
}
