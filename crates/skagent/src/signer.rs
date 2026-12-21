//! Asking a security key, with the PIN cache: the signer and its state,
//! and the way of every request to the security key's answer.
//!
//! One operation per device and per credential. Bound devices can sign in
//! parallel; touch selection is exclusive across devices.
//!
//! The way from a request to the security key's answer is the same for
//! whatever is asked of a credential: routing, the PIN from the cache or the
//! user, the touch, the checks before anything is returned or cached. That
//! way is here (`Signer::run`); a `Job` is what differs: a signature
//! with an sk key (`sk`), with a derived key (`ssh`), the secret of an age
//! identity (`age`), creating one (`create`). Its steps have modules of
//! their own: the PIN (`pin`), waiting for a security key (`waits`),
//! pairing (`pairing`), and what the popup shows of a request that failed
//! (`shown`); loading a security key's keys is `load`, and what outlives a
//! request is `batch`, `unlocked` and `granted`.

mod age;
mod batch;
mod create;
mod granted;
mod indicator;
mod load;
mod pairing;
mod pin;
mod shown;
mod sk;
mod ssh;
mod unlocked;
mod waits;

pub use age::Plan as AgePlan;
pub use age::purpose as decryption_purpose;
pub(crate) use age::{Derived, Offer};
pub use batch::{BatchOutcome, SeedForBatch};
pub use granted::NewGrant;
pub(crate) use ssh::{Create, MadeAs, Making, NoCredentialOn};

use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use skagent_fido::{ErrorKind, error_kind};
use skagent_popup::{
    Caller, Failure, Grant as PopupGrant, Granted, Key, Mistake, Queued, ReplugStep, Request,
    SecurityKey, State as Shown, Wait,
};
use skagent_secret::SecretBuffer;
use tokio::sync::{Mutex, watch};

use crate::ancestry::Proc;
use crate::bindings::Bindings;
use crate::cancel::{DeviceInterrupt, Ended};
use crate::config::{Config, Seen};
use crate::destination::{Purpose, Reach};
use crate::device::Present as _;
use crate::errors;
use crate::identities::SkIdentity;
use crate::notify::{Notification, Notifier};
use crate::popup::{CancelledInPopup, Popup, PopupSession};
use crate::prompt::{ConfirmRequest, PinPrompt};
use crate::routing::{DeviceSource, QUEUE_TIMEOUT, RoutedDevice, Router};
use pin::{PopupPin, TriesLeft, check_typed_pin, read_retries, with_tries_left};
use shown::{NotReplugged, TpmUnavailable, final_state, show_best_effort, to_act_on};
pub use shown::{popup_host, popup_remote, popup_request};
use sk::log_started;
pub use sk::{check_statement_flags, ssh_signature, verified_signature};
use skagent_core::batch::{Batches, Ended as BatchEnded};
use skagent_core::device::DeviceIdentity;
use skagent_core::display::{self, MAX_COMMENT_CHARS};
use skagent_core::pin_cache::{
    CachePolicy, CredentialKey, KeyId, KeyPinPolicy, PinCache, policy_for,
};
use skagent_core::touchless::Scope;
use skagent_core::unlocked::{Ended as UnlockEnded, UnlockedKeys};
use waits::{popup_cancelled, select_in_popup, still_plugged_in, unplugged};

/// The longest a batch of decryptions lasts unless `--batch-lifetime` says
/// otherwise.
pub const DEFAULT_BATCH_LIFETIME: Duration = Duration::from_mins(10);

/// Signs, asking for PINs and caching them.
#[derive(Debug)]
pub struct Signer {
    /// How the user is asked and told: the popup, or a prompt program and
    /// notifications.
    asking: Asking,
    state: Mutex<State>,
    router: Router,
    invalidation: watch::Sender<()>,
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
    /// Whether to pair with security keys on first use (`--no-pairing`).
    pairing: bool,
    /// Plug-ins pairing failed on or the user declined it for: not asked
    /// again until replugged.
    pairing_skipped: std::sync::Mutex<HashSet<DeviceIdentity>>,
    /// This machine's TPM, which per-host derived keys take; none unless
    /// given, and they are refused then.
    machine: Option<Arc<dyn crate::derived::machine::MachineKey>>,
}

/// How the user is asked for PINs and told to touch: skagent's popup, which
/// shows every step of a request itself, or a prompt program with desktop
/// notifications for the touch. Never both.
#[derive(Debug)]
enum Asking {
    /// skagent's own popup (`--popup`).
    Popup(Arc<Popup>),
    /// pinentry or askpass, if one is configured, and the notification
    /// that says "touch your security key" while an assertion waits, unless
    /// switched off.
    Prompt {
        prompt: Option<PinPrompt>,
        notifier: Option<Arc<Notifier>>,
    },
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

/// A signature a client asks for: the data, what it is for as the agent
/// parsed it, who asks as far as the process list tells, and from where.
#[derive(Debug, Clone, Copy)]
pub struct Signing<'a> {
    /// What is signed.
    pub data: &'a [u8],
    /// What it is for: a login, signed data, or something else.
    pub purpose: &'a Purpose,
    /// The program that asks, as the process list tells: a hint only.
    pub caller: Option<&'a Caller>,
    /// Where the request comes from: this machine, through a forwarded
    /// agent, or unverified.
    pub reach: Reach,
}

/// What a request asked the security key for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Asked {
    /// The PIN went with it.
    pub pin: bool,
    /// A touch (`up=true`).
    pub touch: bool,
}

/// A request that may go without a touch (see [`skagent_core::touchless`]).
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
    /// Whether the request may go without a touch, once granted.
    fn touchless(&self) -> Option<Touchless> {
        None
    }
    /// Whether a batch the client is a member of granted the request: no
    /// touch, whatever else says ([`Signer::touchless`]).
    fn granted_by_batch(&self) -> bool {
        false
    }
    /// What the touch grants beyond this request, if anything, as the
    /// popup's PIN and touch screens say it, for as long as it lasts from
    /// now: an unlock, a batch that keeps what it derives. It is granted
    /// only if the user saw that before the touch ([`Signer::run_open`]
    /// says whether they did), in the popup or in the prompt that named it.
    fn grant(&self) -> Option<PopupGrant> {
        None
    }
    /// What the user has to see before they touch, if anything: a remote
    /// host uses a key held in memory. Then a cached PIN takes a
    /// confirmation first, and a no ends the request
    /// ([`Signer::confirm_warning`]); the popup's screens say it.
    fn warning(&self) -> Option<skagent_popup::Warning> {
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
    /// [`Job::grant`]) before they touched.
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
    /// itself (see [`Job::grant`]): the user saw it before they touched.
    pub(crate) fn granted(&self) -> bool {
        self.granted
    }
}

/// One of several keys, any of which will do: for `skagent
/// git-signing-key` (`Signer::any_at_hand`), and the keys ssh offers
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
            asking: Asking::Prompt {
                prompt,
                notifier: None,
            },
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
            standing_notifier: None,
            grants: None,
            default_policy: policy,
            pin_policies: Vec::new(),
            config: Arc::default(),
            pairing: true,
            pairing_skipped: std::sync::Mutex::default(),
            machine: None,
        }
    }

    /// The same signer, deriving per-host keys with `machine`: this
    /// machine's TPM.
    #[must_use]
    pub fn with_machine_key(
        mut self,
        machine: Arc<dyn crate::derived::machine::MachineKey>,
    ) -> Self {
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
    /// time, the others wait for it. The popup asks for the PIN and shows
    /// the touch itself: a prompt program and notifications are dropped.
    #[must_use]
    pub fn with_popup(mut self, popup: Arc<Popup>) -> Self {
        self.asking = Asking::Popup(popup);
        self.router.notifier = None;
        self
    }

    /// The popup, if the user is asked through it.
    fn popup(&self) -> Option<&Arc<Popup>> {
        match &self.asking {
            Asking::Popup(popup) => Some(popup),
            Asking::Prompt { .. } => None,
        }
    }

    /// The prompt program, if the user is asked through one.
    fn prompt(&self) -> Option<&PinPrompt> {
        match &self.asking {
            Asking::Prompt { prompt, .. } => prompt.as_ref(),
            Asking::Popup(_) => None,
        }
    }

    /// What tells the user to touch, without the popup.
    fn notifier(&self) -> Option<&Arc<Notifier>> {
        match &self.asking {
            Asking::Prompt { notifier, .. } => notifier.as_ref(),
            Asking::Popup(_) => None,
        }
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
    /// a touch, or to be plugged in. Not with the popup, which shows both.
    #[must_use]
    pub fn with_notifier(mut self, notifier: Arc<Notifier>) -> Self {
        if let Asking::Prompt {
            notifier: shown, ..
        } = &mut self.asking
        {
            self.router.notifier = Some(Arc::clone(&notifier));
            *shown = Some(notifier);
        }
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
        bindings.forget_many(credentials);
        for credential in credentials {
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

    /// A sleep or loss of an established watch is an eviction event even if
    /// caching is already off. Transition and revoke under one lock.
    pub(crate) async fn suspend_caching(&self) -> usize {
        let mut state = self.state.lock().await;
        state.caching = Caching::Unavailable;
        self.evict(&mut state)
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
        let gave_way = errors::find::<crate::bindings::GaveWay>(error)?;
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
        key: Key,
        request: Request,
        credential: &CredentialKey,
        error: &anyhow::Error,
    ) {
        if self.popup().is_none() || to_act_on(error).is_none() {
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
        let Some(popup) = self.popup() else {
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
            routed = self.router.route(&key, &instead, ticket.clone(), job.described(), on_select, on_wait) => {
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
            routed = self.router.route(&running.key, &[], ticket.clone(), job.described(), on_select, None) => routed?,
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
    /// `answer`, as [`work_on`] returns it (what the job got, and the retry
    /// counter after it): checks it, pairs with a key a typed PIN just
    /// worked on, and remembers the PIN and what the user granted.
    async fn succeeded<J: Job>(
        &self,
        running: &Running<'_, J>,
        session: Option<&mut PopupSession>,
        routed: RoutedDevice,
        source: PinSource,
        answer: (J::Raw, Option<u32>),
        consent: Consent,
    ) -> Result<Attempt<J::Done>> {
        let (raw, retries_after) = answer;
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
            .remember(running, source, &consent, retries_after, pairing)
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
                    let tries_left = errors::find::<TriesLeft>(&error).map(|tries| tries.0);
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
            return Ok(job.grant().is_some());
        }
        // The prompt it was typed into said what the touch grants.
        if matches!(source, PinSource::User(..)) {
            return Ok(true);
        }
        let Some(prompt) = self.prompt() else {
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
    /// ([`Job::warning`]): a PIN they typed was asked for with it, and the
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
        let Some(prompt) = self.prompt() else {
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
        if job.warning().is_some() {
            self.confirm_warning(running, in_popup, source).await?;
        }
        let batch = job.grant().is_some() && self.confirm_grant(running, in_popup, source).await?;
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
            shown = job.grant();
        }
        let notification = if touch {
            tokio::select! {
                biased;
                () = running.ticket.revoked() => bail!("the request was cancelled by PIN eviction or key removal"),
                shown = self.show_touch(running, session, again, shown) => shown?,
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
    /// it (see [`skagent_core::touchless`]). None where a grant covers the request.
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
                let Some(prompt) = self.prompt() else {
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
        again: bool,
        grant: Option<PopupGrant>,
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
                    warning: job.warning(),
                })
                .await?;
            return Ok(None);
        }
        Ok(self.notifier().map(|notifier| {
            notifier.show(
                "Touch your security key",
                &format!("{}: {}", job.name(), job.purpose()),
            )
        }))
    }
}

/// About how long a YubiKey waits for a touch, for the popup's countdown.
/// A YubiKey 5.8 gave up 28.6 s after the request went to it
/// (`docs/pinentry.md`).
const TOUCH_TIMEOUT_HINT: Duration = Duration::from_secs(28);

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
