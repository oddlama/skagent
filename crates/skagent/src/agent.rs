//! ssh-agent protocol handling.
//!
//! Behavior follows OpenSSH's ssh-agent where it applies:
//! - Only `sk-ssh-ed25519@openssh.com` keys are accepted (see [`crate::identities`]).
//! - A locked agent lists no identities and refuses everything except
//!   `UNLOCK`. Empty lock passphrases are refused.
//! - Each wrong unlock attempt waits 0.1 s longer than the previous one, up
//!   to 10 s. Attempts are serialized across connections, so opening more
//!   connections doesn't speed up guessing.
//!
//! Signing goes to the security key; see [`crate::signer`].
//!
//! Refused requests answer `FAILURE`. The reason is logged at `warn`, never
//! sent to the client: the protocol has no way to carry it.
//!
//! Requests about age identities (`docs/age.md`) come in on a socket of
//! their own, from skagent's plugin and its command line only
//! ([`crate::peer`]). That socket answers nothing else, and the ssh-agent
//! socket answers none of them, unless `--age-forwarding` lets it decrypt:
//! then whatever asks there counts as another machine, gets one file key
//! per touch, and nothing from a batch.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use async_trait::async_trait;
use skagent_age::wire::{
    self, BATCH_EXTENSION, BatchReply, BatchRequest, LIST_EXTENSION, ListReply, NEW_EXTENSION,
    NewReply, Refusal, UNWRAP_EXTENSION, UnwrapReply, UnwrapRequest,
};
use skagent_age::{FileKey, Recipient, RecipientHash};
use skagent_fido::{AGE_USER_ID_BYTES, AgeCredential, ErrorKind, error_kind};
use skagent_popup::{Failure, Forwarded, Requester};
use skagent_secret::SecretBuffer;
use ssh_agent_lib::agent::{Agent, Session};
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::extension::QueryResponse;
use ssh_agent_lib::proto::{
    AddIdentity, AddIdentityConstrained, Extension, Identity, PublicCredential, RemoveIdentity,
    Response, SignRequest, Unparsed,
};
use ssh_agent_lib::ssh_key::Signature;
use ssh_agent_lib::ssh_key::public::KeyData;
use tokio::net::UnixStream;
use tokio::sync::{Mutex, MutexGuard, OwnedMutexGuard};
use zeroize::Zeroize as _;

use crate::age::{AgeIdentities, AgeIdentity, AnswerMismatch, MAX_IDENTITIES, NotChosen};
use crate::at_hand::{KEY_AT_HAND_EXTENSION, KeyAtHandReply, KeyAtHandRequest};
use crate::bindings::{NotPluggedIn, Presence};
use crate::cancel::Hangup;
use crate::derived;
use crate::derived::control::RecoveryRefusal;
use crate::derived::descriptor::{DerivationId, Descriptor};
use crate::derived::store::{DerivedKey, DerivedKeys};
use crate::destination::{
    self, Bound, DestinationConstraint, Purpose, Remote, SESSION_BIND_EXTENSION, SessionBindings,
};
use crate::errors;
use crate::frames::BoundedStream;
use crate::identities::{
    AcceptedConstraints, IdentityStore, Origin, SkIdentity, evaluate_constraints,
};
use crate::known_hosts::{self, KnownHosts};
use crate::listing::{self, Held, Holder};
use crate::loading::PreparedLoad;
use crate::peer::{self, Client, OwnPrograms, Peer, Program};
use crate::permits::Permits;
use crate::popup::cancelled_in_popup;
use crate::prompt::declined;
use crate::signer::{
    self, BatchOutcome, Candidate, Connection, Create, Derived, LastWord, MadeAs, Making, NewGrant,
    NoCredentialOn, Offer, SeedForBatch, Signer, Signing, SigningTicket, decryption_purpose,
};
use crate::socket::PeerCheckedListener;
use skagent_core::batch::{BatchId, Command, Counted, Member, Membership, Numbers, Served, UsedUp};
use skagent_core::display::{self, MAX_COMMAND_CHARS};
use skagent_core::offered::Offered;
use skagent_core::pin_cache::CachePolicy;
use skagent_core::pin_cache::CredentialKey;
use skagent_core::unlocked::Unlocked;

/// Agent protocol extension that drops all cached PINs and keeps the keys.
/// `skagent forget` sends it; screen lockers can run that.
pub const FORGET_PINS_EXTENSION: &str = "forget-pins@skagent";

/// No-argument request to load one selected device's resident SSH keys.
/// The reply carries the number loaded as a big-endian u32, never a PIN.
pub const LOAD_KEYS_EXTENSION: &str = "load-resident-keys@skagent";

/// Asks the agent which extensions it supports.
const QUERY_EXTENSION: &str = "query";

/// What `query` answers on the ssh-agent socket.
const SUPPORTED_EXTENSIONS: [&str; 5] = [
    QUERY_EXTENSION,
    SESSION_BIND_EXTENSION,
    FORGET_PINS_EXTENSION,
    LOAD_KEYS_EXTENSION,
    KEY_AT_HAND_EXTENSION,
];

/// What `query` answers on the socket for age requests.
const AGE_EXTENSIONS: [&str; 9] = [
    QUERY_EXTENSION,
    UNWRAP_EXTENSION,
    NEW_EXTENSION,
    LIST_EXTENSION,
    BATCH_EXTENSION,
    listing::EXTENSION,
    derived::control::NEW_EXTENSION,
    derived::control::RECOVER_EXTENSION,
    derived::control::UNLOCK_EXTENSION,
];

/// How long reading the `known_hosts` files may take. A request then goes
/// on with the hosts' keys for names: a home directory that hangs (a mount
/// that went away) mustn't hold up a signature.
const HOST_NAMES_WAIT: Duration = Duration::from_secs(1);

/// Extra wait per consecutive failed unlock attempt.
pub const UNLOCK_DELAY_STEP: Duration = Duration::from_millis(100);

/// Failed attempts after which the wait stops growing (100 × 0.1 s = 10 s).
pub const UNLOCK_DELAY_MAX_STEPS: u32 = 100;

/// Agent state shared by all connections.
#[derive(Debug, Clone)]
pub struct SkAgent {
    shared: Arc<Shared>,
}

impl SkAgent {
    /// An agent that signs with `signer` and remembers nothing: no file
    /// holds its keys, age identities or derived keys, and the derived keys
    /// it makes are lost with it ([`DerivedKeys::in_memory_for_tests`]).
    /// For tests only; `skagent serve` is [`SkAgent::with_stores`].
    #[must_use]
    pub fn in_memory_for_tests(signer: Signer) -> Self {
        Self::with_stores(
            signer,
            IdentityStore::in_memory(),
            AgeIdentities::in_memory(),
            DerivedKeys::in_memory_for_tests(),
            None,
        )
    }

    /// An agent that also starts with the age identities and the derived
    /// SSH keys of `stores`. `own`: its executables, whose requests the
    /// socket for age requests takes; without them it takes none.
    #[must_use]
    pub fn with_stores(
        signer: Signer,
        identities: IdentityStore,
        age: AgeIdentities,
        derived: DerivedKeys,
        own: Option<OwnPrograms>,
    ) -> Self {
        // A credential the keys share keeps its PIN under the strictest of
        // their policies from the start.
        let signer = signer.with_derived(&derived);
        // A line in the configuration says the policy, and a setting that
        // can't apply is refused there; for the others, it is said here.
        for key in derived.all() {
            if let Some(problem) = signer.inapplicable_settings(key) {
                tracing::warn!(
                    fingerprint = %key.fingerprint(),
                    %problem,
                    "a setting in the configuration can't apply to this derived key and is ignored"
                );
            }
        }
        // Without host keys until the agent is told its files.
        let destinations = resolve_destinations(&signer, &KnownHosts::default());
        Self {
            shared: Arc::new(Shared {
                derived_destinations: std::sync::Mutex::new(Arc::new(destinations)),
                permits: std::sync::Mutex::default(),
                signer,
                own,
                state: Mutex::new(State {
                    identities,
                    age,
                    derived,
                    lock: None,
                    failed_unlocks: 0,
                }),
                unlock_attempts: Mutex::new(()),
                age_forwarding: AtomicBool::new(false),
                without_logind: AtomicBool::new(false),
                host_files: std::sync::Mutex::default(),
            }),
        }
    }

    /// Follows every grant to sign without a touch that `new_grants` tells
    /// of, until it ends: its notification ([`Signer::watch_grant`]).
    pub fn watch_grants(&self, mut new_grants: tokio::sync::mpsc::UnboundedReceiver<NewGrant>) {
        let shared = Arc::clone(&self.shared);
        drop(tokio::spawn(async move {
            while let Some(grant) = new_grants.recv().await {
                let shared = Arc::clone(&shared);
                drop(tokio::spawn(async move {
                    shared.signer.watch_grant(grant).await;
                }));
            }
        }));
    }

    /// The agent as the socket for age requests serves it: connections there
    /// are answered about age identities, and nothing else.
    #[must_use]
    pub fn age_socket(&self) -> AgeSocket {
        AgeSocket(self.clone())
    }

    /// The signer behind the agent, e.g. to authorize a request in tests.
    #[must_use]
    pub fn signer(&self) -> &Signer {
        &self.shared.signer
    }

    /// Serves without watching logind, for tests that say themselves
    /// whether PINs may be cached ([`SkAgent::set_caching_available`]):
    /// watching the machine's logind, or failing to, would end what they
    /// keep at a moment of its own. Caching stays as the caller sets it.
    pub fn without_logind(&self) {
        self.shared.without_logind.store(true, Ordering::SeqCst);
    }

    /// Whether serving watches logind (see [`SkAgent::without_logind`]).
    #[must_use]
    pub fn watches_logind(&self) -> bool {
        !self.shared.without_logind.load(Ordering::SeqCst)
    }

    /// Whether the ssh-agent socket decrypts age files (`--age-forwarding`):
    /// for other machines, through a forwarded agent. Off unless allowed.
    pub fn allow_age_forwarding(&self, allowed: bool) {
        self.shared.age_forwarding.store(allowed, Ordering::SeqCst);
    }

    /// Names hosts by what these `known_hosts` files call their keys
    /// (`--known-hosts`, [`known_hosts::default_files`]). Without files, as
    /// the agent starts, a host without a destination constraint is shown
    /// by its key's fingerprint.
    ///
    /// The destinations the configuration names for derived keys take
    /// their host keys from these files, read now, as `ssh-add -h` reads
    /// them when it adds a key. Before, they have none, and a derived key
    /// with destinations is used on no connection bound to a session.
    pub fn name_hosts_from(&self, files: Vec<PathBuf>) {
        let hosts = KnownHosts::read(&files);
        let destinations = resolve_destinations(&self.shared.signer, &hosts);
        for (fingerprint, constraints) in &destinations {
            for constraint in constraints
                .iter()
                .filter(|constraint| !constraint.can_match())
            {
                tracing::warn!(
                    %fingerprint,
                    destination = %constraint.described(),
                    "the known_hosts files hold no host key skagent knows for this destination \
                     of a derived key: it allows nothing until the agent restarts with one"
                );
            }
        }
        if !destinations.is_empty() {
            tracing::info!(
                keys = destinations.len(),
                "derived keys keep to the destinations the configuration names"
            );
        }
        *self
            .shared
            .derived_destinations
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(destinations);
        *self
            .shared
            .host_files
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(files);
    }

    /// Drops all cached PINs, e.g. when the screen locks. Returns how many there were.
    pub async fn forget_pins(&self, reason: &str) -> usize {
        let forgotten = self.shared.signer.forget_all().await;
        tracing::info!(forgotten, reason, "dropped cached PINs");
        forgotten
    }

    /// Allows caching only while lock/sleep monitoring is available.
    pub async fn set_caching_available(&self, available: bool) {
        self.shared.signer.set_caching_available(available).await;
    }

    /// Disables caching until monitoring starts, without revoking the
    /// requests that arrive meanwhile when it does (see
    /// [`Signer::caching_pending`]). Socket activation hands the agent its
    /// first request right at startup.
    pub async fn caching_pending(&self) {
        self.shared.signer.caching_pending().await;
    }

    /// The plugged-in security keys, after learning what placing and
    /// routing keys needs from new ones, before a request does: called when
    /// security keys came or went, for the log of what changed.
    pub async fn security_keys(&self) -> Vec<crate::signer::PluggedIn> {
        self.shared.signer.plugged_in().await
    }

    /// Removes identities whose `ssh-add -t` lifetime ended (with their PINs
    /// and device bindings), and drops cached PINs whose own lifetime or idle
    /// timeout ended, and those of security keys that were unplugged.
    pub async fn expire(&self) {
        let (state, _now) = self.shared.state_now().await;
        drop(state);
        let expired = self.shared.signer.expire(Instant::now()).await;
        if expired > 0 {
            tracing::info!(
                expired,
                "cached PINs reached their lifetime or idle timeout"
            );
        }
    }
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    /// Held for the whole unlock attempt, including the penalty wait.
    unlock_attempts: Mutex<()>,
    signer: Signer,
    /// The agent's own executables, to recognize its plugin and its command
    /// line on the socket for age requests.
    own: Option<OwnPrograms>,
    /// Whether the ssh-agent socket decrypts age files (`--age-forwarding`).
    age_forwarding: AtomicBool,
    /// Serving watches no logind ([`SkAgent::without_logind`]).
    without_logind: AtomicBool,
    /// The `known_hosts` files hosts are named from, read for each request
    /// that has a host to name: ssh adds to them as it goes.
    host_files: std::sync::Mutex<Arc<Vec<PathBuf>>>,
    /// The destination constraints of derived keys, by their fingerprints:
    /// the configuration's destinations with the host keys of the
    /// `known_hosts` files ([`SkAgent::name_hosts_from`]).
    derived_destinations: std::sync::Mutex<Arc<DerivedDestinations>>,
    /// What refusals for want of the credential SSH keys are derived from
    /// handed out: to create it on the plug-in they named.
    permits: std::sync::Mutex<Permits>,
}

impl Shared {
    /// The destination constraints of derived keys, as they are now.
    fn derived_destinations(&self) -> Arc<DerivedDestinations> {
        Arc::clone(
            &self
                .derived_destinations
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Locks the agent state and removes identities whose lifetime ended at
    /// the returned `now`, dropping their PINs and bindings like `ssh-add -d`.
    /// Callers use the same `now` for every lookup under this lock.
    async fn state_now(&self) -> (MutexGuard<'_, State>, Instant) {
        let waiting = Instant::now();
        let mut state = self.state.lock().await;
        let now = Instant::now();
        tracing::trace!(wait_us = ?now.saturating_duration_since(waiting).as_micros(), "acquired agent state");
        for identity in state.identities.take_expired(now) {
            let pin_dropped = self.signer.forget(&identity).await;
            tracing::info!(
                fingerprint = %identity.fingerprint(),
                comment = %identity.comment(),
                pin_dropped,
                "key lifetime ended, removed from the agent"
            );
        }
        (state, now)
    }
}

#[derive(Debug)]
struct State {
    identities: IdentityStore,
    /// The age identities found on security keys.
    age: AgeIdentities,
    /// The SSH keys derived from security keys.
    derived: DerivedKeys,
    /// The lock passphrase while the agent is locked.
    lock: Option<SecretBuffer>,
    failed_unlocks: u32,
}

impl Agent<PeerCheckedListener> for SkAgent {
    fn new_session(&mut self, socket: &BoundedStream<UnixStream>) -> impl Session {
        let hangup = Hangup::watch(socket.get_ref())
            .map_err(|error| {
                tracing::warn!(
                    %error,
                    "can't watch the connection, requests of a client that disconnects run to the end"
                );
            })
            .ok();
        SshSession(AgentSession {
            shared: Arc::clone(&self.shared),
            hangup,
            bindings: SessionBindings::default(),
            channel: Channel::Ssh,
            client: Client::of(socket.get_ref()),
            batch: None,
            offered: Offered::default(),
        })
    }
}

/// [`SkAgent`] on its socket for age requests, see [`SkAgent::age_socket`].
#[derive(Debug, Clone)]
pub struct AgeSocket(SkAgent);

impl Agent<PeerCheckedListener> for AgeSocket {
    fn new_session(&mut self, socket: &BoundedStream<UnixStream>) -> impl Session {
        let shared = Arc::clone(&self.0.shared);
        let hangup = Hangup::watch(socket.get_ref())
            .map_err(|error| {
                tracing::warn!(
                    %error,
                    "can't watch the connection, requests of a client that disconnects run to the end"
                );
            })
            .ok();
        // Whoever it is gets a session; one that isn't ours is answered
        // with refusals, and the log says why.
        let channel = match &shared.own {
            None => Channel::AgeRefused,
            Some(own) => match Peer::inspect(socket.get_ref(), own) {
                Ok(peer) if peer.program() == Program::Other => {
                    tracing::warn!(
                        pid = peer.pid(),
                        plugin = %own.plugin_path().display(),
                        "refusing a connection for age requests: its program is neither \
                         skagent's plugin nor skagent itself (after an update, restart the agent)"
                    );
                    Channel::AgeRefused
                }
                Ok(peer) => Channel::Age(peer),
                Err(error) => {
                    tracing::warn!(
                        error = %format!("{error:#}"),
                        "refusing a connection for age requests: can't tell who it is"
                    );
                    Channel::AgeRefused
                }
            },
        };
        AgeSession(AgentSession {
            shared,
            hangup,
            bindings: SessionBindings::default(),
            channel,
            client: None,
            batch: None,
            offered: Offered::default(),
        })
    }
}

/// Which socket a connection came in on.
#[derive(Debug)]
enum Channel {
    /// The ssh-agent socket.
    Ssh,
    /// The socket for age requests, from one of skagent's programs.
    Age(Peer),
    /// The socket for age requests, from anything else, or after the
    /// connection did what one of skagent's programs never does.
    AgeRefused,
}

/// One client connection, on either socket: what [`SshSession`] and
/// [`AgeSession`] answer with. Which of its requests a connection reaches
/// is decided by the session type, not by `channel`, which says who is on
/// the socket for age requests.
#[derive(Debug)]
struct AgentSession {
    shared: Arc<Shared>,
    /// Lets long requests (signing, loading) stop when the client is gone.
    hangup: Option<Hangup>,
    /// The SSH sessions ssh bound this connection to (`session-bind`).
    bindings: SessionBindings,
    /// The socket it came in on.
    channel: Channel,
    /// Who connected to the ssh-agent socket, to show who asks for a
    /// signature.
    client: Option<Client>,
    /// The batch this connection asked for (`skagent batch`), which lasts
    /// as long as the connection at most.
    batch: Option<OpenBatch>,
    /// What ssh was offered on this connection and asked for: which keys a
    /// login's wait takes too.
    offered: Offered<KeyData>,
}

/// The destination constraints of derived keys, by their fingerprints. A
/// key that isn't here goes anywhere.
type DerivedDestinations = BTreeMap<String, Vec<DestinationConstraint>>;

/// The destinations the configuration of `signer` names for derived keys,
/// with the host keys `hosts` holds.
fn resolve_destinations(signer: &Signer, hosts: &KnownHosts) -> DerivedDestinations {
    signer
        .configured_destinations()
        .iter()
        .map(|(fingerprint, destinations)| {
            let constraints = destinations
                .iter()
                .map(|destination| destination.resolve(hosts))
                .collect();
            (fingerprint.clone(), constraints)
        })
        .collect()
}

/// The destination constraints of `key` in `destinations`: none for a key
/// that goes anywhere.
fn constraints_of<'a>(
    destinations: &'a DerivedDestinations,
    key: &DerivedKey,
) -> &'a [DestinationConstraint] {
    destinations
        .get(&key.fingerprint())
        .map_or(&[], Vec::as_slice)
}

/// What a load does for derived keys (`AgentSession::derived_on_load`).
#[derive(Default)]
struct DerivedOnLoad {
    /// The keys the configuration names that it adds.
    adding: Vec<DerivedKey>,
    /// The credential they are derived from, with the limit of its cached
    /// PIN, if keys derived from it are known or added.
    credential: Option<(CredentialKey, CachePolicy)>,
}

/// A connection's batch. Dropped with the connection, which closes the
/// batch and wipes what it kept.
#[derive(Debug)]
struct OpenBatch {
    id: BatchId,
    shared: Arc<Shared>,
}

impl Drop for OpenBatch {
    fn drop(&mut self) {
        let (id, shared) = (self.id, Arc::clone(&self.shared));
        // Without a runtime the agent is shutting down, and every batch
        // goes with its state.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            drop(runtime.spawn(async move {
                if let Some((counts, ended)) = shared.signer.close_batch(id).await {
                    tracing::info!(
                        batch = %id,
                        files = counts.files,
                        signatures = counts.signatures,
                        ended_before = ended.map(|reason| reason.to_string()),
                        "closed the batch: its command is done"
                    );
                }
            }));
        }
    }
}

/// Tell the client why a boot-bound key couldn't be made or derived. Other
/// errors retain their full context for the normal refusal path.
fn boot_refusal(error: anyhow::Error) -> Result<Vec<u8>> {
    let Some(reason) = errors::find::<skagent_tpm::NoSecureBoot>(&error) else {
        return Err(error);
    };
    tracing::info!(reason = %format!("{error:#}"), "made no key bound to the boot state");
    derived::control::no_secure_boot_reply(*reason)
}

/// Logs why a request is refused and turns it into a protocol `FAILURE`.
fn refuse(request: &str, reason: &anyhow::Error) -> AgentError {
    tracing::warn!(reason = %format!("{reason:#}"), "refused {request}");
    AgentError::Failure
}

impl AgentSession {
    async fn add(&self, identity: AddIdentity, constraints: AcceptedConstraints) -> Result<()> {
        let AcceptedConstraints {
            lifetime,
            destinations,
        } = constraints;
        let (mut state, now) = self.shared.state_now().await;
        let expires_at = lifetime
            .map(|lifetime| {
                now.checked_add(lifetime)
                    .ok_or_else(|| anyhow!("key lifetime of {} s is too large", lifetime.as_secs()))
            })
            .transpose()?;
        let identity = SkIdentity::from_credential(identity.credential, expires_at)?
            .with_destinations(destinations);

        if state.lock.is_some() {
            bail!("the agent is locked");
        }
        // Like OpenSSH: a key this connection can't see can't be replaced
        // through it either, e.g. to drop its destination constraints.
        if let Some(existing) = state.identities.find(&identity.key_data(), now) {
            self.visible(existing)?;
        }
        if let Some(other) = state.identities.sharing_credential(&identity) {
            bail!(
                "the key's credential (application and key handle) belongs to the loaded key {}",
                other.fingerprint()
            );
        }
        let (fingerprint, comment) = (identity.fingerprint(), identity.comment().to_owned());
        let destination_constraints = identity.destinations().len();
        let unknown_host_keys: usize = identity
            .destinations()
            .iter()
            .map(destination::DestinationConstraint::skipped_host_keys)
            .sum();
        // A forwarded agent's keys aren't this machine's to keep.
        let origin = if self.bindings.is_remote() {
            Origin::Forwarded
        } else {
            Origin::Local
        };
        let replaced = state.identities.add(identity, origin);
        tracing::info!(
            %fingerprint,
            %comment,
            lifetime_seconds = lifetime.map(|lifetime| lifetime.as_secs()),
            destination_constraints,
            replaced,
            "added key"
        );
        if unknown_host_keys > 0 {
            tracing::info!(
                %fingerprint,
                unknown_host_keys,
                "left host keys of types skagent doesn't know out of the key's destination constraints; \
                 sessions to hosts with only such keys can't use it"
            );
        }
        Ok(())
    }

    /// Whether the derived key `key` exists for this connection: the
    /// destinations its configuration names allow the hops the connection
    /// is bound to.
    fn derived_visible(&self, key: &DerivedKey) -> Result<()> {
        let destinations = self.shared.derived_destinations();
        destination::permitted(constraints_of(&destinations, key), &self.bindings, None)
            .map(|_| ())
            .context("the key is not in the agent (as seen from this connection)")
    }

    /// Whether `identity` exists for this connection: its destination
    /// constraints allow the hops the connection is bound to.
    fn visible(&self, identity: &SkIdentity) -> Result<()> {
        destination::permitted(identity.destinations(), &self.bindings, None)
            .map(|_| ())
            .context("the key is not in the agent (as seen from this connection)")
    }

    async fn remove(&self, credential: &PublicCredential) -> Result<()> {
        let PublicCredential::Key(key) = credential else {
            bail!("certificates are never held by this agent");
        };
        let (mut state, now) = self.shared.state_now().await;
        if state.lock.is_some() {
            bail!("the agent is locked");
        }
        let Some(existing) = state.identities.find(key, now) else {
            // A derived key: removed, and kept to recover it. What it holds
            // goes first, whatever comes of the rest: its requests, its
            // unlock, what batches keep for it. Written down then: if that
            // fails, it stays, holding nothing.
            let found = state
                .derived
                .find(key)
                .cloned()
                .ok_or_else(|| anyhow!("the key is not in the agent"))?;
            self.derived_visible(&found)?;
            self.shared.signer.release_derived(&found).await;
            let removed = state
                .derived
                .remove(key)?
                .ok_or_else(|| anyhow!("the key is not in the agent"))?;
            let limit = self
                .shared
                .signer
                .derived_limit(state.derived.of_credential(&removed.key()));
            let pin_dropped = self.shared.signer.forget_derived(&removed, limit).await;
            drop(state);
            tracing::info!(
                fingerprint = %removed.fingerprint(),
                descriptor = %removed.descriptor(),
                pin_dropped,
                "removed derived key; `skagent ssh recover` with its descriptor brings it back"
            );
            return Ok(());
        };
        self.visible(existing)?;
        let removed = state
            .identities
            .remove(key, now)
            .ok_or_else(|| anyhow!("the key is not in the agent"))?;
        let pin_dropped = self.shared.signer.forget(&removed).await;
        drop(state);
        tracing::info!(
            fingerprint = %removed.fingerprint(),
            comment = %removed.comment(),
            pin_dropped,
            "removed key"
        );
        Ok(())
    }

    async fn sign_with(&self, request: &SignRequest) -> Result<Signature> {
        tracing::debug!("signature request received");
        let PublicCredential::Key(key) = &request.credential else {
            bail!("certificates are never held by this agent");
        };
        // Copied out, so the state isn't locked while the device waits for a touch.
        let (identity, ticket) = {
            let (mut state, now) = self.shared.state_now().await;
            if state.lock.is_some() {
                bail!("the agent is locked");
            }
            let Some(identity) = state.identities.find(key, now).cloned() else {
                let derived = state
                    .derived
                    .find(key)
                    .cloned()
                    .ok_or_else(|| anyhow!("the key is not in the agent"))?;
                let may_hold = state.derived.owns_file();
                let ticket = self.shared.signer.ticket_for_derived(&derived).await;
                drop(state);
                return Box::pin(self.sign_with_derived(&derived, request, ticket, may_hold)).await;
            };
            let ticket = self.shared.signer.ticket_for(&identity).await;
            (identity, ticket)
        };
        // Destination constraints and the websafe rule, before the device.
        let purpose = destination::authorize_signature(
            &identity.key_data(),
            identity.application(),
            identity.destinations(),
            &self.bindings,
            &request.data,
        )?;
        // Who asks: a hint for the prompts, from the process list.
        let caller = self
            .client
            .as_ref()
            .and_then(|client| client.caller(!matches!(purpose, Purpose::Login { .. })));
        // The host by the name the user knows its key under, if any.
        let purpose = if purpose.lacks_name() {
            let asked = asked_for(caller.as_ref());
            purpose.named_by(&self.known_hosts().await, asked.as_deref())
        } else {
            purpose
        };
        self.wait_declined(&signer::credential_key(&identity))
            .await?;
        let next = self.offered_next(&purpose, key).await;
        // Only the device work is cut short when the client leaves; finding
        // the identity above (which reaps expired ones) always completes.
        let signature = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared.signer.sign(
                &identity,
                Signing {
                    data: &request.data,
                    purpose: &purpose,
                    caller: caller.as_ref(),
                    reach: self.bindings.reach(),
                },
                ticket,
                Connection {
                    peer: self.client.as_ref().and_then(Client::pinned),
                    next: &next,
                },
            ),
        )
        .await?;
        tracing::info!(
            fingerprint = %identity.fingerprint(),
            comment = %identity.comment(),
            by = caller.as_ref().map(peer::described),
            %purpose,
            "signed"
        );
        Ok(signature)
    }

    /// For a login with `key`, the keys ssh offers after it on this
    /// connection ([`Offered::after`]), each as the signer names it: a wait
    /// for `key`'s security key takes theirs too. None for anything else
    /// than a login: nothing else goes on to another key.
    async fn offered_next(&self, purpose: &Purpose, key: &KeyData) -> Vec<Candidate> {
        if !matches!(purpose, Purpose::Login { .. }) {
            return Vec::new();
        }
        let after: Vec<KeyData> = self.offered.after(key).into_iter().cloned().collect();
        if after.is_empty() {
            return Vec::new();
        }
        let (mut state, now) = self.shared.state_now().await;
        let mut next = Vec::new();
        for listed in &after {
            if let Some(identity) = state.identities.find(listed, now) {
                if self.visible(identity).is_ok() {
                    next.push(self.shared.signer.candidate(identity));
                }
            } else if let Some(derived) = state.derived.find(listed)
                && self.derived_visible(derived).is_ok()
            {
                next.push(self.shared.signer.derived_candidate(derived));
            }
        }
        next
    }

    /// Refuses a request for `credential` at once if the user ended a wait
    /// on this connection and its security key isn't plugged in: Esc during
    /// a login ends the login's waits, not just the first.
    ///
    /// # Errors
    ///
    /// Returns an error for such a request.
    async fn wait_declined(&self, credential: &CredentialKey) -> Result<()> {
        if !self.offered.declined() {
            return Ok(());
        }
        let presence = self
            .shared
            .signer
            .presence(std::slice::from_ref(credential))
            .await;
        ensure!(
            presence.first() != Some(&Presence::Absent),
            "a wait for a security key was ended in the popup on this connection: not waiting \
             again for this key's"
        );
        Ok(())
    }

    /// Signs `request` with the derived key `key`, authorized by `ticket`;
    /// `may_hold`: whether the agent may hold the key unlocked
    /// ([`DerivedKeys::owns_file`]).
    async fn sign_with_derived(
        &self,
        key: &DerivedKey,
        request: &SignRequest,
        ticket: SigningTicket,
        may_hold: bool,
    ) -> Result<Signature> {
        // Its credential isn't `ssh:`: like a FIDO key of another relying
        // party, it signs SSH logins and SSHSIG data, and nothing else. Its
        // destinations are the configuration's.
        let destinations = self.shared.derived_destinations();
        let purpose = destination::authorize_signature(
            &key.key_data(),
            skagent_fido::SSH_DERIVED_RP_ID,
            constraints_of(&destinations, key),
            &self.bindings,
            &request.data,
        )?;
        let caller = self
            .client
            .as_ref()
            .and_then(|client| client.caller(!matches!(purpose, Purpose::Login { .. })));
        let purpose = if purpose.lacks_name() {
            let asked = asked_for(caller.as_ref());
            purpose.named_by(&self.known_hosts().await, asked.as_deref())
        } else {
            purpose
        };
        self.wait_declined(&key.key()).await?;
        let next = self.offered_next(&purpose, &key.key_data()).await;
        let signature = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared.signer.sign_derived(
                key,
                Signing {
                    data: &request.data,
                    purpose: &purpose,
                    caller: caller.as_ref(),
                    reach: self.bindings.reach(),
                },
                ticket,
                may_hold,
                Connection {
                    peer: self.client.as_ref().and_then(Client::pinned),
                    next: &next,
                },
            ),
        )
        .await;
        // An unlock that began is watched before anything else is awaited.
        let signature = signature.map(|(signature, unlocked)| {
            if let Some(unlocked) = unlocked {
                self.watch_unlock(unlocked, key.clone());
            }
            signature
        });
        self.derived_by(key, signature.as_ref().map(|_| ())).await;
        let signature = signature?;
        tracing::info!(
            fingerprint = %key.fingerprint(),
            descriptor = %key.descriptor(),
            by = caller.as_ref().map(peer::described),
            %purpose,
            "signed with a derived key"
        );
        Ok(signature)
    }

    /// Answers `ssh-new@skagent`: derives a new SSH key from a security key
    /// and returns its public key line.
    async fn ssh_new(&self, details: &[u8]) -> Result<Extension> {
        self.age_peer(Program::Agent)?;
        let derived::control::NewKey {
            mode,
            key_type,
            policy,
            comment,
            create_credential,
            permit,
        } = derived::control::decode_new_request(details)?;
        let create = match (create_credential, permit) {
            (false, _) => Create::Not,
            (true, None) => Create::Anywhere,
            (true, Some(permit)) => Create::On(
                self.shared
                    .permits
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take(&permit, Instant::now())
                    .context(
                        "the question this answers is older than ten minutes, or was answered \
                         already: nothing is made; ask again",
                    )?,
            ),
        };
        let mut user_id = [0_u8; skagent_fido::AGE_USER_ID_BYTES];
        rustix::rand::getrandom(&mut user_id, rustix::rand::GetRandomFlags::empty())
            .ok()
            .filter(|&written| written == user_id.len())
            .context("getting random bytes for the credential's user id")?;
        let descriptor = Descriptor {
            mode,
            key_type,
            policy,
            id: DerivationId::random()?,
        };
        let making = Making::New { user_id, create };
        let reply = match Box::pin(self.derive_and_note(making, descriptor, comment)).await {
            Ok(line) => derived::control::new_reply(&line)?,
            Err(error) => match errors::find::<NoCredentialOn>(&error) {
                Some(missing) => {
                    // Creating it later goes to this plug-in alone.
                    let permit = derived::control::Permit::random()?;
                    self.shared
                        .permits
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .grant(
                            permit.clone(),
                            (missing.device.clone(), missing.security_key.clone()),
                            Instant::now(),
                        );
                    derived::control::no_credential_reply(&derived::control::NoCredential {
                        security_key: missing.security_key.clone(),
                        permit,
                    })?
                }
                None => boot_refusal(error)?,
            },
        };
        Ok(Extension {
            name: derived::control::NEW_EXTENSION.to_owned(),
            details: Unparsed::from(reply),
        })
    }

    /// Makes the key `descriptor` names on a security key, new or recovered
    /// (`making`, [`Signer::create_ssh_key`]), and notes it with `comment`.
    /// Returns its public key line.
    async fn derive_and_note(
        &self,
        making: Making,
        descriptor: Descriptor,
        comment: Option<String>,
    ) -> Result<String> {
        // What could refuse the key once it is made, before the security
        // key is asked anything.
        let (ticket, known) = {
            let (state, _now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            state.derived.check_room()?;
            (self.shared.signer.ticket(), state.derived.credentials())
        };
        // Selection, the prompt and the touches end when the client leaves.
        // The commit below always runs to the end once it started.
        let mut created = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared.signer.create_ssh_key(
                making.clone(),
                descriptor,
                &known,
                ticket,
                MadeAs {
                    comment: comment.clone(),
                    command: self.cli_command(),
                },
            ),
        )
        .await?;
        let key = DerivedKey::new(
            created.credential.clone(),
            created.credential_key,
            descriptor,
            created.public.clone(),
            comment,
        )?;
        let key = match created.boot {
            Some(boot) => key.in_boot_state(boot)?,
            None => key,
        };
        let line = key.line()?;
        // The line as the client reads it: if it wouldn't take it, nothing
        // is committed.
        derived::control::decode_new_reply(&derived::control::new_reply(&line)?)
            .context("the key's line wouldn't read back")?;
        let (mut state, _now) = self.shared.state_now().await;
        ensure!(
            state.lock.is_none(),
            "the agent was locked while the key was derived; its descriptor is {}",
            key.descriptor()
        );
        // The PIN its credential's keys share, under the strictest policy
        // of theirs, this one's included.
        let limit = self
            .shared
            .signer
            .derived_limit(state.derived.of_credential(&key.key()).chain([&key]))
            .unwrap_or_else(|| self.shared.signer.policy_for_derived(&key));
        let fingerprint = key.fingerprint();
        let descriptor = key.descriptor().to_string();
        // Written down and known once nothing else can fail; if it can't
        // be written, nothing of it is kept.
        let derived = &mut state.derived;
        self.shared
            .signer
            .commit_created_ssh(&mut created, limit, || derived.add(key))
            .await?;
        drop(state);
        created.show_created();
        match making {
            Making::New { .. } => {
                tracing::info!(%fingerprint, %descriptor, "derived a new SSH key");
            }
            Making::Recover(expected) => tracing::info!(
                %fingerprint,
                %descriptor,
                checked = expected.is_some(),
                "recovered an SSH key from its security key"
            ),
        }
        Ok(line)
    }

    /// What a load from the security key in `loaded` does for derived keys:
    /// the ones the configuration names that it adds, and the credential
    /// they are derived from with the limit of its cached PIN, if keys
    /// derived from it are known or added. Of several such credentials it
    /// takes none, like creating a key.
    ///
    /// # Errors
    ///
    /// Returns an error if the security key lists the credential with
    /// another public key than the one known for it (before its PIN is
    /// cached or it is bound), or a configured key can't be made.
    fn derived_on_load(&self, known: &DerivedKeys, loaded: &PreparedLoad) -> Result<DerivedOnLoad> {
        if loaded.ssh.len() > 1 {
            tracing::warn!(
                credentials = loaded.ssh.len(),
                "the security key holds several credentials SSH keys are derived from; \
                 skagent makes one, and uses none of several"
            );
            return Ok(DerivedOnLoad::default());
        }
        let Some((credential, credential_key)) =
            derived::store::listed_credential(loaded.ssh.clone(), &known.credentials())?
        else {
            return Ok(DerivedOnLoad::default());
        };
        let configured = self.shared.signer.configured_derived();
        if !configured.is_empty()
            && let Err(error) = known.check_room()
        {
            tracing::warn!(
                error = %format!("{error:#}"),
                "derived keys the configuration names can't be added"
            );
        }
        let pairing = loaded
            .pairing
            .as_ref()
            .map(|pairing| pairing.public_key)
            .or(loaded.routed.pairing);
        let serial = loaded.routed.serial.map(|serial| serial.to_string());
        let paired = pairing.as_ref().map(crate::config::pairing_name);
        let holds =
            |named: &str| Some(named) == serial.as_deref() || Some(named) == paired.as_deref();
        let adding = known.configured_additions(&configured, &credential, credential_key, holds)?;
        let key = CredentialKey::new(skagent_fido::SSH_DERIVED_RP_ID, credential.id());
        let limit = self
            .shared
            .signer
            .derived_limit(known.of_credential(&key).chain(&adding));
        Ok(DerivedOnLoad {
            adding,
            credential: limit.map(|limit| (key, limit)),
        })
    }

    /// After a request derived `key` (`outcome`), for a key a load added
    /// from the configuration and no derivation showed to be its
    /// credential's yet: one that signed or unlocked is its credential's
    /// now; one whose credential gave another key isn't, and is let go of,
    /// for a load of the security key that holds it to add it again.
    async fn derived_by(&self, key: &DerivedKey, outcome: Result<(), &anyhow::Error>) {
        if key.verified() {
            return;
        }
        let another_key = outcome.err().is_some_and(|error| {
            errors::find::<AnswerMismatch>(error) == Some(&AnswerMismatch::Key)
        });
        let (mut state, _now) = self.shared.state_now().await;
        // Only the agent that keeps the file notes anything in it.
        if !state.derived.owns_file() {
            return;
        }
        if another_key {
            match state.derived.let_go(&key.key_data()) {
                Ok(Some(gone)) => {
                    let limit = self
                        .shared
                        .signer
                        .derived_limit(state.derived.of_credential(&gone.key()));
                    self.shared.signer.forget_derived(&gone, limit).await;
                    tracing::warn!(
                        fingerprint = %gone.fingerprint(),
                        descriptor = %gone.descriptor(),
                        "the security key derives another key for this one: it isn't on it. \
                         `skagent load` with the security key that holds it adds it again"
                    );
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(
                    error = %format!("{error:#}"),
                    "can't let go of a derived key that isn't its credential's"
                ),
            }
        } else if outcome.is_ok() {
            match state.derived.verified(&key.key_data()) {
                Ok(true) => tracing::info!(
                    fingerprint = %key.fingerprint(),
                    "a derived key the configuration names is its credential's"
                ),
                Ok(false) => {}
                Err(error) => tracing::warn!(
                    error = %format!("{error:#}"),
                    "can't remember that a derived key is its credential's"
                ),
            }
        }
    }

    /// Follows the unlock of `key` that just began, until it ends: its time,
    /// its notification ([`Signer::watch_unlock`]).
    fn watch_unlock(&self, unlocked: Unlocked, key: DerivedKey) {
        let shared = Arc::clone(&self.shared);
        drop(tokio::spawn(async move {
            shared.signer.watch_unlock(unlocked, key).await;
        }));
    }

    /// Answers `ssh-unlock@skagent`: unlocks a derived key ahead of its
    /// first use, with the PIN and a touch, on a prompt that says what the
    /// unlock grants.
    async fn ssh_unlock(&self, details: &[u8]) -> Result<Extension> {
        self.age_peer(Program::Agent)?;
        let named = derived::control::decode_unlock_request(details)?;
        let (key, ticket, may_hold) = {
            let (state, _now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            let key = state.derived.named(&named)?.clone();
            let ticket = self.shared.signer.ticket_for_derived(&key).await;
            (key, ticket, state.derived.owns_file())
        };
        // The prompt and the touch end when the client leaves.
        let unlocking = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared
                .signer
                .unlock_derived(&key, ticket, may_hold, self.cli_command()),
        )
        .await;
        // An unlock that began is watched before anything else is awaited.
        let unlocking = unlocking.map(|(ends, unlocked)| {
            let now = unlocked.is_some();
            if let Some(unlocked) = unlocked {
                self.watch_unlock(unlocked, key.clone());
            }
            (ends, now)
        });
        self.derived_by(&key, unlocking.as_ref().map(|_| ())).await;
        let (ends, now) = unlocking?;
        let seconds = ends.saturating_duration_since(Instant::now()).as_secs();
        Ok(Extension {
            name: derived::control::UNLOCK_EXTENSION.to_owned(),
            details: Unparsed::from(derived::control::unlock_reply(
                derived::control::UnlockReply { seconds, now },
            )?),
        })
    }

    /// A recovery never creates a credential. Failures with a remedy have
    /// their own replies; no diagnostic text goes over the socket.
    async fn ssh_recover(&self, details: &[u8]) -> Result<Extension> {
        self.age_peer(Program::Agent)?;
        let recovery = derived::control::decode_recover_request(details)?;
        let reply = match self.recover_key(recovery).await {
            Ok(line) => derived::control::new_reply(&line)?,
            Err(error) => match errors::find::<RecoveryRefusal>(&error) {
                Some(reason) => {
                    tracing::info!(reason = %format!("{error:#}"), "recovered no SSH key");
                    reason.reply()?
                }
                None => boot_refusal(error)?,
            },
        };
        Ok(Extension {
            name: derived::control::RECOVER_EXTENSION.to_owned(),
            details: Unparsed::from(reply),
        })
    }

    /// `ssh.toml` already holds the original public key of a known or
    /// removed identity. Restoring its listing is not a test of usability.
    async fn recover_key(&self, recovery: derived::descriptor::Recovery) -> Result<String> {
        let (mut state, _now) = self.shared.state_now().await;
        ensure!(state.lock.is_none(), "the agent is locked");
        if let Some(known) = state
            .derived
            .all()
            .iter()
            .find(|known| *known.descriptor() == recovery.descriptor)
        {
            ensure!(
                recovery
                    .public
                    .as_ref()
                    .is_none_or(|public| public == known.public()),
                RecoveryRefusal::DifferentKey
            );
            return known.line();
        }
        if let Some(public) = &recovery.public {
            let removed = state
                .derived
                .removed()
                .iter()
                .find(|removed| *removed.descriptor() == recovery.descriptor);
            ensure!(
                removed.is_none_or(|removed| removed.public() == public),
                RecoveryRefusal::DifferentKey
            );
        }
        let Some(recovered) = state.derived.recover(&recovery.descriptor)? else {
            // Never known here: derived again, from its security key, and
            // checked against the line, or the one the configuration names.
            drop(state);
            let configured = self
                .shared
                .signer
                .configured_derived_key(&recovery.descriptor);
            if let (Some(line), Some(named)) = (&recovery.public, &configured) {
                ensure!(*line == named.public, RecoveryRefusal::DifferentKey);
            }
            let expected = recovery
                .public
                .or_else(|| configured.as_ref().map(|named| named.public.clone()));
            ensure!(
                !recovery.descriptor.mode.per_host() || expected.is_some(),
                RecoveryRefusal::NeedLine
            );
            let comment = recovery
                .comment
                .or_else(|| configured.and_then(|named| named.comment));
            return Box::pin(self.derive_and_note(
                Making::Recover(expected),
                recovery.descriptor,
                comment,
            ))
            .await;
        };
        let limit = self
            .shared
            .signer
            .derived_limit(state.derived.of_credential(&recovered.key()));
        self.shared
            .signer
            .limit_derived(&recovered.key(), limit)
            .await;
        drop(state);
        tracing::info!(
            fingerprint = %recovered.fingerprint(),
            descriptor = %recovered.descriptor(),
            "recovered a removed derived key"
        );
        recovered.line()
    }

    /// What the user's `known_hosts` files hold, to name hosts by their
    /// keys. Nothing without files (`SkAgent::name_hosts_from`), and
    /// nothing if they can't be read in time.
    async fn known_hosts(&self) -> KnownHosts {
        let files = Arc::clone(
            &self
                .shared
                .host_files
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        if files.is_empty() {
            return KnownHosts::default();
        }
        let reading = tokio::task::spawn_blocking(move || KnownHosts::read(&files));
        match tokio::time::timeout(HOST_NAMES_WAIT, reading).await {
            Ok(Ok(hosts)) => hosts,
            Ok(Err(error)) => {
                tracing::debug!(%error, "reading known_hosts failed: hosts keep their keys for names");
                KnownHosts::default()
            }
            Err(_elapsed) => {
                tracing::debug!(
                    "reading known_hosts takes too long: hosts keep their keys for names"
                );
                KnownHosts::default()
            }
        }
    }

    /// Answers `key-at-hand@skagent`: which of the keys asked about is on a
    /// plugged-in security key, waiting for one if none is.
    async fn key_at_hand(&self, details: &[u8]) -> Result<Extension> {
        // Through a forwarded agent, another machine could make a prompt to
        // plug in a security key appear here.
        ensure!(
            !self.bindings.is_remote(),
            "only on request from this machine, not through a forwarded agent"
        );
        let request = KeyAtHandRequest::decode(details)
            .context("decoding the request for the key at hand")?;
        let (candidates, ticket) = {
            let (mut state, now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            let mut candidates: Vec<SkIdentity> = Vec::new();
            for key in &request.keys {
                let Some(identity) = state.identities.find(key, now) else {
                    continue;
                };
                if self.visible(identity).is_ok()
                    && !candidates.iter().any(|known| known.matches(key))
                {
                    candidates.push(identity.clone());
                }
            }
            ensure!(
                !candidates.is_empty(),
                "none of the {} keys asked about is in the agent",
                request.keys.len()
            );
            (candidates, self.shared.signer.ticket())
        };
        // Waiting for a plug-in ends when the client leaves.
        let chosen = Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared.signer.key_at_hand(&candidates, &ticket),
        )
        .await?;
        let identity = candidates.get(chosen).context("the key chosen")?;
        tracing::debug!(
            fingerprint = %identity.fingerprint(),
            comment = %identity.comment(),
            asked = request.keys.len(),
            "answered with the key at hand"
        );
        Ok(Extension {
            name: KEY_AT_HAND_EXTENSION.to_owned(),
            details: Unparsed::from(
                KeyAtHandReply {
                    key: identity.key_data(),
                }
                .encode()?,
            ),
        })
    }

    async fn load_resident(&self, details: &[u8]) -> Result<Extension> {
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

    /// The command line skagent's own program on the socket for age
    /// requests was run with, for the popup: what the user typed.
    fn cli_command(&self) -> Option<skagent_popup::CommandLine> {
        match &self.channel {
            Channel::Age(peer) => peer.own_command(),
            Channel::Ssh | Channel::AgeRefused => None,
        }
    }

    /// The peer on the socket for age requests, if it runs `program`.
    fn age_peer(&self, program: Program) -> Result<&Peer> {
        match &self.channel {
            Channel::Age(peer) if peer.program() == program => Ok(peer),
            Channel::Age(_) => bail!("not asked by the program that may ask this"),
            Channel::AgeRefused => bail!("the connection was refused, see above"),
            Channel::Ssh => bail!(
                "age requests are only answered on the socket for them, not on the ssh-agent \
                 socket"
            ),
        }
    }

    /// Answers `age-unwrap@skagent`. Only a malformed request is an error;
    /// everything else is a reply that says what happened.
    async fn age_unwrap(&self, details: &[u8]) -> Result<Extension> {
        let reply = match self.age_peer(Program::Plugin) {
            Ok(peer) => {
                let request =
                    UnwrapRequest::decode(details).context("decoding the request to unwrap")?;
                let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
                let (file, directory) = peer.decrypting(home.as_deref());
                let (name, command) = peer.asking().unzip();
                let by = Requester::Program {
                    name: name.map(|name| Signer::shown_program(&name)),
                    file,
                    directory,
                    command: command.flatten(),
                };
                // Without a pidfd nobody is proven anybody's descendant.
                let membership = match peer.pidfd() {
                    Some(pinned) => {
                        self.shared
                            .signer
                            .batch_of(peer.pid(), pinned, Counted::Files)
                            .await
                    }
                    None => None,
                };
                match membership {
                    Some(Membership::UsedUp { id, number, .. }) => {
                        tracing::warn!(
                            batch = %id,
                            files = number,
                            "refused to decrypt: the batch decrypted the files it was started for"
                        );
                        UnwrapReply::Refused(Refusal::UsedUp)
                    }
                    // Boxed: a request's states make the future large.
                    Some(Membership::Running(member)) => {
                        Box::pin(self.unwrap(&request, by, Some(member))).await
                    }
                    None => Box::pin(self.unwrap(&request, by, None)).await,
                }
            }
            Err(reason) => {
                tracing::warn!(reason = %format!("{reason:#}"), "refused to decrypt");
                UnwrapReply::Refused(Refusal::NotAllowed)
            }
        };
        Ok(Extension {
            name: UNWRAP_EXTENSION.to_owned(),
            details: Unparsed::from(reply.encode()),
        })
    }

    /// Answers `age-unwrap@skagent` on the ssh-agent socket: for another
    /// machine, as far as anyone can tell. One file key for a touch, never
    /// from a batch.
    async fn forwarded_unwrap(&self, details: &[u8]) -> Result<Extension> {
        let request = UnwrapRequest::decode(details).context("decoding the request to unwrap")?;
        let (host, via) = self.bindings.forwarded_to();
        let remote = Remote {
            host,
            via,
            further: self.bindings.forwarded_between(),
        };
        // By the names the user knows the hosts' keys under, if any. This
        // machine's ssh, which forwards the agent, connected to the first;
        // what it was told to connect to says nothing about the others.
        let remote = if remote.lacks_name() {
            let asked = asked_for(
                self.client
                    .as_ref()
                    .and_then(|client| client.caller(false))
                    .as_ref(),
            );
            remote.named_by(&self.known_hosts().await, asked.as_deref())
        } else {
            remote
        };
        let Forwarded { host, via, further } = signer::popup_remote(&remote);
        let by = Requester::Forwarded { host, via, further };
        let reply = Box::pin(self.unwrap(&request, by, None)).await;
        Ok(Extension {
            name: UNWRAP_EXTENSION.to_owned(),
            details: Unparsed::from(reply.encode()),
        })
    }

    /// Decrypts for `request`: chooses the identity, has its security key
    /// derive the secret, and unwraps. For a `member` of a batch, the seed
    /// the batch keeps does it, once the first request derived it. What
    /// went wrong becomes a reply.
    async fn unwrap(
        &self,
        request: &UnwrapRequest,
        by: Requester,
        member: Option<Member>,
    ) -> UnwrapReply {
        tracing::debug!(
            names_identity = request.identity.names_keys(),
            batch = member.is_some(),
            "decryption request received"
        );
        if matches!(request.identity, skagent_age::Identity::AnyOf(_)) {
            // Boxed like `unwrap` itself: it holds a whole request's way to
            // the security key.
            return Box::pin(self.unwrap_any_of(request, by, member)).await;
        }
        let named = request.identity.recipient();
        // A member's turn is held to the end: the members that asked
        // meanwhile then find the seed this request left for the batch,
        // instead of asking for touches of their own.
        let mut turn = None;
        // Of several identities that weren't used on this machine yet, only
        // the security key's answer tells which one a request names. They
        // are tried in turn, a touch each, and each is known from then on.
        // `another`: the popup of the one tried before, which it wasn't.
        let mut another: Option<LastWord> = None;
        for _tried in 0..=MAX_IDENTITIES {
            let (identity, ticket) = match self.choose_identity(named).await {
                Ok(chosen) => chosen,
                Err(refusal) => {
                    let Some(last_word) = another else {
                        return UnwrapReply::Refused(refusal);
                    };
                    // Nothing is left that could be the one named.
                    last_word.failed(Failure::AnotherIdentity);
                    return UnwrapReply::Refused(Refusal::AnotherIdentity);
                }
            };
            if let Some(member) = &member {
                let served = if turn.is_none() {
                    match self.turn_in_batch(member, &identity, request).await {
                        Ok(taken) => {
                            turn = Some(taken);
                            None
                        }
                        Err(reply) => Some(reply),
                    }
                } else {
                    self.unwrap_in_batch(member, &identity, request).await
                };
                if let Some(reply) = served {
                    if let Some(last_word) = another {
                        match &reply {
                            UnwrapReply::FileKey(_) => last_word.done(),
                            UnwrapReply::NoMatch => last_word.failed(Failure::NotForIdentity),
                            UnwrapReply::Refused(_) => last_word.failed(Failure::Other),
                        }
                    }
                    return reply;
                }
            }
            let unwrapped = Box::pin(self.unwrap_with(
                &identity,
                &ticket,
                request,
                by.clone(),
                member.as_ref(),
                another.take(),
            ))
            .await;
            match unwrapped {
                Ok(Unwrapped::Reply(reply)) => return reply,
                Ok(Unwrapped::Another(last_word)) => another = Some(*last_word),
                // Only for identities of several keys, which don't come here.
                Ok(Unwrapped::Nothing(last_word)) => {
                    last_word.failed(Failure::NotForIdentity);
                    return UnwrapReply::NoMatch;
                }
                Err(error) => {
                    let refusal = refusal_of(&error, &ticket);
                    tracing::warn!(
                        reason = %format!("{error:#}"),
                        ?refusal,
                        "refused to decrypt"
                    );
                    return UnwrapReply::Refused(refusal);
                }
            }
        }
        // Every try makes one identity known, so there are never this many.
        tracing::warn!("refused to decrypt: tried more identities than there are");
        UnwrapReply::Refused(Refusal::Failed)
    }

    /// The age identity a request is for, and the ticket that authorizes
    /// it, taken under the state lock like a signature's.
    async fn choose_identity(
        &self,
        named: Option<&Recipient>,
    ) -> Result<(AgeIdentity, SigningTicket), Refusal> {
        let refused = |not_chosen: NotChosen| {
            tracing::warn!(reason = %not_chosen, "refused to decrypt");
            match not_chosen {
                NotChosen::NoIdentity => Refusal::NoIdentity,
                NotChosen::Ambiguous => Refusal::Ambiguous,
            }
        };
        let locked = || {
            tracing::warn!(reason = "the agent is locked", "refused to decrypt");
            Refusal::Locked
        };
        let known = {
            let (state, _now) = self.shared.state_now().await;
            if state.lock.is_some() {
                return Err(locked());
            }
            match state.age.choose(named, |_| false) {
                Ok(identity) => {
                    let ticket = self.shared.signer.ticket_for_age(&identity).await;
                    return Ok((identity, ticket));
                }
                Err(NotChosen::NoIdentity) => return Err(refused(NotChosen::NoIdentity)),
                Err(NotChosen::Ambiguous) => state.age.all().to_vec(),
            }
        };
        // Several fit. Which security keys are plugged in may ask the
        // devices, so not under the state lock.
        let keys: Vec<_> = known.iter().map(AgeIdentity::key).collect();
        let presence = self.shared.signer.presence(&keys).await;
        let present: Vec<&AgeIdentity> = known
            .iter()
            .zip(&presence)
            .filter(|(_, presence)| **presence == Presence::Present)
            .map(|(identity, _)| identity)
            .collect();
        let (state, _now) = self.shared.state_now().await;
        if state.lock.is_some() {
            return Err(locked());
        }
        let identity = state
            .age
            .choose(named, |identity| present.contains(&identity))
            .map_err(refused)?;
        let ticket = self.shared.signer.ticket_for_age(&identity).await;
        Ok((identity, ticket))
    }

    /// Answers `request` from the seed `member`'s batch keeps for
    /// `identity`: that is the `Err`, the reply. Without a seed, waits for
    /// the member's turn to derive one, and returns it if there is still
    /// none then.
    async fn turn_in_batch(
        &self,
        member: &Member,
        identity: &AgeIdentity,
        request: &UnwrapRequest,
    ) -> Result<OwnedMutexGuard<()>, UnwrapReply> {
        if let Some(reply) = self.unwrap_in_batch(member, identity, request).await {
            return Err(reply);
        }
        let turn = self.take_turn(member).await?;
        match self.unwrap_in_batch(member, identity, request).await {
            Some(reply) => Err(reply),
            None => Ok(turn),
        }
    }

    /// Waits for `member`'s turn to derive a seed for its batch: another
    /// member may be at the security key right now. Only this wait ends
    /// when the client leaves.
    async fn take_turn(&self, member: &Member) -> Result<OwnedMutexGuard<()>, UnwrapReply> {
        let waiting = Arc::clone(&member.turn).lock_owned();
        Hangup::unless_closed(self.hangup.as_ref(), async { Ok(waiting.await) })
            .await
            .map_err(|error| {
                tracing::warn!(reason = %format!("{error:#}"), "refused to decrypt");
                UnwrapReply::Refused(Refusal::Cancelled)
            })
    }

    /// Decrypts for `request`, whose identity names several keys, any of
    /// which will do ([`skagent_age::Identity::AnyOf`]). The agent's
    /// identities it could be ([`AgeIdentities::candidates`]): for a batch's
    /// member those whose seed the batch keeps, without a touch; then the
    /// first in its order whose security key is plugged in, a touch each,
    /// until one opens the file; then any of the others, asked for in the
    /// same popup and taken as it is plugged in. An identity that opens
    /// nothing, or turns out not to be named, hands its popup on to the
    /// next.
    async fn unwrap_any_of(
        &self,
        request: &UnwrapRequest,
        by: Requester,
        member: Option<Member>,
    ) -> UnwrapReply {
        let mut tries = Tries::default();
        let mut turn = None;
        // Every round tries one identity, or takes the batch's turn once.
        for _round in 0..=MAX_IDENTITIES.saturating_add(1) {
            let (candidates, waiting) = match self.candidates_for(request, &tries).await {
                Ok(found) => found,
                Err(reply) => return reply,
            };
            if candidates.is_empty() {
                return tries.end();
            }
            if let Some(member) = &member {
                match self
                    .serve_from_kept_seeds(member, &candidates, request, &mut tries)
                    .await
                {
                    Kept::Answered(reply) => return reply,
                    // What the batch kept was tried: look again what is left.
                    Kept::Tried => continue,
                    Kept::Nothing => {}
                }
                if turn.is_none() {
                    match self.take_turn(member).await {
                        Ok(taken) => turn = Some(taken),
                        Err(reply) => return reply,
                    }
                    // Another member may have left a seed meanwhile.
                    continue;
                }
            }
            let pool: Vec<Candidate> = candidates.iter().map(Signer::age_candidate).collect();
            let before = tries.another.take();
            let touched = before.as_ref().is_some_and(LastWord::touched);
            let follows = before.and_then(LastWord::into_session);
            // What the popup says if no key comes.
            let asked = Signer::age_request(by.clone());
            let picked = Hangup::unless_closed(
                self.hangup.as_ref(),
                self.shared
                    .signer
                    .any_at_hand(&pool, &waiting, follows, asked),
            )
            .await;
            let (identity, session) = match picked {
                Ok((index, session)) => match candidates.get(index) {
                    Some(identity) => (identity.clone(), session),
                    None => return refused(&anyhow!("chose an identity that isn't there"), None),
                },
                Err(error) => return refused(&error, Some(&waiting)),
            };
            // Authorized like any request for this identity, under the lock.
            let ticket = {
                let (state, _now) = self.shared.state_now().await;
                if state.lock.is_some() {
                    tracing::warn!(reason = "the agent is locked", "refused to decrypt");
                    return UnwrapReply::Refused(Refusal::Locked);
                }
                self.shared.signer.ticket_for_age(&identity).await
            };
            let (key, shown) = Signer::age_popup(&identity, by.clone());
            let follows = LastWord::open(session, key, shown, touched);
            let unwrapped = Box::pin(self.unwrap_with(
                &identity,
                &ticket,
                request,
                by.clone(),
                member.as_ref(),
                Some(follows),
            ))
            .await;
            tries.tried.push(identity.credential().clone());
            match unwrapped {
                Ok(Unwrapped::Reply(reply)) => return reply,
                Ok(Unwrapped::Another(last_word)) => tries.another = Some(*last_word),
                Ok(Unwrapped::Nothing(last_word)) => {
                    tries.opened_nothing = true;
                    tries.another = Some(*last_word);
                }
                Err(error) => return refused(&error, Some(&ticket)),
            }
        }
        refused(&anyhow!("tried more identities than there are"), None)
    }

    /// The identities `request` (of several keys) could still be, and a
    /// ticket to wait for one with, under the state lock.
    async fn candidates_for(
        &self,
        request: &UnwrapRequest,
        tries: &Tries,
    ) -> Result<(Vec<AgeIdentity>, SigningTicket), UnwrapReply> {
        let (state, _now) = self.shared.state_now().await;
        if state.lock.is_some() {
            tracing::warn!(reason = "the agent is locked", "refused to decrypt");
            return Err(UnwrapReply::Refused(Refusal::Locked));
        }
        let candidates = state
            .age
            .candidates(&request.identity)
            .into_iter()
            .filter(|candidate| !tries.tried.contains(candidate.credential()))
            .collect();
        Ok((candidates, self.shared.signer.ticket()))
    }

    /// What `member`'s batch answers `request` with, from the seeds it keeps
    /// for any of `candidates`.
    async fn serve_from_kept_seeds(
        &self,
        member: &Member,
        candidates: &[AgeIdentity],
        request: &UnwrapRequest,
        tries: &mut Tries,
    ) -> Kept {
        let mut kept = Kept::Nothing;
        for candidate in candidates {
            match self.unwrap_in_batch(member, candidate, request).await {
                None => {}
                // Kept, and not for this file or this line.
                Some(UnwrapReply::NoMatch | UnwrapReply::Refused(Refusal::AnotherIdentity)) => {
                    tries.tried.push(candidate.credential().clone());
                    tries.opened_nothing = true;
                    kept = Kept::Tried;
                }
                Some(reply) => {
                    if let Some(last_word) = tries.another.take() {
                        match &reply {
                            UnwrapReply::FileKey(_) => last_word.done(),
                            _ => last_word.failed(Failure::Other),
                        }
                    }
                    return Kept::Answered(reply);
                }
            }
        }
        kept
    }

    /// What the batch `member` belongs to answers `request` from the seed
    /// it keeps for `identity`, without the security key. `None` if it
    /// keeps none (yet, or any more): then the request is an ordinary one.
    async fn unwrap_in_batch(
        &self,
        member: &Member,
        identity: &AgeIdentity,
        request: &UnwrapRequest,
    ) -> Option<UnwrapReply> {
        let served = self
            .shared
            .signer
            .unwrap_in_batch(
                member.id,
                &identity.key_id(),
                &request.identity,
                &request.stanzas,
            )
            .await;
        match served {
            Ok(Served::NotKept) => None,
            Ok(Served::FileKey(file_key)) => {
                tracing::info!(
                    identity = %identity.recipient().map(Recipient::abbreviated).unwrap_or_default(),
                    batch = %member.id,
                    command = %member.command,
                    stanzas = request.stanzas.len(),
                    matched = file_key.is_some(),
                    "decrypted in a batch, without a touch"
                );
                Some(file_key.map_or(UnwrapReply::NoMatch, UnwrapReply::FileKey))
            }
            Ok(Served::AnotherIdentity) => {
                tracing::warn!(
                    batch = %member.id,
                    "refused to decrypt: the batch's identity is another one than the one named"
                );
                Some(UnwrapReply::Refused(Refusal::AnotherIdentity))
            }
            Ok(Served::UsedUp) => {
                tracing::warn!(
                    batch = %member.id,
                    "refused to decrypt: the batch decrypted the files it was started for"
                );
                Some(UnwrapReply::Refused(Refusal::UsedUp))
            }
            Err(error) => {
                tracing::warn!(
                    reason = %format!("{error:#}"),
                    batch = %member.id,
                    "refused to decrypt"
                );
                Some(UnwrapReply::Refused(Refusal::Failed))
            }
        }
    }

    /// Has `identity`'s security key derive its secret, and unwraps with
    /// it. `follows`: the popup of the identity tried right before, which
    /// wasn't the one named.
    async fn unwrap_with(
        &self,
        identity: &AgeIdentity,
        ticket: &SigningTicket,
        request: &UnwrapRequest,
        by: Requester,
        member: Option<&Member>,
        follows: Option<LastWord>,
    ) -> Result<Unwrapped> {
        let purpose = match member {
            Some(member) => format!(
                "start the batch {} for \"{}\"",
                member.id,
                display::shown(&member.command, MAX_COMMAND_CHARS)
            ),
            None => decryption_purpose(&by),
        };
        // Only the device work is cut short when the client leaves.
        let (derived, last_word) = Box::pin(Hangup::unless_closed(
            self.hangup.as_ref(),
            self.shared
                .signer
                .derive(identity, by, member.map(Offer::of), ticket.clone(), follows),
        ))
        .await?;
        // Only now is it known what the touch was good for.
        let starting = member.map(|member| Starting {
            member,
            granted: last_word.granted(),
        });
        match self
            .open_with(identity, ticket, request, starting, derived, &purpose)
            .await
        {
            Ok(Opened::FileKey(file_key, started)) => {
                let mut last_word = last_word;
                last_word.granting(started);
                last_word.done();
                Ok(Unwrapped::Reply(UnwrapReply::FileKey(file_key)))
            }
            // Another of the keys an identity names may be the file's.
            Ok(Opened::Nothing) if matches!(request.identity, skagent_age::Identity::AnyOf(_)) => {
                Ok(Unwrapped::Nothing(Box::new(last_word)))
            }
            Ok(Opened::Nothing) => {
                last_word.failed(Failure::NotForIdentity);
                Ok(Unwrapped::Reply(UnwrapReply::NoMatch))
            }
            Ok(Opened::AnotherIdentity) => Ok(Unwrapped::Another(Box::new(last_word))),
            Err(error) => {
                last_word.failed(Failure::Other);
                Err(error)
            }
        }
    }

    /// What the answer of `identity`'s security key opens of `request`.
    /// The identity's recipient is known from then on. `starting`: the
    /// request is a batch's first, whose seed the batch keeps if the user
    /// saw that.
    async fn open_with(
        &self,
        identity: &AgeIdentity,
        ticket: &SigningTicket,
        request: &UnwrapRequest,
        starting: Option<Starting<'_>>,
        derived: Derived,
        purpose: &str,
    ) -> Result<Opened> {
        // Checked against what is known of the identity: see `DeriveJob`.
        let Derived {
            seed,
            recipient,
            device,
        } = derived;
        {
            let (mut state, _now) = self.shared.state_now().await;
            ensure!(
                state.lock.is_none(),
                "the agent was locked during the decryption"
            );
            ticket.check()?;
            ensure!(
                state.age.derived(identity.credential(), &recipient),
                AnswerMismatch::Recipient
            );
        }
        // The identity named is checked before any stanza is tried.
        if !request.identity.accepts(&recipient) {
            tracing::info!(
                derived = %recipient.abbreviated(),
                "this age identity of the security key is another one than the one named; it is \
                 known from now on"
            );
            return Ok(Opened::AnotherIdentity);
        }
        let unwrapped = seed.unwrap(&request.stanzas)?;
        // What the popup's last screen says the batch now does.
        let mut started = None;
        if let Some(Starting { member, granted }) = starting {
            // The user agreed to the batch with this request's touch, if
            // they saw that it starts one.
            let kept = self
                .shared
                .signer
                .keep_seed(
                    SeedForBatch {
                        batch: member.id,
                        key: identity.key_id(),
                        seed: &seed,
                        recipient: recipient.clone(),
                        device,
                    },
                    ticket,
                    BatchOutcome {
                        decrypted: unwrapped.is_some(),
                        granted,
                    },
                )
                .await?;
            if kept {
                started = Some(Offer::of(member).shown());
                tracing::info!(
                    identity = %recipient.abbreviated(),
                    batch = %member.id,
                    command = %member.command,
                    seconds = member.remaining.as_secs(),
                    memory = ?skagent_secret::strongest_backend(),
                    "the batch started: its command's further decryptions with this identity \
                     need no touch"
                );
            } else if !granted {
                tracing::info!(
                    batch = %member.id,
                    "nothing showed that this touch starts the batch: further decryptions take a \
                     touch each"
                );
            } else if unwrapped.is_none() {
                tracing::info!(
                    batch = %member.id,
                    "the file isn't for this identity: the batch keeps nothing of this touch, and \
                     the next decryption takes one"
                );
            } else {
                tracing::info!(
                    batch = %member.id,
                    "the batch is over, or nothing can be kept right now: further decryptions \
                     take a touch each"
                );
            }
        }
        drop(seed);
        ticket.check()?;
        tracing::info!(
            identity = %recipient.abbreviated(),
            %purpose,
            stanzas = request.stanzas.len(),
            matched = unwrapped.is_some(),
            "decrypted"
        );
        Ok(unwrapped.map_or(Opened::Nothing, |file_key| {
            Opened::FileKey(file_key, started)
        }))
    }

    /// Answers `age-new@skagent`: creates an identity on a security key and
    /// returns its recipient.
    async fn age_new(&self, details: &[u8]) -> Result<Extension> {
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
    async fn age_batch(&mut self, details: &[u8]) -> Result<Extension> {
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
    async fn age_list(&self, details: &[u8]) -> Result<Extension> {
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
    async fn list(&self, details: &[u8]) -> Result<Extension> {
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

    async fn lock_with(&self, mut passphrase: String) -> Result<()> {
        let stored = Self::store_passphrase(passphrase.as_bytes());
        passphrase.zeroize();
        let stored = stored?;

        let (mut state, _now) = self.shared.state_now().await;
        if state.lock.is_some() {
            bail!("the agent is already locked");
        }
        state.lock = Some(stored);
        let forgotten = self.shared.signer.forget_all().await;
        drop(state);
        tracing::info!(forgotten_pins = forgotten, "agent locked");
        Ok(())
    }

    async fn unlock_with(&self, mut passphrase: String) -> Result<()> {
        // Serializes all attempts, including their penalty wait.
        let _attempt = self.shared.unlock_attempts.lock().await;

        let penalty = {
            let (mut state, _now) = self.shared.state_now().await;
            let Some(stored) = &state.lock else {
                passphrase.zeroize();
                bail!("the agent is not locked");
            };
            let matches = !passphrase.is_empty() && stored.constant_time_eq(passphrase.as_bytes());
            passphrase.zeroize();
            if matches {
                state.lock = None;
                state.failed_unlocks = 0;
                tracing::info!("agent unlocked");
                return Ok(());
            }
            state.failed_unlocks = state
                .failed_unlocks
                .saturating_add(1)
                .min(UNLOCK_DELAY_MAX_STEPS);
            UNLOCK_DELAY_STEP.saturating_mul(state.failed_unlocks)
        };
        tokio::time::sleep(penalty).await;
        bail!(
            "wrong passphrase (waited {:.1} s before answering)",
            penalty.as_secs_f64()
        )
    }

    fn store_passphrase(passphrase: &[u8]) -> Result<SecretBuffer> {
        if passphrase.is_empty() {
            bail!("an empty lock passphrase is not allowed");
        }
        SecretBuffer::from_slice(passphrase).context("storing the lock passphrase in locked memory")
    }
}

impl AgentSession {
    /// What the socket for age requests answers to an extension.
    async fn age_extension(
        &mut self,
        extension: &Extension,
    ) -> Result<Option<Extension>, AgentError> {
        let details = extension.details.as_ref();
        let answered = match extension.name.as_str() {
            QUERY_EXTENSION => {
                return Extension::new_message(QueryResponse {
                    extensions: AGE_EXTENSIONS.iter().map(|&name| name.to_owned()).collect(),
                })
                .map(Some)
                .map_err(|error| refuse("answering a query", &anyhow!("{error}")));
            }
            UNWRAP_EXTENSION => self.age_unwrap(details).await,
            NEW_EXTENSION => self.age_new(details).await,
            LIST_EXTENSION => self.age_list(details).await,
            BATCH_EXTENSION => self.age_batch(details).await,
            derived::control::NEW_EXTENSION => self.ssh_new(details).await,
            derived::control::RECOVER_EXTENSION => self.ssh_recover(details).await,
            derived::control::UNLOCK_EXTENSION => Box::pin(self.ssh_unlock(details)).await,
            listing::EXTENSION => self.list(details).await,
            SESSION_BIND_EXTENSION => {
                // ssh binds the connections it forwards. None of skagent's
                // programs does: this one is relayed, and gets nothing more.
                self.channel = Channel::AgeRefused;
                Err(anyhow!(
                    "the connection is bound to an SSH session, so it is forwarded; the socket \
                     for age requests only answers this machine"
                ))
            }
            other => Err(anyhow!(
                "the socket for age requests doesn't know {other:?}"
            )),
        };
        answered
            .map(Some)
            .map_err(|reason| refuse("an age request", &reason))
    }
}

/// What a security key's answer for an identity opened of a request.
enum Opened {
    /// One of the file's stanzas: the file key, and what the batch the
    /// request started does now, as the popup's last screen says it.
    FileKey(FileKey, Option<skagent_popup::Grant>),
    /// None of them.
    Nothing,
    /// Nothing was tried: the identity is another one than the one the
    /// request names.
    AnotherIdentity,
}

/// What a decryption with an identity of several keys went through.
#[derive(Default)]
struct Tries {
    /// The identities asked so far, one way or another.
    tried: Vec<AgeCredential>,
    /// An identity the request names was asked, and opened nothing.
    opened_nothing: bool,
    /// The popup of the identity tried last, still open.
    another: Option<LastWord>,
}

impl Tries {
    /// The answer once no identity is left to try: the file isn't for any
    /// of the keys, or none of them is the agent's.
    fn end(self) -> UnwrapReply {
        if self.opened_nothing {
            if let Some(last_word) = self.another {
                last_word.failed(Failure::NotForIdentity);
            }
            UnwrapReply::NoMatch
        } else {
            if let Some(last_word) = self.another {
                last_word.failed(Failure::AnotherIdentity);
            }
            tracing::warn!(
                reason = "none of the keys the identity names is one of this agent's",
                "refused to decrypt"
            );
            UnwrapReply::Refused(Refusal::NoIdentity)
        }
    }
}

/// What a batch's kept seeds did with a request.
enum Kept {
    /// The answer.
    Answered(UnwrapReply),
    /// Some were tried, and opened nothing.
    Tried,
    /// The batch keeps none of the identities.
    Nothing,
}

/// A decryption refused for `error`, logged; `ticket`: the request's, if it
/// has one, which tells a cancel from a failure.
fn refused(error: &anyhow::Error, ticket: Option<&SigningTicket>) -> UnwrapReply {
    let refusal = ticket.map_or(Refusal::Failed, |ticket| refusal_of(error, ticket));
    tracing::warn!(reason = %format!("{error:#}"), ?refusal, "refused to decrypt");
    UnwrapReply::Refused(refusal)
}

/// The host ssh was told to connect to, as far as the process list tells.
fn asked_for(caller: Option<&skagent_popup::Caller>) -> Option<String> {
    caller
        .and_then(|caller| caller.destination.as_deref())
        .and_then(known_hosts::host_of)
}

/// How one identity's part of a decryption ended.
enum Unwrapped {
    /// With an answer for the requester.
    Reply(UnwrapReply),
    /// The security key's answer made it another identity than the one the
    /// request names. Its popup is still open, without a last word.
    Another(Box<LastWord>),
    /// The identity is one the request names (one of several), and opens
    /// none of the file's stanzas. Its popup is still open, without a last
    /// word, for the next.
    Nothing(Box<LastWord>),
}

/// A batch's first request, whose touch starts it.
struct Starting<'a> {
    member: &'a Member,
    /// The user saw that the touch starts the batch.
    granted: bool,
}

/// Why a decryption that failed with `error` is refused, as far as the
/// requester is told.
fn refusal_of(error: &anyhow::Error, ticket: &SigningTicket) -> Refusal {
    if cancelled_in_popup(error) || declined(error) || ticket.check().is_err() {
        return Refusal::Cancelled;
    }
    let not_plugged_in = errors::has::<NotPluggedIn>(error);
    if errors::has::<UsedUp>(error) {
        return Refusal::UsedUp;
    }
    match error_kind(error) {
        Some(ErrorKind::Cancelled) => Refusal::Cancelled,
        Some(ErrorKind::TouchTimeout) => Refusal::TimedOut,
        _ if not_plugged_in => Refusal::TimedOut,
        _ => Refusal::Failed,
    }
}

/// The ssh-agent protocol, for [`SshSession`]: only the ssh-agent socket
/// reaches these.
impl AgentSession {
    async fn ssh_list(&mut self) -> Result<Vec<Identity>, AgentError> {
        let (visible, derived): (Vec<SkIdentity>, Vec<DerivedKey>) = {
            let (mut state, now) = self.shared.state_now().await;
            if state.lock.is_some() {
                return Ok(Vec::new());
            }
            let visible = state
                .identities
                .identities(now)
                .iter()
                .filter(|identity| self.visible(identity).is_ok())
                .cloned()
                .collect();
            let derived = state
                .derived
                .all()
                .iter()
                .filter(|key| self.derived_visible(key).is_ok())
                .cloned()
                .collect();
            (visible, derived)
        };
        // Unlocked ones first: of two keys a server accepts, ssh takes the
        // first, and an unlocked key asks for nothing. Then the keys on a
        // plugged-in security key, derived or not; of keys placed alike, the
        // sk keys first.
        let held = self
            .shared
            .signer
            .unlocked_among(&derived, self.bindings.reach())
            .await;
        let (held, derived): (Vec<DerivedKey>, Vec<DerivedKey>) = derived
            .into_iter()
            .partition(|key| held.contains(&key.key_id()));
        // Not under the state lock: placing the keys may ask the devices.
        let started = Instant::now();
        let placed = visible
            .iter()
            .map(|identity| (signer::credential_key(identity), identity.identity()))
            .chain(derived.iter().map(|key| (key.key(), key.identity())))
            .collect();
        let ordered = self.shared.signer.present_first(placed).await;
        tracing::debug!(
            keys = ordered.len(),
            duration_ms = crate::logging::millis(started.elapsed()),
            "listed the keys, those on a plugged-in security key first"
        );
        let listed = held
            .iter()
            .map(DerivedKey::identity)
            .chain(ordered)
            .collect();
        // ssh takes no listing beyond its limit, and then no key at all.
        let (listed, left_out): (Vec<Identity>, usize) = crate::frames::fitting(listed);
        self.offered.listed(
            listed
                .iter()
                .filter_map(|identity| match &identity.credential {
                    PublicCredential::Key(key) => Some(key.clone()),
                    PublicCredential::Cert(_) => None,
                })
                .collect(),
        );
        if left_out > 0 {
            tracing::warn!(
                left_out,
                listed = listed.len(),
                "left keys out of the listing, the last ones in its order: ssh reads 256 KiB of \
                 it at most, and nothing beyond"
            );
        }
        Ok(listed)
    }

    async fn ssh_sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        if let PublicCredential::Key(key) = &request.credential {
            self.offered.asked(key);
        }
        let signed = Box::pin(self.sign_with(&request)).await;
        // Esc during a login: none of its later requests waits again.
        if signed.as_ref().is_err_and(cancelled_in_popup) && !self.offered.declined() {
            self.offered.decline();
            tracing::debug!("cancelled in the popup: this connection's requests wait no more");
        }
        signed.map_err(|reason| refuse("signature request", &reason))
    }

    async fn ssh_add(&mut self, identity: AddIdentity) -> Result<(), AgentError> {
        self.add(identity, AcceptedConstraints::default())
            .await
            .map_err(|reason| refuse("adding a key", &reason))
    }

    async fn ssh_add_constrained(
        &mut self,
        request: AddIdentityConstrained,
    ) -> Result<(), AgentError> {
        let added = match evaluate_constraints(&request.constraints) {
            Ok(accepted) => self.add(request.identity, accepted).await,
            Err(reason) => Err(reason),
        };
        added.map_err(|reason| refuse("adding a key", &reason))
    }

    async fn ssh_remove(&mut self, identity: RemoveIdentity) -> Result<(), AgentError> {
        self.remove(&identity.credential)
            .await
            .map_err(|reason| refuse("removing a key", &reason))
    }

    async fn ssh_remove_all(&mut self) -> Result<(), AgentError> {
        let (mut state, now) = self.shared.state_now().await;
        if state.lock.is_some() {
            return Err(refuse("removing all keys", &anyhow!("the agent is locked")));
        }
        // What is held goes first, whatever comes of the rest: every PIN,
        // batch and unlock. Then the derived keys: if their removal can't be
        // written down, no key is removed.
        let forgotten = self.shared.signer.forget_all().await;
        let derived = state
            .derived
            .remove_all()
            .map_err(|reason| refuse("removing all keys", &reason))?;
        let credentials: Vec<CredentialKey> = state
            .identities
            .identities(now)
            .iter()
            .map(signer::credential_key)
            .chain(derived.iter().map(DerivedKey::key))
            .collect();
        let removed = state.identities.clear();
        self.shared.signer.remove_all(&credentials).await;
        drop(state);
        tracing::info!(
            removed,
            derived = derived.len(),
            forgotten_pins = forgotten,
            "removed all keys; `skagent ssh recover` brings back a derived one"
        );
        Ok(())
    }

    async fn ssh_extension(
        &mut self,
        extension: Extension,
    ) -> Result<Option<Extension>, AgentError> {
        // Processed while locked too, like OpenSSH: binding a new forwarded
        // connection must work before the agent is unlocked.
        if extension.name == SESSION_BIND_EXTENSION {
            return match self.bindings.bind(extension.details.as_ref()) {
                Ok(Bound::New { forwarding }) => {
                    tracing::debug!(
                        hops = self.bindings.len(),
                        forwarding,
                        "bound the connection to an SSH session"
                    );
                    Ok(None)
                }
                Ok(Bound::AlreadyBound) => Ok(None),
                Err(reason) => {
                    // Destination-constrained keys stay off this connection.
                    tracing::warn!(
                        reason = %format!("{reason:#}"),
                        "refused to bind a connection to its SSH session"
                    );
                    Err(AgentError::ExtensionFailure)
                }
            };
        }
        let age_forwarding = self.shared.age_forwarding.load(Ordering::SeqCst);
        if extension.name == QUERY_EXTENSION {
            return Extension::new_message(QueryResponse {
                extensions: SUPPORTED_EXTENSIONS
                    .iter()
                    .copied()
                    .chain(age_forwarding.then_some(UNWRAP_EXTENSION))
                    .map(str::to_owned)
                    .collect(),
            })
            .map(Some)
            .map_err(|error| refuse("answering a query", &anyhow!("{error}")));
        }
        // The one age request this socket takes, and only if told to.
        if extension.name == UNWRAP_EXTENSION && age_forwarding {
            return self
                .forwarded_unwrap(extension.details.as_ref())
                .await
                .map(Some)
                .map_err(|reason| refuse("a forwarded age request", &reason));
        }
        if extension.name == FORGET_PINS_EXTENSION {
            // Through a forwarded agent, another machine could evict the
            // PINs right before asking for a signature, and so make a PIN
            // prompt appear here when it chooses.
            if self.bindings.is_remote() {
                return Err(refuse(
                    "forgetting PINs",
                    &anyhow!("only on request from this machine, not through an SSH connection"),
                ));
            }
            let forgotten = self.shared.signer.forget_all().await;
            tracing::info!(forgotten, reason = "forget request", "dropped cached PINs");
            return Ok(None);
        }
        if extension.name == LOAD_KEYS_EXTENSION {
            return self
                .load_resident(extension.details.as_ref())
                .await
                .map(Some)
                .map_err(|reason| refuse("loading resident keys", &reason));
        }
        if extension.name == KEY_AT_HAND_EXTENSION {
            return self
                .key_at_hand(extension.details.as_ref())
                .await
                .map(Some)
                .map_err(|reason| refuse("finding the key at hand", &reason));
        }
        tracing::debug!(name = %extension.name, "unsupported extension");
        Err(AgentError::Failure)
    }

    async fn lock_agent(&mut self, passphrase: String) -> Result<(), AgentError> {
        self.lock_with(passphrase)
            .await
            .map_err(|reason| refuse("locking the agent", &reason))
    }

    async fn unlock_agent(&mut self, passphrase: String) -> Result<(), AgentError> {
        self.unlock_with(passphrase)
            .await
            .map_err(|reason| refuse("unlocking the agent", &reason))
    }
}

/// A connection to the ssh-agent socket: the ssh-agent protocol and
/// skagent's extensions to it. Nothing of the socket for age requests is
/// reachable from here but the one forwarded request `--age-forwarding`
/// allows.
#[derive(Debug)]
pub struct SshSession(AgentSession);

#[async_trait]
impl Session for SshSession {
    /// A message of a type the protocol doesn't know is answered with
    /// `FAILURE` (RFC 9987 5.1), the library's default, and without its
    /// error in the log: `ssh-add -D` still sends SSH1's
    /// `REMOVE_ALL_RSA_IDENTITIES` (9) after the real request.
    async fn unknown_message(
        &mut self,
        message_type: u8,
        _payload: Unparsed,
    ) -> Result<Option<Response>, AgentError> {
        tracing::debug!(
            message_type,
            "answered a message of an unknown type with FAILURE"
        );
        Ok(None)
    }

    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        self.0.ssh_list().await
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        self.0.ssh_sign(request).await
    }

    async fn add_identity(&mut self, identity: AddIdentity) -> Result<(), AgentError> {
        self.0.ssh_add(identity).await
    }

    async fn add_identity_constrained(
        &mut self,
        request: AddIdentityConstrained,
    ) -> Result<(), AgentError> {
        self.0.ssh_add_constrained(request).await
    }

    async fn remove_identity(&mut self, identity: RemoveIdentity) -> Result<(), AgentError> {
        self.0.ssh_remove(identity).await
    }

    async fn remove_all_identities(&mut self) -> Result<(), AgentError> {
        self.0.ssh_remove_all().await
    }

    async fn extension(&mut self, extension: Extension) -> Result<Option<Extension>, AgentError> {
        self.0.ssh_extension(extension).await
    }

    async fn lock(&mut self, passphrase: String) -> Result<(), AgentError> {
        self.0.lock_agent(passphrase).await
    }

    async fn unlock(&mut self, passphrase: String) -> Result<(), AgentError> {
        self.0.unlock_agent(passphrase).await
    }
}

/// A connection to the socket for age requests: skagent's extensions for
/// its own programs, each answered only to the program that may ask it.
/// The ssh-agent protocol is refused here, by type: these methods reach
/// none of it.
#[derive(Debug)]
pub struct AgeSession(AgentSession);

/// What the socket for age requests answers to the ssh-agent protocol.
fn refused_on_age_socket(request: &str) -> AgentError {
    refuse(
        request,
        &anyhow!("the socket for age requests answers nothing else"),
    )
}

#[async_trait]
impl Session for AgeSession {
    /// A message of a type the protocol doesn't know is answered with
    /// `FAILURE` (RFC 9987 5.1), the library's default, and without its
    /// error in the log: `ssh-add -D` still sends SSH1's
    /// `REMOVE_ALL_RSA_IDENTITIES` (9) after the real request.
    async fn unknown_message(
        &mut self,
        message_type: u8,
        _payload: Unparsed,
    ) -> Result<Option<Response>, AgentError> {
        tracing::debug!(
            message_type,
            "answered a message of an unknown type with FAILURE"
        );
        Ok(None)
    }

    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        Err(refused_on_age_socket("listing keys"))
    }

    async fn sign(&mut self, _request: SignRequest) -> Result<Signature, AgentError> {
        Err(refused_on_age_socket("signature request"))
    }

    async fn add_identity(&mut self, _identity: AddIdentity) -> Result<(), AgentError> {
        Err(refused_on_age_socket("adding a key"))
    }

    async fn add_identity_constrained(
        &mut self,
        _request: AddIdentityConstrained,
    ) -> Result<(), AgentError> {
        Err(refused_on_age_socket("adding a key"))
    }

    async fn remove_identity(&mut self, _identity: RemoveIdentity) -> Result<(), AgentError> {
        Err(refused_on_age_socket("removing a key"))
    }

    async fn remove_all_identities(&mut self) -> Result<(), AgentError> {
        Err(refused_on_age_socket("removing all keys"))
    }

    async fn extension(&mut self, extension: Extension) -> Result<Option<Extension>, AgentError> {
        self.0.age_extension(&extension).await
    }

    async fn lock(&mut self, _passphrase: String) -> Result<(), AgentError> {
        Err(refused_on_age_socket("locking the agent"))
    }

    async fn unlock(&mut self, _passphrase: String) -> Result<(), AgentError> {
        Err(refused_on_age_socket("unlocking the agent"))
    }
}
