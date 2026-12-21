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

mod decrypt;
mod derived_keys;
mod inventory;
mod ssh;
use ssh::SshSession;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use async_trait::async_trait;
use skagent_age::wire::{
    self, BATCH_EXTENSION, LIST_EXTENSION, ListReply, NEW_EXTENSION, NewReply, Refusal,
    UNWRAP_EXTENSION, UnwrapReply, UnwrapRequest,
};
use skagent_age::{FileKey, Recipient, RecipientHash};
use skagent_control::batch::{BatchReply, BatchRequest};
use skagent_fido::{AGE_USER_ID_BYTES, AgeCredential};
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
use crate::bindings::Presence;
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
use crate::signer::{
    self, BatchOutcome, Candidate, Connection, Create, Derived, LastWord, MadeAs, Making, NewGrant,
    NoCredentialOn, Offer, SeedForBatch, Signer, Signing, SigningTicket, decryption_purpose,
};
use crate::socket::PeerCheckedListener;
use skagent_core::batch::{BatchId, Command, Counted, Member, Membership, Numbers, Served};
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
        self.shared.age_forwarding.store(
            allowed && self.shared.signer.age_enabled(),
            Ordering::SeqCst,
        );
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
    pub async fn name_hosts_from(&self, files: Vec<PathBuf>) {
        let files = known_hosts::HostFiles::new(files);
        let hosts = if self.shared.signer.configured_destinations().is_empty() {
            KnownHosts::default()
        } else {
            files.read().await
        };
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
    host_files: std::sync::Mutex<Arc<known_hosts::HostFiles>>,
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

/// One client connection, on either socket: what `SshSession` and
/// `AgeSession` answer with. Which of its requests a connection reaches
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
        files.read().await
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
        let request = KeyAtHandRequest::decode(details)?;
        let signer = &self.shared.signer;
        let (keys, candidates, ticket) = {
            let (mut state, now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            let mut keys = Vec::new();
            let mut candidates = Vec::new();
            for fingerprint in &request.keys {
                if let Some(key) = state
                    .identities
                    .identities(now)
                    .iter()
                    .find(|k| k.fingerprint() == *fingerprint)
                {
                    keys.push(key.key_data());
                    candidates.push(signer.candidate(key));
                } else if let Some(key) = state
                    .derived
                    .all()
                    .iter()
                    .find(|k| k.fingerprint() == *fingerprint)
                {
                    keys.push(key.key_data());
                    candidates.push(signer.derived_candidate(key));
                }
            }
            ensure!(
                !keys.is_empty(),
                "none of the requested signing keys is loaded"
            );
            (keys, candidates, signer.ticket())
        };
        let chosen = Hangup::unless_closed(
            self.hangup.as_ref(),
            signer.key_at_hand(&candidates, &ticket),
        )
        .await?;
        Ok(Extension {
            name: KEY_AT_HAND_EXTENSION.to_owned(),
            details: Unparsed::from(
                KeyAtHandReply {
                    key: keys.get(chosen).context("the key chosen")?.clone(),
                }
                .encode()?,
            ),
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
            UNWRAP_EXTENSION | NEW_EXTENSION | LIST_EXTENSION
                if !self.shared.signer.age_enabled() =>
            {
                Err(anyhow!("age is disabled for this instance"))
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

/// The host ssh was told to connect to, as far as the process list tells.
fn asked_for(caller: Option<&skagent_popup::Caller>) -> Option<String> {
    caller
        .and_then(|caller| caller.destination.as_deref())
        .and_then(known_hosts::host_of)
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
