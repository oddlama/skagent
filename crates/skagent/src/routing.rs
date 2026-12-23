//! Finding the device for a request, and device-operation serialization.
//!
//! Bound devices can sign concurrently. Selecting an unbound credential takes
//! exclusive access to all devices, so its touch probes cannot steal a touch
//! from an assertion. No PIN is involved in selection. A request whose
//! security key isn't plugged in waits for it, up to the plug-in timeout.

use std::collections::HashMap;
use std::hash::Hash;
use std::pin::Pin;
use std::sync::{Arc, PoisonError, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use skagent_fido::model::DeviceInfo;
use skagent_fido::{
    Device, ErrorKind, PairingCredential, error_kind, hid_devices, hidraw, yubikey_info,
};
use tokio::sync::{Mutex, MutexGuard, OwnedMutexGuard, OwnedRwLockReadGuard, RwLock};

use crate::bindings::{
    Bindings, GaveWay, Missing, NotPluggedIn, Presence, RanOut, RanOutAMomentAgo, Resolution,
    SerialClaimedTwice, Unrecognized,
};
use crate::cancel::{Abandoned, AbandonedFlag};
use crate::device::Present as _;
use crate::notify::Notifier;
use crate::pairing::{self, Proof};
use crate::signer::SigningTicket;
use skagent_core::device::DeviceIdentity;
use skagent_core::display::{self, MAX_NAME_CHARS};
use skagent_core::pin_cache::CredentialKey;

/// How long a touch selection waits.
pub(crate) const SELECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Called with the candidates when a touch selection starts. The selection
/// waits for what it returns: the security keys blink once the user was
/// told why, and not at all if that failed.
pub(crate) type OnSelect =
    Box<dyn FnOnce(Vec<Plugged>) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send>;

/// A plugged-in security key, as far as it says what it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Plugged {
    /// Its YubiKey serial, if it reports one.
    pub serial: Option<u32>,
    /// What its maker calls it: a YubiKey's model, another's product
    /// string (see [`Router::make_of`]).
    pub make: Option<String>,
    /// The public key of skagent's pairing it is known to hold.
    pub pairing: Option<[u8; 32]>,
}

/// Called when a request starts waiting for its security key, and whenever
/// what it waits for changes (e.g. the wrong one was plugged in), with the
/// time left of the one wait: a change doesn't start it again.
pub(crate) type OnWait = Box<dyn FnMut(Missing, Duration) + Send>;

/// How often a request waiting for its security key looks for it.
pub(crate) const PLUG_IN_POLL: Duration = Duration::from_millis(250);

/// How long reading a new plug-in's serial waits for the device. Devices
/// busy with another request had their serial read when they were opened.
const SERIAL_LOCK_WAIT: Duration = Duration::from_millis(100);

/// Longest wait for another request to finish learning about a plug-in
/// (its serial, its pairing proof). A working key answers within a few
/// hundred milliseconds; one that hangs isn't waited for longer.
const LEARN_WAIT: Duration = Duration::from_secs(2);

/// Longest wait for a busy security key or credential. A request ahead can
/// hold a key for a PIN prompt (60 s) plus a touch (35 s); this lets one such
/// request finish, but stops requests from piling up behind an unresponsive
/// key forever.
pub const QUEUE_TIMEOUT: Duration = Duration::from_secs(120);
const TOUCH_POLL: Duration = Duration::from_millis(50);

/// Independent locks, reclaimed once nobody holds or waits for them.
#[derive(Debug)]
pub struct KeyedLocks<K>(Mutex<HashMap<K, Weak<Mutex<()>>>>);

impl<K> Default for KeyedLocks<K> {
    fn default() -> Self {
        Self(Mutex::new(HashMap::new()))
    }
}

impl<K: Eq + Hash> KeyedLocks<K> {
    /// [`KeyedLocks::lock`], giving up after `timeout`.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock wasn't free within `timeout`.
    pub async fn lock_within(&self, key: K, timeout: Duration) -> Result<OwnedMutexGuard<()>> {
        tokio::time::timeout(timeout, self.lock(key))
            .await
            .map_err(|_elapsed| busy(timeout))
    }

    /// Waits for this key only; other keys can proceed independently.
    pub async fn lock(&self, key: K) -> OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.0.lock().await;
            locks.retain(|_, lock| lock.strong_count() > 0);
            if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
                lock
            } else {
                let lock = Arc::new(Mutex::new(()));
                locks.insert(key, Arc::downgrade(&lock));
                lock
            }
        };
        lock.lock_owned().await
    }
}

/// What the plug-ins seen so far say about themselves: YubiKey serials,
/// read once per plug-in before libfido2 opens it (`None`: the device
/// reports no serial), and what their makers call them.
#[derive(Debug, Default)]
pub(crate) struct Serials {
    read: std::sync::Mutex<HashMap<DeviceIdentity, Option<u32>>>,
    makes: std::sync::Mutex<Makes>,
}

/// What makers call their security keys.
#[derive(Debug, Default)]
struct Makes {
    /// By plug-in: a YubiKey's model, read with its serial, else the
    /// product string from USB.
    plug_ins: HashMap<DeviceIdentity, String>,
    /// YubiKey models by serial, for as long as the agent runs: a YubiKey
    /// that isn't plugged in is still known.
    serials: HashMap<u32, String>,
}

impl Serials {
    /// The serial of `identity`, read from the device the first time. Call it
    /// under the device's lock, before libfido2 opens it.
    fn of(&self, identity: &DeviceIdentity) -> Option<u32> {
        if let Some(serial) = self.lock().get(identity) {
            return *serial;
        }
        // Not under the lock: reading takes up to a second.
        match yubikey_info(identity.path()) {
            Ok(info) => {
                let serial = info.as_ref().and_then(|info| info.serial);
                if let Some(model) = info.as_ref().and_then(DeviceInfo::model) {
                    let model = display::plain(&model, MAX_NAME_CHARS);
                    let mut makes = self.makes();
                    if let Some(serial) = serial {
                        makes.serials.insert(serial, model.clone());
                    }
                    makes.plug_ins.insert(identity.clone(), model);
                }
                self.lock().insert(identity.clone(), serial);
                serial
            }
            Err(error) => {
                // Possibly transient (busy): asked again next time.
                tracing::debug!(
                    device = identity.path(),
                    error = %format!("{error:#}"),
                    "reading the security key's serial failed"
                );
                None
            }
        }
    }

    /// The serial of `identity` if it was read, without reading it.
    fn cached(&self, identity: &DeviceIdentity) -> Option<u32> {
        self.lock().get(identity).copied().flatten()
    }

    /// Whether the serial of `identity` was read (reporting one or none).
    fn known(&self, identity: &DeviceIdentity) -> bool {
        self.lock().contains_key(identity)
    }

    /// Forgets plug-ins that aren't connected any more.
    fn retain(&self, connected: &[DeviceIdentity]) {
        self.lock()
            .retain(|identity, _| connected.contains(identity));
        self.makes()
            .plug_ins
            .retain(|identity, _| connected.contains(identity));
    }

    /// Notes what the USB product string calls a plug-in (see
    /// [`skagent_fido::hidraw::make`]), unless its model is known.
    fn note_product(&self, identity: &DeviceIdentity, make: String) {
        self.makes()
            .plug_ins
            .entry(identity.clone())
            .or_insert(make);
    }

    /// What its maker calls the plug-in `identity`, if known.
    fn make_of(&self, identity: &DeviceIdentity) -> Option<String> {
        self.makes().plug_ins.get(identity).cloned()
    }

    /// The model of the YubiKey with `serial`, if it was seen.
    fn model_of(&self, serial: u32) -> Option<String> {
        self.makes().serials.get(&serial).cloned()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<DeviceIdentity, Option<u32>>> {
        self.read.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn makes(&self) -> std::sync::MutexGuard<'_, Makes> {
        self.makes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What plug-ins answered to pairing challenges, by the pairing's public
/// key. Only definite answers: a plug-in can't become another device, so it
/// is asked once.
#[derive(Debug, Default)]
pub(crate) struct Proofs(std::sync::Mutex<HashMap<(DeviceIdentity, [u8; 32]), bool>>);

impl Proofs {
    fn get(&self, identity: &DeviceIdentity, public_key: &[u8; 32]) -> Proof {
        match self.lock().get(&(identity.clone(), *public_key)) {
            Some(true) => Proof::Proven,
            Some(false) => Proof::Disproven,
            None => Proof::Unknown,
        }
    }

    fn set(&self, identity: &DeviceIdentity, public_key: &[u8; 32], proven: bool) {
        self.lock().insert((identity.clone(), *public_key), proven);
    }

    /// The pairing `identity` proved, if it proved one.
    fn proven_by(&self, identity: &DeviceIdentity) -> Option<[u8; 32]> {
        self.lock()
            .iter()
            .find(|((proving, _), proven)| proving == identity && **proven)
            .map(|((_, public_key), _)| *public_key)
    }

    /// Forgets plug-ins that aren't connected any more.
    fn retain(&self, connected: &[DeviceIdentity]) {
        self.lock()
            .retain(|(identity, _), _| connected.contains(identity));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(DeviceIdentity, [u8; 32]), bool>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Router {
    bindings: Mutex<Bindings>,
    serials: Arc<Serials>,
    proofs: Arc<Proofs>,
    devices: KeyedLocks<DeviceIdentity>,
    /// Held while a plug-in's serial is read or it is challenged: whoever
    /// wants to know the same waits for the answer instead of going on
    /// without it, so keys are placed the same way whoever asked first.
    learning: KeyedLocks<DeviceIdentity>,
    pub credentials: KeyedLocks<CredentialKey>,
    /// Readers are assertions; a writer is touch selection across devices.
    access: Arc<RwLock<()>>,
    /// Shows "touch the key to use" while selecting.
    pub notifier: Option<Arc<Notifier>>,
    /// How long a request waits for its security key to be plugged in.
    pub plug_in_timeout: Duration,
    /// The waits that ran out a moment ago.
    ran_out: RanOut,
    /// Where security keys are looked for.
    pub source: DeviceSource,
}

/// Where the router looks for security keys.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DeviceSource {
    /// The ones plugged into this machine.
    #[default]
    System,
    /// Nowhere: there are none. For tests, which must not reach a security
    /// key that happens to be plugged into the machine running them.
    Nowhere,
}

/// These locks travel with the open device into blocking workers. Dropping an
/// async request cannot release them while a worker still uses the hardware.
pub(crate) struct RoutedDevice {
    pub identity: DeviceIdentity,
    /// The YubiKey's serial, if it reports one.
    pub serial: Option<u32>,
    /// The user picked the device by touch for this request.
    pub selected_by_touch: bool,
    /// The public key of skagent's pairing on it, if it is known to hold
    /// one: to name it by.
    pub pairing: Option<[u8; 32]>,
    pub device: Device,
    _operation: OwnedMutexGuard<()>,
    _access: OwnedRwLockReadGuard<()>,
}

impl Router {
    /// The same router, starting from `bindings`.
    #[must_use]
    pub fn with_bindings(mut self, bindings: Bindings) -> Self {
        self.bindings = Mutex::new(bindings);
        self
    }

    /// The bindings, locked. Callers that change them together with other
    /// state take every lock first and then change everything without
    /// awaiting, so a cancelled caller can't leave half of it done.
    pub async fn bindings(&self) -> MutexGuard<'_, Bindings> {
        self.bindings.lock().await
    }

    /// The device for `key`, described as `label` should the user have to
    /// select it by touch. `on_select` is called with the number of
    /// candidates right before a selection starts, `on_wait` when the
    /// request waits for its security key to be plugged in.
    ///
    /// `instead`: the keys a login offers after `key`, any of which would do
    /// (`Signer`'s `gives_way_to`). While the request waits, a security key
    /// that holds one of them ends the wait with [`GaveWay`], and once the
    /// wait runs out, theirs count as run out too ([`RanOut`]).
    pub async fn route(
        &self,
        key: &CredentialKey,
        instead: &[CredentialKey],
        ticket: SigningTicket,
        label: &str,
        on_select: Option<OnSelect>,
        on_wait: Option<OnWait>,
    ) -> Result<RoutedDevice> {
        self.route_key(Some(key), instead, ticket, label, on_select, on_wait)
            .await
    }

    /// The device to load resident keys from, see [`Router::route`].
    pub async fn for_load(
        &self,
        ticket: SigningTicket,
        on_select: Option<OnSelect>,
        on_wait: Option<OnWait>,
    ) -> Result<RoutedDevice> {
        self.route_key(None, &[], ticket, "", on_select, on_wait)
            .await
    }

    /// The device to create or recover something on, picked like the one to
    /// load from (see [`Router::for_load`]); `what` says which, after "The
    /// one": "to create a new SSH key on".
    pub async fn for_creating(
        &self,
        what: &str,
        ticket: SigningTicket,
        on_select: Option<OnSelect>,
        on_wait: Option<OnWait>,
    ) -> Result<RoutedDevice> {
        self.route_key(None, &[], ticket, what, on_select, on_wait)
            .await
    }

    /// Diagnostics never contest a pending selection or wait behind a PIN
    /// prompt. The locks stay in the worker even if the client hangs up.
    pub async fn reports(&self) -> Result<Vec<crate::devices::Report>> {
        use crate::devices::{Observation, Report};
        let devices = match self.source {
            DeviceSource::Nowhere => return Ok(Vec::new()),
            DeviceSource::System => discovered().await?,
        };
        let queries = devices.into_iter().map(|device| async move {
            let path = device.path;
            let Ok(identity) = device.identity else {
                return Report {
                    path,
                    product: device.make,
                    observation: Observation::Missing,
                };
            };
            if let Some(make) = device.make {
                self.serials.note_product(&identity, make);
            }
            Report {
                path,
                product: self.make_of(&identity),
                observation: self.inspect(identity).await,
            }
        });
        Ok(futures_util::future::join_all(queries).await)
    }

    async fn inspect(&self, identity: DeviceIdentity) -> crate::devices::Observation {
        use crate::devices::Observation;
        let Ok(access) = Arc::clone(&self.access).try_read_owned() else {
            return Observation::Busy;
        };
        let Ok(operation) = self
            .devices
            .lock_within(identity.clone(), SERIAL_LOCK_WAIT)
            .await
        else {
            return Observation::Busy;
        };
        let job = tokio::task::spawn_blocking(move || {
            let _guards = (access, operation);
            if identity.ensure_present().is_err() {
                return Observation::Missing;
            }
            let result = skagent_fido::capabilities(identity.path());
            if identity.ensure_present().is_err() {
                return Observation::Missing;
            }
            match result {
                Ok(Some(mut info)) => {
                    for text in info.versions.iter_mut().chain(&mut info.extensions) {
                        *text = display::plain(text, 96);
                    }
                    Observation::Reported(info)
                }
                Ok(None) => Observation::Unsupported,
                Err(_) => Observation::Unknown,
            }
        });
        match tokio::time::timeout(LEARN_WAIT, job).await {
            Ok(Ok(observation)) => observation,
            _ => Observation::Unknown,
        }
    }

    /// Whether any security key is plugged in.
    pub async fn any_connected(&self) -> bool {
        self.connected()
            .await
            .is_ok_and(|candidates| !candidates.is_empty())
    }

    /// Reads what the connected devices have to answer for every bound key
    /// to be placed or routed (serials, pairing proofs), as soon as they are
    /// plugged in: a request then finds it known. Asks nothing that is known
    /// already.
    pub async fn learn(&self) {
        let candidates = match self.connected().await {
            Ok(candidates) => candidates,
            Err(error) => {
                tracing::debug!(error = %format!("{error:#}"), "can't list security keys to learn about them");
                return;
            }
        };
        self.serials.retain(&candidates);
        self.proofs.retain(&candidates);
        let (needs_serials, pairings) = self.bindings.lock().await.needed_by_all(&candidates);
        if needs_serials {
            self.learn_serials(&candidates).await;
        }
        for pairing in &pairings {
            self.prove(pairing, &candidates).await;
        }
    }

    /// The plugged-in security keys, each with what it says it is and the
    /// pairing it holds: learned first, as a request would (serials, the
    /// bindings' pairings), never waiting long for a busy device.
    pub async fn plugged_in(&self) -> Vec<(DeviceIdentity, Plugged)> {
        self.learn().await;
        let candidates = match self.connected().await {
            Ok(candidates) => candidates,
            Err(error) => {
                tracing::debug!(error = %format!("{error:#}"), "can't list security keys");
                return Vec::new();
            }
        };
        let plugged = self.plugged(&candidates).await;
        candidates.into_iter().zip(plugged).collect()
    }

    /// Where each of `keys` is right now, to list the ones on a plugged-in
    /// security key first. Reads the serials and pairing proofs the bindings
    /// need, like routing does (once per plug-in); touches no device when
    /// none of the keys has a binding.
    pub async fn presence(&self, keys: &[CredentialKey]) -> Vec<Presence> {
        let unknown = vec![Presence::Unknown; keys.len()];
        let known = {
            let bindings = self.bindings.lock().await;
            keys.iter().any(|key| bindings.knows(key))
        };
        if !known {
            return unknown;
        }
        let candidates = match self.connected().await {
            Ok(candidates) => candidates,
            Err(error) => {
                tracing::debug!(error = %format!("{error:#}"), "can't list security keys to order keys");
                return unknown;
            }
        };
        self.serials.retain(&candidates);
        self.proofs.retain(&candidates);
        self.presence_among(keys, &candidates).await
    }

    /// [`Router::presence`] among `candidates`, the devices plugged in.
    async fn presence_among(
        &self,
        keys: &[CredentialKey],
        candidates: &[DeviceIdentity],
    ) -> Vec<Presence> {
        let (needs_serials, mut pairings) = {
            let bindings = self.bindings.lock().await;
            let needs_serials = keys
                .iter()
                .any(|key| bindings.needs_serials(Some(key), candidates));
            let pairings: Vec<PairingCredential> = keys
                .iter()
                .filter_map(|key| bindings.needs_proof(Some(key), candidates).cloned())
                .collect();
            (needs_serials, pairings)
        };
        if needs_serials {
            self.learn_serials(candidates).await;
        }
        // Keys on one security key share its pairing.
        pairings.sort_by_key(|pairing| pairing.public_key);
        pairings.dedup_by(|left, right| left.public_key == right.public_key);
        for pairing in &pairings {
            self.prove(pairing, candidates).await;
        }
        let (serials, proofs) = (&self.serials, &self.proofs);
        let bindings = self.bindings.lock().await;
        keys.iter()
            .map(|key| {
                let pairing = bindings
                    .needs_proof(Some(key), candidates)
                    .map(|pairing| pairing.public_key);
                bindings.presence(
                    key,
                    candidates,
                    |identity| serials.cached(identity),
                    |identity| {
                        pairing.map_or(Proof::Unknown, |public_key| {
                            proofs.get(identity, &public_key)
                        })
                    },
                )
            })
            .collect()
    }

    /// The connected devices, with the serials and pairing proofs resolving
    /// `key` needs.
    async fn candidates(&self, key: Option<&CredentialKey>) -> Result<Vec<DeviceIdentity>> {
        let candidates = self.connected().await?;
        self.serials.retain(&candidates);
        self.proofs.retain(&candidates);
        let (needs_serials, pairing) = {
            let bindings = self.bindings.lock().await;
            (
                bindings.needs_serials(key, &candidates),
                bindings.needs_proof(key, &candidates).cloned(),
            )
        };
        if needs_serials {
            self.learn_serials(&candidates).await;
        }
        if let Some(pairing) = pairing {
            self.prove(&pairing, &candidates).await;
        }
        Ok(candidates)
    }

    /// What `candidates` say they are, to name each of them: their serials
    /// are read first, silently.
    async fn plugged(&self, candidates: &[DeviceIdentity]) -> Vec<Plugged> {
        self.learn_serials(candidates).await;
        let bindings = self.bindings().await;
        candidates
            .iter()
            .map(|identity| {
                let serial = self.serials.cached(identity);
                Plugged {
                    serial,
                    // A YubiKey only by its model, never by what a USB
                    // string next to its serial claims.
                    make: match serial {
                        Some(serial) => self.serials.model_of(serial),
                        None => self.serials.make_of(identity),
                    },
                    pairing: self.pairing_on(identity, &bindings),
                }
            })
            .collect()
    }

    /// The pairing the plug-in `identity` is known to hold: the one it
    /// proved, else that of a binding made on this plug-in.
    fn pairing_on(&self, identity: &DeviceIdentity, bindings: &Bindings) -> Option<[u8; 32]> {
        self.proofs.proven_by(identity).or_else(|| {
            bindings
                .pairing_on(identity)
                .map(|pairing| pairing.public_key)
        })
    }

    /// Challenges the plug-ins not asked yet to prove `pairing`, each under
    /// its device lock, silently (no touch, no PIN).
    async fn prove(&self, pairing: &PairingCredential, candidates: &[DeviceIdentity]) {
        for identity in candidates {
            if self.proofs.get(identity, &pairing.public_key) != Proof::Unknown {
                continue;
            }
            let Ok(_learning) = self
                .learning
                .lock_within(identity.clone(), LEARN_WAIT)
                .await
            else {
                continue;
            };
            // Answered while this waited.
            if self.proofs.get(identity, &pairing.public_key) != Proof::Unknown {
                continue;
            }
            let Ok(operation) = self
                .devices
                .lock_within(identity.clone(), SERIAL_LOCK_WAIT)
                .await
            else {
                continue;
            };
            let (serials, proofs) = (Arc::clone(&self.serials), Arc::clone(&self.proofs));
            let (identity, pairing) = (identity.clone(), pairing.clone());
            // The device lock goes along, as for serials.
            let asked = tokio::task::spawn_blocking(move || {
                let _operation = operation;
                let started = Instant::now();
                let proof = challenge(&identity, &serials, &pairing);
                tracing::debug!(
                    device = identity.path(),
                    ?proof,
                    duration_ms = crate::logging::millis(started.elapsed()),
                    "asked for skagent's pairing"
                );
                match proof {
                    Proof::Proven => proofs.set(&identity, &pairing.public_key, true),
                    Proof::Disproven => proofs.set(&identity, &pairing.public_key, false),
                    Proof::Unknown => {}
                }
            })
            .await;
            if let Err(error) = asked {
                tracing::debug!(%error, "the pairing challenge thread failed");
            }
        }
    }

    /// Reads the serials of new plug-ins, each under its device lock.
    async fn learn_serials(&self, candidates: &[DeviceIdentity]) {
        for identity in candidates {
            if self.serials.known(identity) {
                continue;
            }
            let Ok(_learning) = self
                .learning
                .lock_within(identity.clone(), LEARN_WAIT)
                .await
            else {
                continue;
            };
            // Read while this waited.
            if self.serials.known(identity) {
                continue;
            }
            let Ok(operation) = self
                .devices
                .lock_within(identity.clone(), SERIAL_LOCK_WAIT)
                .await
            else {
                continue;
            };
            let serials = Arc::clone(&self.serials);
            let identity = identity.clone();
            // The device lock goes along: dropping this request can't
            // release it while the worker still talks to the device.
            let read = tokio::task::spawn_blocking(move || {
                let _operation = operation;
                let started = Instant::now();
                let serial = serials.of(&identity);
                tracing::debug!(
                    device = identity.path(),
                    serial,
                    duration_ms = crate::logging::millis(started.elapsed()),
                    "read the security key's serial"
                );
            })
            .await;
            if let Err(error) = read {
                tracing::debug!(%error, "the serial reading thread failed");
            }
        }
    }

    async fn resolve(
        &self,
        key: Option<&CredentialKey>,
        candidates: &[DeviceIdentity],
    ) -> Resolution {
        let (serials, proofs) = (&self.serials, &self.proofs);
        let bindings = self.bindings.lock().await;
        let pairing = bindings
            .needs_proof(key, candidates)
            .map(|pairing| pairing.public_key);
        bindings.resolve(
            key,
            candidates,
            |identity| serials.cached(identity),
            |identity| {
                pairing.map_or(Proof::Unknown, |public_key| {
                    proofs.get(identity, &public_key)
                })
            },
        )
    }

    async fn route_key(
        &self,
        key: Option<&CredentialKey>,
        instead: &[CredentialKey],
        ticket: SigningTicket,
        label: &str,
        on_select: Option<OnSelect>,
        mut on_wait: Option<OnWait>,
    ) -> Result<RoutedDevice> {
        let started = Instant::now();
        let mut waiting = PlugWait {
            key,
            started,
            previous: None,
        };
        loop {
            let read = within_queue_timeout(Arc::clone(&self.access).read_owned()).await?;
            ticket.check()?;
            let candidates = self.candidates(key).await?;
            match self.resolve(key, &candidates).await {
                Resolution::Direct(identity) => {
                    return self.open_direct(key, identity, read).await;
                }
                Resolution::Touch => break,
                Resolution::Ambiguous { serial } => return Err(claimed_twice(serial)),
                Resolution::Unrecognized { serial } => return Err(unrecognized(serial)),
                Resolution::Wait(missing) => {
                    drop(read);
                    self.still_waiting(
                        missing,
                        instead,
                        &candidates,
                        &mut waiting,
                        on_wait.as_mut(),
                    )
                    .await?;
                    tokio::time::sleep(PLUG_IN_POLL).await;
                }
            }
        }
        // Closes a notification asking to plug the key in.
        drop(on_wait);

        // Re-enumerate after obtaining exclusive access: another request may
        // have waited for a touch or changed a binding in the meantime.
        let exclusive = within_queue_timeout(Arc::clone(&self.access).write_owned()).await?;
        ticket.check()?;
        let candidates = self.candidates(key).await?;
        match self.resolve(key, &candidates).await {
            Resolution::Direct(identity) => {
                return self.open_direct(key, identity, exclusive.downgrade()).await;
            }
            // Unplugged since: no more waiting.
            Resolution::Wait(missing) => {
                return Err(NotPluggedIn {
                    serial: missing.serial(),
                }
                .into());
            }
            Resolution::Ambiguous { serial } => return Err(claimed_twice(serial)),
            Resolution::Unrecognized { serial } => return Err(unrecognized(serial)),
            Resolution::Touch => {}
        }
        let body = selection_said(key.is_some(), label);
        let _selecting = self
            .notifier
            .as_ref()
            .map(|notifier| notifier.show("Touch the security key to use", &body));
        if let Some(on_select) = on_select {
            on_select(self.plugged(&candidates).await).await?;
        }
        // Set when this request is dropped (client gone): the selection then
        // stops at its next round instead of blocking everyone for 30 s.
        let abandoned = Abandoned::default();
        let flag = abandoned.flag();
        let serials = Arc::clone(&self.serials);
        let (selected, exclusive) = tokio::task::spawn_blocking(move || {
            // Keep exclusive access until the worker stops, even if its caller
            // goes away. Outstanding probes are cancelled on drop.
            let selected = select_by_touch(candidates, &serials, &ticket, &flag)?;
            Ok::<_, anyhow::Error>((selected, exclusive))
        })
        .await
        .context("the device selection thread failed")??;
        let operation = self
            .devices
            .lock_within(selected.identity.clone(), QUEUE_TIMEOUT)
            .await?;
        let pairing = self.pairing_on(&selected.identity, &*self.bindings().await);
        Ok(RoutedDevice {
            identity: selected.identity,
            serial: selected.serial,
            selected_by_touch: true,
            pairing,
            device: selected.device,
            _operation: operation,
            _access: exclusive.downgrade(),
        })
    }

    /// One round of a request's wait for the security key `missing` names,
    /// which started at `started` and waited for `waiting_for` last: ends
    /// it if a wait for it ran out a moment ago (before it waited itself),
    /// a key of `instead` is on one of `candidates`, or the wait ran out
    /// (noting it for `missing`'s and `instead`'s security keys). Tells
    /// `on_wait` when what is missing changed.
    ///
    /// # Errors
    ///
    /// Returns [`RanOutAMomentAgo`], [`GaveWay`] or [`NotPluggedIn`] when
    /// the wait ends.
    async fn still_waiting(
        &self,
        missing: Missing,
        instead: &[CredentialKey],
        candidates: &[DeviceIdentity],
        waiting: &mut PlugWait<'_>,
        on_wait: Option<&mut OnWait>,
    ) -> Result<()> {
        let started = waiting.started;
        let waiting_for = &mut waiting.previous;
        let target = match waiting.key {
            Some(key) => self.bindings.lock().await.wait_target(key),
            None => crate::bindings::WaitTarget::Any,
        };
        let now = Instant::now();
        // Before this request waited: one that stood in line while
        // another's wait ran out.
        if waiting_for.is_none() && self.ran_out.recently(target, now) {
            return Err(ran_out_a_moment_ago(missing.serial()));
        }
        if let Some(gave_way) = self
            .instead_at_hand(instead, candidates, missing.serial())
            .await
        {
            return Err(gave_way);
        }
        if started.elapsed() >= self.plug_in_timeout {
            self.ran_out.note(target, now);
            let others: Vec<_> = {
                let bindings = self.bindings.lock().await;
                instead
                    .iter()
                    .map(|other| bindings.wait_target(other))
                    .collect()
            };
            for other in others {
                self.ran_out.note(other, now);
            }
            tracing::info!(
                serial = missing.serial(),
                waited_ms = crate::logging::millis(started.elapsed()),
                "the wait for the security key ran out"
            );
            return Err(NotPluggedIn {
                serial: missing.serial(),
            }
            .into());
        }
        if *waiting_for != Some(missing) {
            tracing::info!(
                serial = missing.serial(),
                timeout_secs = self.plug_in_timeout.as_secs(),
                "waiting for the security key to be plugged in"
            );
            if let Some(on_wait) = on_wait {
                on_wait(
                    missing,
                    self.plug_in_timeout.saturating_sub(started.elapsed()),
                );
            }
            *waiting_for = Some(missing);
        }
        Ok(())
    }

    /// Ends a request for `key` at once if its security key isn't plugged in
    /// and one that holds a key of `instead` is ([`GaveWay`]): before the
    /// request opens a popup or a notification of its own.
    pub async fn gives_way(
        &self,
        key: &CredentialKey,
        instead: &[CredentialKey],
    ) -> Option<anyhow::Error> {
        if instead.is_empty() {
            return None;
        }
        let candidates = self.candidates(Some(key)).await.ok()?;
        match self.resolve(Some(key), &candidates).await {
            Resolution::Wait(missing) => {
                self.instead_at_hand(instead, &candidates, missing.serial())
                    .await
            }
            _ => None,
        }
    }

    /// [`GaveWay`], for a request waiting for the YubiKey `serial`, if one of
    /// `instead` is on one of `candidates`.
    async fn instead_at_hand(
        &self,
        instead: &[CredentialKey],
        candidates: &[DeviceIdentity],
        serial: Option<u32>,
    ) -> Option<anyhow::Error> {
        if instead.is_empty() {
            return None;
        }
        let presence = self.presence_among(instead, candidates).await;
        let at = presence
            .iter()
            .position(|presence| *presence == Presence::Present)?;
        let next = instead.get(at)?.clone();
        let other = self.bindings.lock().await.serial_of(&next);
        let gave_way = GaveWay {
            serial,
            other,
            next,
        };
        tracing::info!(serial, other, "{gave_way}");
        Some(anyhow::Error::new(gave_way))
    }

    /// Refuses a request for `key` at once if its security key isn't
    /// plugged in and a wait for it ran out a moment ago ([`RanOut`]): before
    /// the request opens a popup or a notification of its own.
    pub async fn ran_out_for(&self, key: &CredentialKey) -> Option<anyhow::Error> {
        let now = Instant::now();
        if !self.ran_out.any(now) {
            return None;
        }
        let candidates = self.candidates(Some(key)).await.ok()?;
        let target = self.bindings.lock().await.wait_target(key);
        match self.resolve(Some(key), &candidates).await {
            Resolution::Wait(missing) if self.ran_out.recently(target, now) => {
                Some(ran_out_a_moment_ago(missing.serial()))
            }
            _ => None,
        }
    }

    /// Opens `identity`, which resolving `key` led to: through `key`'s
    /// binding if it has one, so the binding's pairing is the device's.
    async fn open_direct(
        &self,
        key: Option<&CredentialKey>,
        identity: DeviceIdentity,
        access: OwnedRwLockReadGuard<()>,
    ) -> Result<RoutedDevice> {
        let operation = self
            .devices
            .lock_within(identity.clone(), QUEUE_TIMEOUT)
            .await?;
        let pairing = {
            let bindings = self.bindings().await;
            key.and_then(|key| bindings.pairing_of(key))
                .map(|pairing| pairing.public_key)
                .or_else(|| self.pairing_on(&identity, &bindings))
        };
        let serials = Arc::clone(&self.serials);
        tokio::task::spawn_blocking(move || {
            let (device, serial) = open_checked(&identity, &serials)?;
            Ok(RoutedDevice {
                identity,
                serial,
                selected_by_touch: false,
                pairing,
                device,
                _operation: operation,
                _access: access,
            })
        })
        .await
        .context("opening the routed security key in the device thread")?
    }
}

/// Refuses a request whose security key a wait ran out for a moment ago:
/// not plugged in, said already.
fn ran_out_a_moment_ago(serial: Option<u32>) -> anyhow::Error {
    let refused = RanOutAMomentAgo { serial };
    tracing::info!(serial, "{refused}");
    anyhow::Error::new(NotPluggedIn { serial }).context(refused)
}

/// Refuses a request because two devices claim to be the bound key.
fn claimed_twice(serial: Option<u32>) -> anyhow::Error {
    tracing::warn!(
        serial,
        "two plugged-in security keys claim to be the one holding the key; one of them pretends, \
         refusing the request"
    );
    SerialClaimedTwice { serial }.into()
}

/// Refuses a request because the device claiming a paired key's serial
/// can't prove the pairing.
fn unrecognized(serial: u32) -> anyhow::Error {
    tracing::warn!(
        serial,
        "a security key reports the serial of the paired YubiKey but can't prove skagent's \
         pairing; refusing the request"
    );
    Unrecognized { serial }.into()
}

/// Asks the plug-in `identity` to prove `pairing`.
fn challenge(identity: &DeviceIdentity, serials: &Serials, pairing: &PairingCredential) -> Proof {
    let answer = pairing::challenge().and_then(|challenge| {
        let (mut device, _) = open_checked(identity, serials)?;
        let statement = device.sign_challenge(pairing, challenge)?;
        Ok(pairing::verify(pairing, &challenge, &statement))
    });
    match answer {
        Ok(true) => Proof::Proven,
        Ok(false) => Proof::Disproven,
        Err(error) if error_kind(&error) == Some(ErrorKind::NoCredentials) => Proof::Disproven,
        Err(error) => {
            tracing::debug!(
                device = identity.path(),
                error = %format!("{error:#}"),
                "a pairing challenge failed"
            );
            Proof::Unknown
        }
    }
}

fn busy(waited: Duration) -> anyhow::Error {
    anyhow::anyhow!(
        "the security key is busy with other requests; gave up waiting after {} s",
        waited.as_secs()
    )
}

async fn within_queue_timeout<T>(wait: impl std::future::Future<Output = T>) -> Result<T> {
    tokio::time::timeout(QUEUE_TIMEOUT, wait)
        .await
        .map_err(|_elapsed| busy(QUEUE_TIMEOUT))
}

impl Router {
    /// The security keys plugged in, as far as [`Router::source`] tells.
    /// Notes what their USB product strings call them.
    async fn connected(&self) -> Result<Vec<DeviceIdentity>> {
        let connected = match self.source {
            DeviceSource::System => discovered()
                .await?
                .into_iter()
                .map(|device| Ok((device.identity?, device.make)))
                .collect::<Result<Vec<_>>>()?,
            DeviceSource::Nowhere => Vec::new(),
        };
        Ok(connected
            .into_iter()
            .map(|(identity, make)| {
                if let Some(make) = make {
                    self.serials.note_product(&identity, make);
                }
                identity
            })
            .collect())
    }

    /// What its maker calls the plug-in `identity`: a YubiKey's model once
    /// its serial was read, else what its USB product string says. `None`
    /// if neither tells.
    pub fn make_of(&self, identity: &DeviceIdentity) -> Option<String> {
        self.serials.make_of(identity)
    }

    /// The model of the YubiKey with `serial`, if it was plugged in while
    /// the agent ran.
    pub fn model_of(&self, serial: u32) -> Option<String> {
        self.serials.model_of(serial)
    }

    /// The YubiKey models known so far, by serial.
    pub fn models(&self) -> HashMap<u32, String> {
        self.serials.makes().serials.clone()
    }
}

/// A wait keeps the original deadline even while the other devices change.
struct PlugWait<'a> {
    key: Option<&'a CredentialKey>,
    started: Instant,
    previous: Option<Missing>,
}

/// Routing requires a complete identity snapshot. Diagnostics can still
/// describe other devices if an attachment disappears during enumeration.
struct Discovered {
    path: String,
    make: Option<String>,
    identity: Result<DeviceIdentity>,
}

async fn discovered() -> Result<Vec<Discovered>> {
    tokio::task::spawn_blocking(|| {
        let started = Instant::now();
        let devices = hid_devices()?;
        tracing::trace!(
            devices = devices.len(),
            duration_ms = crate::logging::millis(started.elapsed()),
            "listed the security keys"
        );
        Ok(devices
            .into_iter()
            .map(|device| {
                let make = hidraw::make(&device.manufacturer, &device.product)
                    .map(|make| display::plain(&make, MAX_NAME_CHARS));
                Discovered {
                    identity: crate::device::identity_of(&device.path),
                    path: device.path,
                    make,
                }
            })
            .collect())
    })
    .await
    .context("the device listing thread failed")?
}

/// Opens the plug-in `identity`, with its YubiKey serial (read first, while
/// libfido2 doesn't have the device open yet).
fn open_checked(identity: &DeviceIdentity, serials: &Serials) -> Result<(Device, Option<u32>)> {
    identity.ensure_present().context("before opening it")?;
    let serial = serials.of(identity);
    let device = Device::open(identity.path())?;
    identity.ensure_present().context("while opening it")?;
    Ok((device, serial))
}

/// The device a touch selected.
struct Selected {
    identity: DeviceIdentity,
    serial: Option<u32>,
    device: Device,
}

/// Asks every candidate for a touch and returns the one that got it.
///
/// A device that can't be asked, or that fails while waiting (unplugged,
/// gave up waiting for its own touch, refused), drops out of the selection
/// like in OpenSSH's `sk_select_by_touch`; the others keep waiting. Dropped
/// probes are cancelled. Selection fails when no candidate is left, two
/// devices report a touch in the same round, or nobody touches in time.
fn select_by_touch(
    identities: Vec<DeviceIdentity>,
    serials: &Serials,
    ticket: &SigningTicket,
    abandoned: &AbandonedFlag,
) -> Result<Selected> {
    let started = Instant::now();
    let mut probes = Vec::new();
    for identity in identities {
        ticket.check()?;
        let opened = open_checked(&identity, serials)
            .and_then(|(device, serial)| Ok((device.begin_touch()?, serial)));
        match opened {
            Ok((probe, serial)) => probes.push((identity, serial, probe)),
            Err(error) => tracing::warn!(
                device = identity.path(),
                error = %format!("{error:#}"),
                "leaving a security key out of touch selection"
            ),
        }
    }
    while started.elapsed() < SELECTION_TIMEOUT {
        ensure!(
            !probes.is_empty(),
            "no connected security key could be asked for a touch"
        );
        ticket.check()?;
        ensure!(
            !abandoned.is_set(),
            "the request went away, stopped the touch selection"
        );
        let mut touched: Vec<DeviceIdentity> = Vec::new();
        probes.retain_mut(|(identity, _, probe)| match probe.poll(TOUCH_POLL) {
            Ok(true) => {
                touched.push(identity.clone());
                true
            }
            Ok(false) => true,
            Err(error) => {
                tracing::warn!(
                    device = identity.path(),
                    error = %format!("{error:#}"),
                    "security key dropped out of touch selection"
                );
                false
            }
        });
        match touched.as_slice() {
            [] => {}
            [selected] => {
                let (identity, serial, probe) = probes
                    .into_iter()
                    .find(|(identity, _, _)| identity == selected)
                    .context("the touched security key disappeared from the candidates")?;
                identity.ensure_present().context("after it was selected")?;
                return Ok(Selected {
                    identity,
                    serial,
                    device: probe.finish()?,
                });
            }
            _ => bail!("several security keys were touched; touch only the one you mean"),
        }
    }
    bail!("timed out selecting a security key; touch the key holding this credential")
}

/// What a selection by touch says it is for, in the log and in its
/// notification: signing with the key `label` names, loading (no label),
/// or creating what `label` names.
fn selection_said(for_key: bool, label: &str) -> String {
    if for_key {
        tracing::info!(
            "touch the key holding the requested credential to select it; the operation needs another touch"
        );
        format!("The one holding {label}. Then touch it again to continue.")
    } else if label.is_empty() {
        tracing::info!("touch the security key whose resident SSH credentials you want to load");
        "The one to load resident SSH keys from.".to_owned()
    } else {
        tracing::info!(which = label, "touch the security key to select it");
        format!("The one {label}.")
    }
}
