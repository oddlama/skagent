//! Where a signature may go, following OpenSSH's ssh-agent
//! (`PROTOCOL.agent`, `ssh-agent.c`).
//!
//! - **Session binding.** ssh binds every agent connection to the SSH session
//!   it serves (`session-bind@openssh.com`): the server's host key, the
//!   session ID and the host key's signature over that ID, and whether the
//!   connection authenticates the user or forwards the agent on. Each
//!   forwarding hop adds a binding, so a request that arrives through
//!   forwarded agents carries its whole path.
//! - **Destination constraints.** `ssh-add -h` attaches hops to a key
//!   (`restrict-destination-v00@openssh.com`). A constrained key is only
//!   listed, replaced, removed and used on connections whose every bound hop
//!   a constraint allows, and only signs the SSH user authentication of the
//!   most recently bound session.
//! - **Websafe.** A key whose application isn't `ssh:…` belongs to a web
//!   origin. It only signs SSH user authentication and SSHSIG data, never
//!   something a website could accept as a login.
//!
//! - **Configured destinations.** A derived key never comes through
//!   `ssh-add`, so its constraints come from the configuration, in
//!   `ssh-add -h`'s syntax ([`ConfiguredDestination`]), with the host keys
//!   the `known_hosts` files hold for each host when the agent starts.
//!
//! Unlike OpenSSH, skagent can't decode host certificates or host key types
//! newer than its SSH library. OpenSSH 10's `ssh-mldsa44-ed25519` it knows:
//! a session bound to such a host key is verified like any other, both
//! halves of the composite signature (`ssh-key`'s `mldsa44-ed25519`
//! feature, which the workspace turns on). Binding a session to a host key
//! skagent can't decode fails, which keeps constrained keys off that
//! connection (fail closed). In constraints, keys of unknown types are
//! skipped (`ssh-add -h` sends every host key it knows for a host) and CA
//! entries never match: both only narrow where a key may be used.
//!
//! Every decoder here is strict: reserved fields must be empty, names must
//! not contain NUL, and nothing may follow the last field.

use std::fmt;
use std::str::FromStr;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use ssh_agent_lib::proto::extension::SessionBind;
use ssh_agent_lib::ssh_encoding::{self, Decode as _, Decoder, Reader};
use ssh_agent_lib::ssh_key::public::KeyData;
use ssh_agent_lib::ssh_key::{self, Algorithm, HashAlg, Signature};

use crate::display::{self, MAX_NAME_CHARS};
use crate::known_hosts::KnownHosts;

/// Agent extension that binds a connection to an SSH session.
pub const SESSION_BIND_EXTENSION: &str = "session-bind@openssh.com";

/// Key constraint extension carrying destination constraints (`ssh-add -h`).
pub const RESTRICT_DESTINATION_CONSTRAINT: &str = "restrict-destination-v00@openssh.com";

/// Most bindings per connection (OpenSSH: `AGENT_MAX_SESSION_IDS`).
const MAX_BINDINGS: usize = 16;
/// Longest session ID (OpenSSH: `AGENT_MAX_SID_LEN`).
const MAX_SESSION_ID_LEN: usize = 128;
/// Most constraints per key (OpenSSH: `AGENT_MAX_DEST_CONSTRAINTS`).
const MAX_CONSTRAINTS: usize = 1024;
/// Longest user pattern (OpenSSH: `AGENT_USER_CONSTRAINT_MAX_LEN`).
const MAX_USER_PATTERN_LEN: usize = 256;
/// Longest host name of a configured destination: a DNS name's, or
/// `[address]:port`.
const MAX_HOST_LEN: usize = 255;
/// Most destinations a key's configuration names.
pub const MAX_CONFIGURED_DESTINATIONS: usize = 64;
/// Longest user name a login request may carry to count as one. Far above
/// any real login name; it bounds the pattern matching (quadratic in the
/// worst case) that names from another machine can cause.
pub const MAX_USER_LEN: usize = 1024;
/// `SSH2_MSG_USERAUTH_REQUEST`.
const USERAUTH_REQUEST: u8 = 50;
/// Applications that aren't a web origin.
const SSH_APPLICATION_PREFIX: &str = "ssh:";

/// One verified hop: a host key that signed the session ID.
#[derive(Debug, Clone)]
struct Binding {
    host_key: KeyData,
    session_id: Vec<u8>,
    forwarding: bool,
}

/// What ssh told the agent about one client connection.
#[derive(Debug, Default)]
pub struct SessionBindings {
    bindings: Vec<Binding>,
    /// Set by any bind request, also a failed one.
    attempted: bool,
    /// Set by a bind request that failed, for good.
    failed: bool,
}

/// Where a connection's requests come from, as far as its session binds
/// tell. Ordered: of two, the later one is less trusted, and a connection
/// is the least trusted that any of its binds made it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    /// This machine: no bind was attempted, or every one succeeded and
    /// bound for authentication (ssh's own connection, authenticating).
    Local,
    /// Another machine, through a forwarded agent: a hop bound for
    /// forwarding.
    Forwarded,
    /// A bind failed: a host key skagent can't decode, a signature that
    /// doesn't verify, a contradiction. OpenSSH forwards the agent all the
    /// same (`clientloop.c`), so this is never taken for local, whatever
    /// came before or after.
    Unverified,
}

/// Outcome of a successful bind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// A new hop was recorded.
    New {
        /// Whether the hop forwards the agent rather than authenticates.
        forwarding: bool,
    },
    /// The same session and host key were bound before.
    AlreadyBound,
}

impl SessionBindings {
    /// Handles a `session-bind@openssh.com` request (`details` is the
    /// extension payload): checks the host key's signature over the session
    /// ID and the consistency with earlier bindings, then records the hop.
    ///
    /// Any attempt counts, also a failed one: a connection whose binding
    /// failed never sees destination-constrained keys, and is
    /// [`Reach::Unverified`] for good.
    ///
    /// # Errors
    ///
    /// Returns an error if the request is malformed, the signature doesn't
    /// verify, or the binding contradicts an earlier one.
    pub fn bind(&mut self, details: &[u8]) -> Result<Bound> {
        self.attempted = true;
        let bound = self.record(details);
        if bound.is_err() {
            self.failed = true;
        }
        bound
    }

    /// Checks and records one binding, see [`SessionBindings::bind`].
    fn record(&mut self, details: &[u8]) -> Result<Bound> {
        let request = decode_session_bind(details)?;
        ensure!(
            request.session_id.len() <= MAX_SESSION_ID_LEN,
            "a session ID of {} bytes is too long",
            request.session_id.len()
        );
        request.verify_signature().map_err(|error| {
            anyhow!("the host key's signature over the session ID doesn't verify: {error}")
        })?;
        for existing in &self.bindings {
            ensure!(
                existing.forwarding,
                "the connection is already bound for authentication"
            );
            if existing.session_id == request.session_id {
                ensure!(
                    existing.host_key == request.host_key,
                    "the session ID is already bound to another host key"
                );
                return Ok(Bound::AlreadyBound);
            }
        }
        ensure!(
            self.bindings.len() < MAX_BINDINGS,
            "more than {MAX_BINDINGS} session bindings on one connection"
        );
        self.bindings.push(Binding {
            host_key: request.host_key,
            session_id: request.session_id,
            forwarding: request.is_forwarding,
        });
        Ok(Bound::New {
            forwarding: request.is_forwarding,
        })
    }

    /// Whether ssh tried to bind this connection, i.e. it comes from an SSH
    /// session (possibly through forwarded agents) rather than a local tool.
    #[must_use]
    pub fn is_remote(&self) -> bool {
        self.attempted
    }

    /// Where the connection's requests come from: the least trusted of
    /// what its binds made it, in whatever order they came.
    #[must_use]
    pub fn reach(&self) -> Reach {
        if self.failed {
            Reach::Unverified
        } else if self.bindings.iter().any(|binding| binding.forwarding) {
            // Also when a bind for authentication followed: that is ssh on
            // the other machine, logging in with the forwarded agent.
            Reach::Forwarded
        } else {
            Reach::Local
        }
    }

    /// Where a request on this connection comes from, as far as ssh vouches
    /// for it: the host the agent was forwarded to last, and the first one
    /// if that is another. This machine's ssh connected to the first; every
    /// further hop is the word of the one before it. Unverified on a
    /// connection that isn't bound, whose binding failed, or that is bound
    /// to authenticate: that one is ssh's own, not a remote program's. A
    /// binding that failed after the agent was forwarded somewhere leaves
    /// the request coming from a host beyond that nobody vouches for: it is
    /// unverified, through the first host.
    #[must_use]
    pub fn forwarded_to(&self) -> (Destination, Option<Destination>) {
        let hop = |binding: &Binding| Destination::HostKey(fingerprint(&binding.host_key));
        if self.failed {
            let via = self
                .bindings
                .first()
                .filter(|first| first.forwarding)
                .map(hop);
            return (Destination::Unverified, via);
        }
        match (self.bindings.first(), self.bindings.last()) {
            (Some(first), Some(last)) if last.forwarding => {
                let via = (self.bindings.len() > 1).then(|| hop(first));
                (hop(last), via)
            }
            _ => (Destination::Unverified, None),
        }
    }

    /// The hosts a forwarded request came through between the first one the
    /// agent was forwarded to and the last (see
    /// [`SessionBindings::forwarded_to`]), in that order. Each is the word
    /// of the one before it. Empty unless the agent was forwarded on from
    /// the first host. After a binding that failed, every verified host
    /// after the first: the one the request comes from is unknown.
    #[must_use]
    pub fn forwarded_between(&self) -> Vec<Destination> {
        if self.failed {
            return match self.bindings.split_first() {
                Some((first, rest)) if first.forwarding => rest
                    .iter()
                    .filter(|binding| binding.forwarding)
                    .map(|binding| Destination::HostKey(fingerprint(&binding.host_key)))
                    .collect(),
                _ => Vec::new(),
            };
        }
        match self.bindings.last() {
            Some(last) if last.forwarding => between(&self.bindings)
                .iter()
                .map(|binding| Destination::HostKey(fingerprint(&binding.host_key)))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Where a request on this connection comes from if not from this
    /// machine: [`SessionBindings::forwarded_to`] and
    /// [`SessionBindings::forwarded_between`]. `None` for a local
    /// connection ([`Reach::Local`]).
    #[must_use]
    pub fn remote(&self) -> Option<Remote> {
        if self.reach() == Reach::Local {
            return None;
        }
        let (host, via) = self.forwarded_to();
        Some(Remote {
            host,
            via,
            further: self.forwarded_between(),
        })
    }

    /// Number of recorded hops.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    /// Whether no hop is recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }
}

/// Where a destination-constrained key may be used: from one hop to the next.
#[derive(Clone, PartialEq, Eq)]
pub struct DestinationConstraint {
    from: Hop,
    to: Hop,
    /// Host keys of types skagent can't decode, left out of `from` and `to`.
    skipped_host_keys: usize,
}

impl DestinationConstraint {
    /// How many host keys were left out because skagent doesn't know their
    /// type. Such keys could never match a binding anyway.
    #[must_use]
    pub fn skipped_host_keys(&self) -> usize {
        self.skipped_host_keys
    }

    /// Whether it can allow anything: its destination has a host key
    /// skagent knows, and so has the hop it starts from, unless that is
    /// this machine. One that can't is kept, and allows nothing.
    #[must_use]
    pub fn can_match(&self) -> bool {
        !self.to.keys.is_empty() && (self.from.hostname.is_none() || !self.from.keys.is_empty())
    }
}

/// A destination of a derived key in the configuration, as `ssh-add -h`
/// takes one: `host`, `user@host`, `jump>host` or `jump>user@host`. The
/// user is a pattern (`*`, `?`); the hosts are looked up in the
/// `known_hosts` files ([`ConfiguredDestination::resolve`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredDestination {
    /// The hop it is reached from; `None`: this machine.
    from: Option<String>,
    /// Pattern for the user to log in as; `None`: any.
    user: Option<String>,
    /// The host.
    to: String,
}

impl FromStr for ConfiguredDestination {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (from, to) = match text.split_once('>') {
            Some((from, to)) => (Some(from), to),
            None => (None, text),
        };
        ensure!(
            !to.contains('>'),
            "a destination is a host, or a host reached from another (jump>host)"
        );
        let (user, to) = match to.split_once('@') {
            Some((user, to)) => (Some(user), to),
            None => (None, to),
        };
        if let Some(from) = from {
            ensure!(
                !from.contains('@'),
                "the host a destination is reached from names no user"
            );
            check_host(from)?;
        }
        check_host(to)?;
        if let Some(user) = user {
            ensure!(
                !user.is_empty() && user.len() <= MAX_USER_PATTERN_LEN,
                "a destination's user is 1 to {MAX_USER_PATTERN_LEN} bytes"
            );
            ensure!(
                user.chars()
                    .all(|char| char.is_ascii_graphic() && char != '@'),
                "a destination's user is printable ASCII without spaces or @"
            );
        }
        Ok(Self {
            from: from.map(str::to_owned),
            user: user.map(str::to_owned),
            to: to.to_owned(),
        })
    }
}

/// A host name of a configured destination: a name or address as
/// `known_hosts` has it, `[address]` or `[host]:port` included.
fn check_host(host: &str) -> Result<()> {
    ensure!(
        !host.is_empty() && host.len() <= MAX_HOST_LEN,
        "a destination's host is 1 to {MAX_HOST_LEN} bytes"
    );
    if !host
        .chars()
        .all(|char| char.is_ascii_alphanumeric() || ".-_:[]".contains(char))
    {
        bail!("a destination's host is a name or an address, [host]:port for a port");
    }
    Ok(())
}

impl fmt::Display for ConfiguredDestination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(from) = &self.from {
            write!(formatter, "{from}>")?;
        }
        if let Some(user) = &self.user {
            write!(formatter, "{user}@")?;
        }
        formatter.write_str(&self.to)
    }
}

impl ConfiguredDestination {
    /// The constraint this destination is, with the host keys `hosts`
    /// holds for its hosts. Keys of types skagent doesn't know are left
    /// out, as from `ssh-add -h`'s. A host without a key skagent knows
    /// makes a constraint that allows nothing
    /// ([`DestinationConstraint::can_match`]), never one that allows more.
    #[must_use]
    pub fn resolve(&self, hosts: &KnownHosts) -> DestinationConstraint {
        let (from_keys, from_skipped) = self
            .from
            .as_deref()
            .map(|from| host_keys(hosts, from))
            .unwrap_or_default();
        let (to_keys, to_skipped) = host_keys(hosts, &self.to);
        DestinationConstraint {
            from: Hop {
                user: None,
                hostname: self.from.clone(),
                keys: from_keys,
            },
            to: Hop {
                user: self.user.clone(),
                hostname: Some(self.to.clone()),
                keys: to_keys,
            },
            skipped_host_keys: from_skipped.saturating_add(to_skipped),
        }
    }
}

/// The host keys `hosts` holds for `host` that skagent can decode, and how
/// many it can't.
fn host_keys(hosts: &KnownHosts, host: &str) -> (Vec<HopKey>, usize) {
    let mut skipped: usize = 0;
    let mut keys = Vec::new();
    for blob in hosts.keys_for(host) {
        match host_key(&blob) {
            Some(key) => keys.push(HopKey { key, is_ca: false }),
            None => skipped = skipped.saturating_add(1),
        }
    }
    (keys, skipped)
}

/// An encoded host key of a type skagent knows, whole.
fn host_key(blob: &[u8]) -> Option<KeyData> {
    let mut reader = Decoder::from_bytes(blob).ok()?;
    let mut peek = reader.clone();
    Algorithm::new(&String::decode(&mut peek).ok()?).ok()?;
    let key = KeyData::decode(&mut reader).ok()?;
    reader.is_finished().then_some(key)
}

impl DestinationConstraint {
    /// Where the key may be used, as `ssh-add -h` takes it: `jump` from this
    /// machine, `jump>alice@target` onwards.
    #[must_use]
    pub fn described(&self) -> String {
        let to = format!(
            "{}{}",
            self.to
                .user
                .as_deref()
                .map(|user| format!("{user}@"))
                .unwrap_or_default(),
            self.to.hostname.as_deref().unwrap_or("?")
        );
        match self.from.hostname.as_deref() {
            Some(from) => format!("{from}>{to}"),
            None => to,
        }
    }
}

impl fmt::Debug for DestinationConstraint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let from = self.from.hostname.as_deref().unwrap_or("(this machine)");
        let to = self.to.hostname.as_deref().unwrap_or("(any)");
        write!(
            formatter,
            "{from} ({} keys) > {}{to} ({} keys)",
            self.from.keys.len(),
            self.to
                .user
                .as_deref()
                .map(|user| format!("{user}@"))
                .unwrap_or_default(),
            self.to.keys.len()
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Hop {
    /// Glob pattern for the user to log in as; only on the "to" side.
    user: Option<String>,
    hostname: Option<String>,
    keys: Vec<HopKey>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HopKey {
    key: KeyData,
    is_ca: bool,
}

impl Hop {
    /// Whether `key` is one of this hop's plain host keys. CA entries only
    /// match host certificates, which skagent never binds.
    fn matches(&self, key: &KeyData) -> bool {
        self.keys
            .iter()
            .any(|entry| !entry.is_ca && entry.key == *key)
    }
}

/// Parses and validates the payload of a `restrict-destination-v00@openssh.com`
/// key constraint, with OpenSSH's rules: the first hop of a constraint has no
/// user and either a hostname with keys or neither (the machine skagent runs
/// on); the second always has a hostname and keys.
///
/// # Errors
///
/// Returns an error for anything malformed, inconsistent or reserved for
/// future use, and for an empty list.
pub fn parse_destination_constraints(details: &[u8]) -> Result<Vec<DestinationConstraint>> {
    let mut reader = Decoder::from_bytes(details)
        .map_err(|error| anyhow!("decoding destination constraints: {error}"))?;
    let mut constraints = Vec::new();
    while !reader.is_finished() {
        ensure!(
            constraints.len() < MAX_CONSTRAINTS,
            "more than {MAX_CONSTRAINTS} destination constraints"
        );
        let (from, to, reserved) = reader
            .read_prefixed(|constraint| -> Result<_, ssh_key::Error> {
                let from = constraint.read_prefixed(decode_hop)?;
                let to = constraint.read_prefixed(decode_hop)?;
                let reserved = Vec::<u8>::decode(constraint)?;
                finished(constraint)?;
                Ok((from, to, reserved))
            })
            .map_err(|error| anyhow!("decoding a destination constraint: {error}"))?;
        ensure!(
            reserved.is_empty(),
            "a destination constraint uses reserved fields skagent doesn't understand"
        );
        constraints.push(DestinationConstraint::validate(from, to)?);
    }
    ensure!(
        !constraints.is_empty(),
        "a destination restriction without any destination"
    );
    Ok(constraints)
}

/// A hop as read from the wire, not yet validated.
struct RawHop {
    user: String,
    hostname: String,
    reserved: Vec<u8>,
    keys: Vec<HopKey>,
    /// Keys of types skagent doesn't know, not in `keys`.
    skipped: usize,
}

impl RawHop {
    /// All keys that were sent, also the skipped ones.
    fn sent_keys(&self) -> usize {
        self.keys.len().saturating_add(self.skipped)
    }
}

fn decode_hop(reader: &mut Decoder<impl Reader>) -> Result<RawHop, ssh_key::Error> {
    let user = decode_name(reader)?;
    let hostname = decode_name(reader)?;
    let reserved = Vec::<u8>::decode(reader)?;
    let mut keys = Vec::new();
    let mut skipped: usize = 0;
    while !reader.is_finished() {
        let blob = Vec::<u8>::decode(reader)?;
        let is_ca = u8::decode(reader)? != 0;
        // Unknown type: skip. Known type but malformed: refuse.
        let mut blob = Decoder::from_bytes(blob.as_slice())?;
        let mut peek = blob.clone();
        if Algorithm::new(&String::decode(&mut peek)?).is_err() {
            skipped = skipped.saturating_add(1);
            continue;
        }
        let key = KeyData::decode(&mut blob)?;
        finished(&blob)?;
        keys.push(HopKey { key, is_ca });
    }
    Ok(RawHop {
        user,
        hostname,
        reserved,
        keys,
        skipped,
    })
}

impl DestinationConstraint {
    fn validate(from: RawHop, to: RawHop) -> Result<Self> {
        ensure!(
            from.reserved.is_empty() && to.reserved.is_empty(),
            "a destination constraint hop uses reserved fields skagent doesn't understand"
        );
        ensure!(
            from.user.is_empty(),
            "the first hop of a destination constraint names a user"
        );
        ensure!(
            from.hostname.is_empty() == (from.sent_keys() == 0),
            "the first hop of a destination constraint needs both a hostname and host keys, or neither"
        );
        ensure!(
            !to.hostname.is_empty() && to.sent_keys() > 0,
            "the destination of a destination constraint needs a hostname and host keys"
        );
        ensure!(
            to.user.len() <= MAX_USER_PATTERN_LEN,
            "the user pattern of a destination constraint is longer than {MAX_USER_PATTERN_LEN} bytes"
        );
        let present = |text: String| Some(text).filter(|text| !text.is_empty());
        let skipped_host_keys = from.skipped.saturating_add(to.skipped);
        Ok(Self {
            skipped_host_keys,
            from: Hop {
                user: None,
                hostname: present(from.hostname),
                keys: from.keys,
            },
            to: Hop {
                user: present(to.user),
                hostname: present(to.hostname),
                keys: to.keys,
            },
        })
    }
}

/// The bindings between the first and the last: the hops a connection was
/// forwarded through after the first.
fn between(bindings: &[Binding]) -> &[Binding] {
    match bindings.len().checked_sub(1) {
        Some(last) if last > 1 => bindings.get(1..last).unwrap_or_default(),
        _ => &[],
    }
}

/// Hostnames, as the constraints name them, of the hops of a permitted
/// connection: the first forwarding hop, the ones after it, and the final
/// destination.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Permitted<'a> {
    /// Destination of the first hop, if the connection was forwarded.
    pub forwarded_to: Option<&'a str>,
    /// Destinations of the forwarding hops after the first, in order.
    pub further: Vec<Option<&'a str>>,
    /// Destination of the last hop.
    pub destination: Option<&'a str>,
}

/// Whether a key with `constraints` may be seen and used on a connection with
/// `bindings`; `user` is the user a signature request logs in as (`None` for
/// listing, replacing and removing). Ported from OpenSSH's
/// `identity_permitted`: every bound hop must be allowed by some constraint
/// from the previous hop's host key, only the last hop may authenticate, and
/// a key that may be used at the last host but not beyond it is hidden on a
/// connection forwarded to that host.
///
/// # Errors
///
/// Returns an error naming why the key isn't permitted.
pub fn permitted<'a>(
    constraints: &'a [DestinationConstraint],
    bindings: &SessionBindings,
    user: Option<&str>,
) -> Result<Permitted<'a>> {
    let mut permitted = Permitted::default();
    if constraints.is_empty() {
        return Ok(permitted);
    }
    // Stricter than OpenSSH, which only looks for a bind that failed before
    // any succeeded: a failure at any point leaves hops nobody vouches for.
    ensure!(
        !bindings.failed,
        "binding this connection to its SSH session failed earlier"
    );
    let Some(last_index) = bindings.bindings.len().checked_sub(1) else {
        // A local connection, e.g. ssh-add on this machine.
        return Ok(permitted);
    };
    let mut from: Option<&KeyData> = None;
    for (index, binding) in bindings.bindings.iter().enumerate() {
        let is_last = index == last_index;
        if is_last {
            ensure!(
                !(binding.forwarding && user.is_some()),
                "a signature was requested on a hop bound for forwarding"
            );
        } else {
            ensure!(
                binding.forwarding,
                "a hop bound for authentication was forwarded further"
            );
        }
        let test_user = if is_last { user } else { None };
        let hostname = matching_constraint(constraints, from, Some(&binding.host_key), test_user)
            .context("the key's destination constraints don't allow this host")?
            .to
            .hostname
            .as_deref();
        if is_last {
            permitted.destination = hostname;
        } else if index == 0 {
            permitted.forwarded_to = hostname;
        } else {
            permitted.further.push(hostname);
        }
        from = Some(&binding.host_key);
    }
    if let Some(last) = bindings.bindings.last()
        && last.forwarding
        && user.is_none()
    {
        matching_constraint(constraints, Some(&last.host_key), None, None)
            .context("the key may be used at this host but not beyond it")?;
    }
    Ok(permitted)
}

/// The first constraint allowing the hop from `from` (`None`: this machine)
/// to `to` (`None`: anywhere) as `user`.
fn matching_constraint<'a>(
    constraints: &'a [DestinationConstraint],
    from: Option<&KeyData>,
    to: Option<&KeyData>,
    user: Option<&str>,
) -> Option<&'a DestinationConstraint> {
    constraints.iter().find(|constraint| {
        let from_matches = match from {
            None => constraint.from.hostname.is_none() && constraint.from.keys.is_empty(),
            Some(key) => constraint.from.matches(key),
        };
        // The user pattern last, and only for matching hosts: it's the
        // costly part. A constraint that allows no host (no key skagent
        // knows) allows nothing beyond it either.
        constraint.can_match()
            && from_matches
            && to.is_none_or(|key| constraint.to.matches(key))
            && match (constraint.to.user.as_deref(), user) {
                (Some(pattern), Some(user)) => glob_matches(pattern, user),
                _ => true,
            }
    })
}

/// OpenSSH's `match_pattern`: `*` matches any sequence, `?` any one
/// character, everything else itself.
#[must_use]
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0_usize, 0_usize);
    // Where the last `*` was, and which text position it currently absorbs up to.
    let mut star: Option<(usize, usize)> = None;
    loop {
        match (pattern.get(p), text.get(t)) {
            (Some('*'), _) => {
                star = Some((p, t));
                p = p.saturating_add(1);
            }
            (Some(&expected), Some(&actual)) if expected == '?' || expected == actual => {
                p = p.saturating_add(1);
                t = t.saturating_add(1);
            }
            (None, None) => return true,
            _ => match star {
                // Let the last `*` absorb one more character and retry.
                Some((star_p, star_t)) if star_t < text.len() => {
                    let absorbed = star_t.saturating_add(1);
                    star = Some((star_p, absorbed));
                    p = star_p.saturating_add(1);
                    t = absorbed;
                }
                _ => return false,
            },
        }
    }
}

/// A well-formed SSH public key user authentication request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserauthRequest {
    /// The session the request authenticates in.
    pub session_id: Vec<u8>,
    /// The user to log in as.
    pub user: String,
    /// The server's host key, for `publickey-hostbound-v00@openssh.com`.
    pub host_key: Option<KeyData>,
}

/// `data` as the public key user authentication request (RFC 4252 7) it
/// would be when ssh logs in with `key`, or `None`. User names longer than
/// [`MAX_USER_LEN`] bytes don't count as logins.
#[must_use]
pub fn parse_userauth_request(data: &[u8], key: &KeyData) -> Option<UserauthRequest> {
    let mut reader = Decoder::from_bytes(data).ok()?;
    let session_id = Vec::<u8>::decode(&mut reader).ok()?;
    if session_id.is_empty() || u8::decode(&mut reader).ok()? != USERAUTH_REQUEST {
        return None;
    }
    let user = decode_name(&mut reader).ok()?;
    if user.len() > MAX_USER_LEN {
        return None;
    }
    let service = decode_name(&mut reader).ok()?;
    let method = decode_name(&mut reader).ok()?;
    let signature_follows = u8::decode(&mut reader).ok()?;
    let algorithm = decode_name(&mut reader).ok()?;
    let signed_key = decode_key(&mut reader).ok()?;
    if service != "ssh-connection"
        || signature_follows != 1
        || Algorithm::new(&algorithm).ok()? != key.algorithm()
        || signed_key != *key
    {
        return None;
    }
    let host_key = match method.as_str() {
        "publickey" => None,
        "publickey-hostbound-v00@openssh.com" => Some(decode_key(&mut reader).ok()?),
        _ => return None,
    };
    reader.is_finished().then_some(UserauthRequest {
        session_id,
        user,
        host_key,
    })
}

/// The namespace of an SSHSIG signature request (`ssh-keygen -Y sign`,
/// git commit signing), or `None` if `data` isn't one that OpenSSH could
/// verify (`sshsig.c`): a namespace (`ssh-keygen` refuses an empty one), the
/// reserved field empty, the message's hash by SHA-256 or SHA-512 with the
/// length of its digest, nothing after it. Whether a request counts decides
/// what a key signs (a web origin's, a derived key) and whether it may go
/// without a touch: something merely shaped like one doesn't.
#[must_use]
pub fn parse_sshsig_request(data: &[u8]) -> Option<String> {
    let mut reader = Decoder::from_bytes(data.strip_prefix(b"SSHSIG")?).ok()?;
    let namespace = decode_name(&mut reader).ok()?;
    let reserved = Vec::<u8>::decode(&mut reader).ok()?;
    let hash_algorithm = decode_name(&mut reader).ok()?;
    let message_hash = Vec::<u8>::decode(&mut reader).ok()?;
    let digest_len = match hash_algorithm.as_str() {
        "sha256" => 32,
        "sha512" => 64,
        _ => return None,
    };
    (!namespace.is_empty()
        && reserved.is_empty()
        && message_hash.len() == digest_len
        && reader.is_finished())
    .then_some(namespace)
}

/// What a signature request is for, as shown in PIN prompts and touch
/// notifications. User, host and namespace names are sanitized for display
/// ([`display::shown`]): on a forwarded agent they come from another machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// Logging in somewhere over SSH.
    Login {
        /// The user to log in as.
        user: String,
        /// Where.
        destination: Destination,
        /// The first host the agent was forwarded to, for forwarded requests.
        forwarded_to: Option<Destination>,
        /// The hosts the agent was forwarded to after that one, in order,
        /// each the word of the one before it.
        further: Vec<Destination>,
    },
    /// An SSHSIG signature (`ssh-keygen -Y sign`, git commit signing).
    SignData {
        /// What kind of data, e.g. `git` or `file`.
        namespace: String,
        /// Where the request comes from, if not from this machine.
        from: Option<Remote>,
    },
    /// Data of no known kind.
    Unknown {
        /// Where the request comes from, if not from this machine.
        from: Option<Remote>,
    },
}

/// Where a request comes from that isn't this machine's
/// ([`SessionBindings::remote`]): through the agent forwarded to `via`, then
/// `further`, then `host`, each the word of the one before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    /// The host the agent was forwarded to last;
    /// [`Destination::Unverified`] where a bind failed or the connection
    /// was bound to authenticate.
    pub host: Destination,
    /// The first host the agent was forwarded to, if `host` isn't it.
    pub via: Option<Destination>,
    /// The hosts between `via` and `host`, in order.
    pub further: Vec<Destination>,
}

impl Remote {
    /// The same hosts by the names `hosts` hold their keys for, see
    /// [`Destination::hops_named_by`].
    #[must_use]
    pub fn named_by(self, hosts: &KnownHosts, asked: Option<&str>) -> Self {
        let (host, via) = Destination::hops_named_by(self.host, self.via, hosts, asked);
        Self {
            host,
            via,
            further: self
                .further
                .into_iter()
                .map(|hop| hop.named_by(hosts, None))
                .collect(),
        }
    }

    /// Whether one of its hosts is known by its key alone.
    #[must_use]
    pub fn lacks_name(&self) -> bool {
        self.host.lacks_name()
            || self.via.as_ref().is_some_and(Destination::lacks_name)
            || self.further.iter().any(Destination::lacks_name)
    }
}

impl fmt::Display for Remote {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut hops = self.via.iter().chain(&self.further).chain([&self.host]);
        if let Some(first) = hops.next() {
            write!(formatter, "through your agent forwarded to {first}")?;
        }
        for hop in hops {
            write!(formatter, ", then to {hop}")?;
        }
        Ok(())
    }
}

/// A host as far as the agent can tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    /// Named by the key's destination constraint.
    Named(String),
    /// Named by the user's `known_hosts` for the host key that signed the
    /// session ([`Destination::named_by`]), which holds that key for `others`
    /// other hosts too.
    Known {
        /// The name, see [`KnownHosts::name`].
        name: String,
        /// How many other hosts the files hold the key for.
        others: usize,
    },
    /// Identified by the host key that signed the session (fingerprint).
    HostKey(String),
    /// Not bound to a verified session.
    Unverified,
}

impl Destination {
    /// The same host, by the name `hosts` hold its key for, if they do.
    /// `asked`: the host ssh was told to connect to, if anything tells (see
    /// [`KnownHosts::name`]). A host that has a name keeps it.
    #[must_use]
    pub fn named_by(self, hosts: &KnownHosts, asked: Option<&str>) -> Self {
        match self {
            Self::HostKey(fingerprint) => match hosts.name(&fingerprint, asked) {
                Some(name) => Self::Known {
                    name: shown(&name.name),
                    others: name.others,
                },
                None => Self::HostKey(fingerprint),
            },
            named => named,
        }
    }

    /// Whether only the host's key is known: `known_hosts` may name it.
    #[must_use]
    pub const fn lacks_name(&self) -> bool {
        matches!(self, Self::HostKey(_))
    }

    /// A request's hosts by the names `hosts` hold their keys for: the
    /// `last` one, and the `first` the agent was forwarded to if that is
    /// another. `asked` is what this machine's ssh was told to connect to,
    /// so it goes with the first hop alone: it says nothing about a host
    /// further on.
    #[must_use]
    pub fn hops_named_by(
        last: Self,
        first: Option<Self>,
        hosts: &KnownHosts,
        asked: Option<&str>,
    ) -> (Self, Option<Self>) {
        match first {
            Some(first) => (
                last.named_by(hosts, None),
                Some(first.named_by(hosts, asked)),
            ),
            None => (last.named_by(hosts, asked), None),
        }
    }
}

impl Purpose {
    /// The same purpose, its hosts by the names `hosts` hold their keys
    /// for, see [`Destination::hops_named_by`]. A host further on is named
    /// by its key alone: what ssh was told says nothing about it.
    #[must_use]
    pub fn named_by(self, hosts: &KnownHosts, asked: Option<&str>) -> Self {
        match self {
            Self::Login {
                user,
                destination,
                forwarded_to,
                further,
            } => {
                let (destination, forwarded_to) =
                    Destination::hops_named_by(destination, forwarded_to, hosts, asked);
                Self::Login {
                    user,
                    destination,
                    forwarded_to,
                    further: further
                        .into_iter()
                        .map(|hop| hop.named_by(hosts, None))
                        .collect(),
                }
            }
            Self::SignData { namespace, from } => Self::SignData {
                namespace,
                from: from.map(|from| from.named_by(hosts, asked)),
            },
            Self::Unknown { from } => Self::Unknown {
                from: from.map(|from| from.named_by(hosts, asked)),
            },
        }
    }

    /// Whether a host of this purpose is known by its key alone.
    #[must_use]
    pub fn lacks_name(&self) -> bool {
        match self {
            Self::Login {
                destination,
                forwarded_to,
                further,
                ..
            } => {
                destination.lacks_name()
                    || forwarded_to.as_ref().is_some_and(Destination::lacks_name)
                    || further.iter().any(Destination::lacks_name)
            }
            Self::SignData { from, .. } | Self::Unknown { from } => {
                from.as_ref().is_some_and(Remote::lacks_name)
            }
        }
    }

    /// Where the request comes from, if not from this machine, for a
    /// request that isn't a login (a login names its hosts itself).
    #[must_use]
    pub fn remote(&self) -> Option<&Remote> {
        match self {
            Self::Login { .. } => None,
            Self::SignData { from, .. } | Self::Unknown { from } => from.as_ref(),
        }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Named(hostname) => formatter.write_str(hostname),
            Self::Known { name, others } => {
                let known = crate::known_hosts::Name {
                    name: name.clone(),
                    others: *others,
                };
                write!(formatter, "{known}")
            }
            Self::HostKey(fingerprint) => write!(formatter, "the host with key {fingerprint}"),
            Self::Unverified => formatter.write_str("an unverified host"),
        }
    }
}

impl fmt::Display for Purpose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Login {
                user,
                destination,
                forwarded_to,
                further,
            } => {
                write!(formatter, "log in as \"{user}\" to {destination}")?;
                if let Some(forwarded_to) = forwarded_to {
                    write!(
                        formatter,
                        " (through your agent forwarded to {forwarded_to}"
                    )?;
                    for hop in further {
                        write!(formatter, ", then to {hop}")?;
                    }
                    formatter.write_str(")")?;
                }
                Ok(())
            }
            Self::SignData { namespace, from } => {
                write!(formatter, "sign \"{namespace}\" data")?;
                from.as_ref()
                    .map_or(Ok(()), |from| write!(formatter, " ({from})"))
            }
            Self::Unknown { from } => {
                formatter.write_str("sign data of an unknown kind")?;
                from.as_ref()
                    .map_or(Ok(()), |from| write!(formatter, " ({from})"))
            }
        }
    }
}

/// Checks a signature request against the key's destination constraints and
/// the websafe rule, on a connection with `bindings`. Returns what the
/// signature is for.
///
/// # Errors
///
/// Returns an error naming the rule the request breaks.
pub fn authorize_signature(
    key: &KeyData,
    application: &str,
    constraints: &[DestinationConstraint],
    bindings: &SessionBindings,
    data: &[u8],
) -> Result<Purpose> {
    let userauth = parse_userauth_request(data, key);
    let mut named = Permitted::default();
    if !constraints.is_empty() {
        let last = bindings.bindings.last().context(
            "a destination-constrained key only signs on connections bound to an SSH session",
        )?;
        let request = userauth
            .as_ref()
            .context("a destination-constrained key only signs SSH user authentication requests")?;
        named = permitted(constraints, bindings, Some(&request.user))?;
        ensure!(
            request.session_id == last.session_id,
            "the request authenticates in another session than the one most recently bound"
        );
        ensure!(
            bindings.bindings.len() == 1 || request.host_key.is_some(),
            "a forwarded authentication request doesn't name its host key"
        );
        if let Some(host_key) = &request.host_key {
            ensure!(
                *host_key == last.host_key,
                "the host key in the request isn't the one most recently bound"
            );
        }
    }
    let sshsig = parse_sshsig_request(data);
    if !application.starts_with(SSH_APPLICATION_PREFIX) {
        ensure!(
            userauth.is_some() || sshsig.is_some(),
            "the key for the web origin {} only signs SSH logins and SSHSIG data",
            shown(application)
        );
    }
    Ok(describe(userauth, sshsig, bindings, &named))
}

fn describe(
    userauth: Option<UserauthRequest>,
    sshsig: Option<String>,
    bindings: &SessionBindings,
    named: &Permitted<'_>,
) -> Purpose {
    let Some(request) = userauth else {
        let from = bindings.remote();
        return match sshsig {
            Some(namespace) => Purpose::SignData {
                namespace: shown(&namespace),
                from,
            },
            None => Purpose::Unknown { from },
        };
    };
    // Only a request for the most recently bound, authenticating session
    // names a verified host, and only on a connection no bind failed on.
    let verified = bindings.bindings.last().filter(|last| {
        !bindings.failed
            && !last.forwarding
            && last.session_id == request.session_id
            && request
                .host_key
                .as_ref()
                .is_none_or(|host_key| *host_key == last.host_key)
    });
    let destination = match (named.destination, verified) {
        (Some(hostname), Some(_)) => Destination::Named(shown(hostname)),
        (None, Some(last)) => Destination::HostKey(fingerprint(&last.host_key)),
        (_, None) => Destination::Unverified,
    };
    let hop = |binding: &Binding, hostname: Option<&str>| {
        hostname.map_or_else(
            || Destination::HostKey(fingerprint(&binding.host_key)),
            |hostname| Destination::Named(shown(hostname)),
        )
    };
    // The hosts the agent was forwarded to, in order: every hop bound for
    // forwarding, also when the request's own session wasn't bound. A
    // constrained key's are those before the last ([`permitted`]).
    let mut forwarding = bindings
        .bindings
        .iter()
        .filter(|binding| binding.forwarding);
    let forwarded_to = forwarding
        .next()
        .map(|first| hop(first, named.forwarded_to));
    let further = forwarding
        .enumerate()
        .map(|(index, binding)| hop(binding, named.further.get(index).copied().flatten()))
        .collect();
    Purpose::Login {
        user: shown(&request.user),
        destination,
        forwarded_to,
        further,
    }
}

fn fingerprint(key: &KeyData) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// `text` from the signed data or a constraint, safe to show.
fn shown(text: &str) -> String {
    display::shown(text, MAX_NAME_CHARS)
}

/// The fields of a `session-bind@openssh.com` request, nothing after them.
fn decode_session_bind(details: &[u8]) -> Result<SessionBind> {
    let decoded = (|| -> Result<SessionBind, ssh_key::Error> {
        let mut reader = Decoder::from_bytes(details)?;
        let host_key = decode_key(&mut reader)?;
        let session_id = Vec::<u8>::decode(&mut reader)?;
        let signature = reader.read_prefixed(|nested| {
            let signature = Signature::decode(nested)?;
            finished(nested)?;
            Ok::<_, ssh_key::Error>(signature)
        })?;
        let is_forwarding = u8::decode(&mut reader)? != 0;
        finished(&reader)?;
        Ok(SessionBind {
            host_key,
            session_id,
            signature,
            is_forwarding,
        })
    })();
    decoded.map_err(|error| anyhow!("decoding a session-bind request: {error}"))
}

/// A `string` holding exactly one encoded public key.
fn decode_key(reader: &mut Decoder<impl Reader>) -> Result<KeyData, ssh_key::Error> {
    reader.read_prefixed(|nested| {
        let key = KeyData::decode(nested)?;
        finished(nested)?;
        Ok(key)
    })
}

/// A `string` holding UTF-8 without NUL, like OpenSSH's `sshbuf_get_cstring`.
fn decode_name(reader: &mut Decoder<impl Reader>) -> Result<String, ssh_key::Error> {
    let name = String::decode(reader)?;
    if name.contains('\0') {
        return Err(ssh_encoding::Error::CharacterEncoding.into());
    }
    Ok(name)
}

fn finished(reader: &Decoder<impl Reader>) -> Result<(), ssh_key::Error> {
    if reader.is_finished() {
        Ok(())
    } else {
        Err(ssh_encoding::Error::TrailingData {
            remaining: reader.remaining_len(),
        }
        .into())
    }
}
