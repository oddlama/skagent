//! Names for hosts, from the user's `known_hosts` files.
//!
//! A session binding proves which host key a login is for, and nothing
//! about what the host is called (`destination.rs`). ssh checked that key
//! against the name it was told to connect to, and keeps both in
//! `known_hosts`. Looking the key up there gives the name the user knows the
//! host by, with the trust ssh itself places in those files. A host whose
//! key they don't hold stays "the host with key SHA256:…".
//!
//! A hashed line (`HashKnownHosts`) can't be read, only tried: against the
//! host ssh was told to connect to, which the process list tells
//! ([`host_of`]). That is a hint, and stays one: it never names a host, it
//! picks among the names the files hold for the key, or is found to be one
//! of them.
//!
//! What a file says only ever names a host, with one exception the user
//! asks for: the destinations of a derived key in the configuration are
//! looked up here ([`KnownHosts::keys_for`]) when the agent starts, as
//! `ssh-add -h` looks them up when it adds a key. A line this code can't
//! read names nothing and holds no key for anyone.

use std::fs;
use std::io::{self, Read as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::watch;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};

use crate::destination::glob_matches;

/// One in-flight read for a set of files. A stuck mount must not consume
/// Tokio's blocking pool or prevent shutdown. A late answer isn't cached:
/// the next request starts a new read once the worker has finished.
#[derive(Debug, Default)]
pub struct HostFiles {
    paths: Arc<Vec<PathBuf>>,
    reading: Mutex<Option<watch::Receiver<Option<KnownHosts>>>>,
}

impl HostFiles {
    /// A snapshot of paths, not their contents.
    #[must_use]
    pub fn new(paths: Vec<PathBuf>) -> Self {
        Self {
            paths: Arc::new(paths),
            ..Self::default()
        }
    }

    fn subscribe(&self) -> Option<watch::Receiver<Option<KnownHosts>>> {
        let mut reading = self.reading.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(active) = reading
            .as_ref()
            .filter(|rx| matches!(rx.has_changed(), Ok(false)))
        {
            return Some(active.clone());
        }
        let (send, receive) = watch::channel(None);
        let files = Arc::clone(&self.paths);
        if let Err(error) = std::thread::Builder::new()
            .name("known-hosts".into())
            .spawn(move || {
                let _ = send.send(Some(KnownHosts::read(&files)));
            })
        {
            tracing::warn!(%error, "could not start known_hosts reader");
            return None;
        }
        *reading = Some(receive.clone());
        Some(receive)
    }

    /// Wait at most one second. Missing keys cannot resolve destinations.
    pub async fn read(&self) -> KnownHosts {
        if self.paths.is_empty() {
            return KnownHosts::default();
        }
        let Some(mut receive) = self.subscribe() else {
            return KnownHosts::default();
        };
        if let Ok(Ok(())) = tokio::time::timeout(Duration::from_secs(1), receive.changed()).await {
            return receive.borrow().clone().unwrap_or_default();
        }
        tracing::warn!(
            "known_hosts unavailable within one second; no names or host keys from files"
        );
        KnownHosts::default()
    }
}

/// Largest file read. One with every host of a large organisation is a few
/// hundred kilobytes.
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Marks a line whose key is revoked: never accepted, for any host.
const REVOKED: &str = "@revoked";

/// What a hashed host name starts with: `|1|salt|hash`, HMAC-SHA1.
const HASHED: &str = "|1|";

/// The files OpenSSH reads without `UserKnownHostsFile` and
/// `GlobalKnownHostsFile`: the user's below `home`, and the system's.
#[must_use]
pub fn default_files(home: Option<&Path>) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Some(home) = home {
        files.push(home.join(".ssh/known_hosts"));
        files.push(home.join(".ssh/known_hosts2"));
    }
    files.push(PathBuf::from("/etc/ssh/ssh_known_hosts"));
    files.push(PathBuf::from("/etc/ssh/ssh_known_hosts2"));
    files
}

/// What a host key is called.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// The name: the one ssh was told to connect to if the files hold the
    /// key for it, else the first they hold it for.
    pub name: String,
    /// How many other hosts the files hold the same key for. Told, since
    /// the session could be with any of them.
    pub others: usize,
}

impl std::fmt::Display for Name {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.others {
            0 => formatter.write_str(&self.name),
            1 => write!(formatter, "{} or 1 other", self.name),
            others => write!(formatter, "{} or {others} others", self.name),
        }
    }
}

/// The lines of `known_hosts` files that name host keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownHosts {
    lines: Vec<Line>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    /// Of the line's key, as OpenSSH prints it: `SHA256:…`.
    fingerprint: String,
    /// The line's key, encoded.
    key: Vec<u8>,
    hosts: Hosts,
    revoked: bool,
}

/// The first field of a line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Hosts {
    /// Patterns as written, in lower case: names, addresses, `[name]:port`,
    /// wildcards, `!` for all but.
    Patterns(Vec<String>),
    /// One name nobody can read.
    Hashed { salt: Vec<u8>, hash: Vec<u8> },
}

impl KnownHosts {
    /// The lines of one file's `text`. Comments, certificate authorities,
    /// and whatever isn't a line of the format name nothing.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        Self {
            lines: text.lines().filter_map(line).collect(),
        }
    }

    /// The lines of `files`, in their order. A file that isn't there, can't
    /// be read or is larger than any `known_hosts` names nothing.
    #[must_use]
    pub fn read(files: &[PathBuf]) -> Self {
        let mut lines = Vec::new();
        for file in files {
            match text_of(file) {
                Ok(Some(text)) => lines.extend(text.lines().filter_map(line)),
                Ok(None) => {}
                Err(error) => tracing::debug!(
                    file = %file.display(),
                    %error,
                    "can't read this file to name hosts by their keys"
                ),
            }
        }
        Self { lines }
    }

    /// Whether no line names a host key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// The host keys the files hold for `host`, as `ssh-add -h` looks them
    /// up (`hostfile.c`, `load_hostkeys`): of every line whose patterns hold
    /// for `host` or whose hashed name is `host`, in the files' order, each
    /// key once. Never a key that any line revokes: ssh takes it for no
    /// host. Certificate authorities aren't read, and could only ever
    /// match host certificates, which skagent can't bind.
    #[must_use]
    pub fn keys_for(&self, host: &str) -> Vec<Vec<u8>> {
        let host = host.to_ascii_lowercase();
        let mut keys: Vec<Vec<u8>> = Vec::new();
        for line in &self.lines {
            if !line.revoked && line.hosts.holds(&host) && !keys.contains(&line.key) {
                keys.push(line.key.clone());
            }
        }
        keys.retain(|key| {
            !self
                .lines
                .iter()
                .any(|line| line.revoked && line.key == *key)
        });
        keys
    }

    /// What the host key with `fingerprint` (`SHA256:…`) is called. `asked`:
    /// the host ssh was told to connect to, if anything tells; the name if
    /// the files hold the key for it.
    ///
    /// `None` for a key no line names, and for a revoked one: ssh takes it
    /// for no host, whatever other lines say.
    #[must_use]
    pub fn name(&self, fingerprint: &str, asked: Option<&str>) -> Option<Name> {
        let lines: Vec<&Line> = self
            .lines
            .iter()
            .filter(|line| line.fingerprint == fingerprint)
            .collect();
        if lines.iter().any(|line| line.revoked) {
            return None;
        }
        let asked = asked.map(str::to_ascii_lowercase);
        if let Some(asked) = asked.as_deref().filter(|asked| !asked.is_empty())
            && let Some(name) = lines.iter().find_map(|line| line.hosts.called(asked))
        {
            return Some(Name { name, others: 0 });
        }
        let mut names: Vec<String> = Vec::new();
        for line in &lines {
            if let Some(name) = line.hosts.first_name()
                && !names.contains(&name)
            {
                names.push(name);
            }
        }
        let (first, others) = names.split_first()?;
        Some(Name {
            name: first.clone(),
            others: others.len(),
        })
    }
}

impl Hosts {
    /// Whether the line is for `host` (in lower case) itself, as OpenSSH
    /// matches a host against a line: a pattern, or the hashed name.
    fn holds(&self, host: &str) -> bool {
        match self {
            Self::Hashed { salt, hash } => hashed(salt, host).as_deref() == Some(hash.as_slice()),
            Self::Patterns(patterns) => matches(patterns, host),
        }
    }

    /// `asked` as this line knows it, if it does: `asked` itself, or with
    /// the port the line holds it for.
    fn called(&self, asked: &str) -> Option<String> {
        match self {
            Self::Hashed { salt, hash } => {
                (hashed(salt, asked).as_deref() == Some(hash.as_slice())).then(|| asked.to_owned())
            }
            Self::Patterns(patterns) => {
                if matches(patterns, asked) {
                    return Some(asked.to_owned());
                }
                patterns
                    .iter()
                    .filter_map(|pattern| with_port(pattern))
                    .find(|(host, _)| *host == asked)
                    .map(|(host, port)| format!("{host}:{port}"))
            }
        }
    }

    /// The first name the line spells out: a host's before an address, and
    /// no pattern.
    fn first_name(&self) -> Option<String> {
        let Self::Patterns(patterns) = self else {
            return None;
        };
        let names: Vec<(String, bool)> = patterns
            .iter()
            .filter(|pattern| !pattern.starts_with('!') && !pattern.contains(['*', '?']))
            .map(|pattern| match with_port(pattern) {
                Some((host, port)) => (format!("{host}:{port}"), is_address(host)),
                None => (pattern.clone(), is_address(pattern)),
            })
            .collect();
        names
            .iter()
            .find(|(_, address)| !address)
            .or_else(|| names.first())
            .map(|(name, _)| name.clone())
    }
}

/// The host ssh was told to connect to, from its destination argument as
/// the process list has it: `host`, `user@host` or `ssh://user@host:port`.
/// In lower case, as `known_hosts` has names.
#[must_use]
pub fn host_of(destination: &str) -> Option<String> {
    let (uri, rest) = match destination.strip_prefix("ssh://") {
        Some(rest) => (true, rest.split('/').next().unwrap_or(rest)),
        None => (false, destination),
    };
    let host = rest.rsplit_once('@').map_or(rest, |(_user, host)| host);
    let host = if let Some(bracketed) = host.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or(bracketed)
    } else if uri {
        // Only a URI has a port, and only after a name or an IPv4 address.
        match host.rsplit_once(':') {
            Some((name, port)) if !name.contains(':') && is_port(port) => name,
            _ => host,
        }
    } else {
        host
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// One line: an optional marker, the hosts, the key's type, the key, and a
/// comment nobody reads.
fn line(text: &str) -> Option<Line> {
    let text = text.trim();
    if text.is_empty() || text.starts_with('#') {
        return None;
    }
    let mut fields = text.split_ascii_whitespace();
    let mut hosts = fields.next()?;
    let mut revoked = false;
    if hosts.starts_with('@') {
        // A certificate authority's key is no host's, and a marker this
        // code doesn't know could mean anything.
        if hosts != REVOKED {
            return None;
        }
        revoked = true;
        hosts = fields.next()?;
    }
    let _key_type = fields.next()?;
    let key = STANDARD.decode(fields.next()?).ok()?;
    if key.is_empty() {
        return None;
    }
    let hosts = match hosts.strip_prefix(HASHED) {
        Some(hashed) => {
            let (salt, hash) = hashed.split_once('|')?;
            Hosts::Hashed {
                salt: STANDARD.decode(salt).ok()?,
                hash: STANDARD.decode(hash).ok()?,
            }
        }
        None => Hosts::Patterns(
            hosts
                .split(',')
                .filter(|pattern| !pattern.is_empty())
                .map(str::to_ascii_lowercase)
                .collect(),
        ),
    };
    Some(Line {
        fingerprint: fingerprint(&key),
        key,
        hosts,
        revoked,
    })
}

/// The fingerprint of an encoded public key, as OpenSSH and
/// `ssh_key::Fingerprint` print it.
#[must_use]
pub fn fingerprint(key: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(key)))
}

/// A file's text, `None` if it isn't there.
fn text_of(file: &Path) -> io::Result<Option<String>> {
    let opened = match fs::File::open(file) {
        Ok(opened) => opened,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    opened
        .take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).is_ok_and(|read| read > MAX_FILE_BYTES) {
        return Err(io::Error::other(format!(
            "larger than {MAX_FILE_BYTES} bytes"
        )));
    }
    // A comment in another encoding doesn't keep the rest from being read.
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

/// What a hashed line holds for `host` with `salt`.
fn hashed(salt: &[u8], host: &str) -> Option<Vec<u8>> {
    let mut mac = Hmac::<Sha1>::new_from_slice(salt).ok()?;
    mac.update(host.as_bytes());
    Some(mac.finalize().into_bytes().to_vec())
}

/// Whether `patterns` hold for `host`, as OpenSSH reads a line: one of them
/// matches, and none of those with a `!`.
fn matches(patterns: &[String], host: &str) -> bool {
    let mut matched = false;
    for pattern in patterns {
        match pattern.strip_prefix('!') {
            Some(negated) => {
                if glob_matches(negated, host) {
                    return false;
                }
            }
            None => matched = matched || glob_matches(pattern, host),
        }
    }
    matched
}

/// `[host]:port` as its parts.
fn with_port(pattern: &str) -> Option<(&str, &str)> {
    let (host, port) = pattern.strip_prefix('[')?.split_once("]:")?;
    (!host.is_empty() && is_port(port)).then_some((host, port))
}

fn is_port(port: &str) -> bool {
    !port.is_empty() && port.chars().all(|digit| digit.is_ascii_digit())
}

fn is_address(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
}
