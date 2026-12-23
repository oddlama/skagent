//! Durable active and removed key records. Publish only after committing recovery data.
use super::descriptor::{Descriptor, MAX_COMMENT_BYTES, Mode, Recovery, check_comment, check_type};
use super::machine::BootState;
use crate::state_files::{self, hex, parse_hex};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use skagent_core::pin_cache::{CredentialKey, KeyId};
use skagent_core::seed::KeyType;
use skagent_fido::{AGE_PUBLIC_KEY_BYTES, SSH_DERIVED_RP_ID, SshCredential};
use ssh_agent_lib::proto::{Identity, PublicCredential};
use ssh_agent_lib::ssh_key::public::KeyData;
use ssh_agent_lib::ssh_key::{HashAlg, PublicKey};
use std::path::{Path, PathBuf};

/// The file's name in `$XDG_STATE_HOME/skagent`.
pub const DEFAULT_SSH_NAME: &str = "ssh.toml";

/// Most derived keys kept.
pub const MAX_KEYS: usize = 256;

/// The most the known derived keys take of a listing (the answer to
/// `REQUEST_IDENTITIES`), which ssh reads up to 256 KiB and not at all
/// beyond ([`crate::frames::fitting`]): the rest is for sk keys. A key that
/// would take more isn't made, recovered or added.
pub const MAX_LISTED_BYTES: usize = 224 * 1024;

/// Two SSH strings: the largest blob (ML-DSA-87/P-384) and its longest
/// descriptor plus a space and user comment. ML-DSA-44's descriptor alone
/// is three bytes longer, but its blob is much smaller.
pub const MAX_IDENTITY_BYTES: usize = 4 + 2717 + 4 + 88 + 1 + MAX_COMMENT_BYTES;

const HEADER: &str = "\
# skagent: the SSH keys it derived from security keys. Nothing here is
# secret; signing with a key takes its security key, the PIN and a touch.
# The descriptor in each key's comment recovers it. Written by skagent,
# don't edit.
";

/// An SSH key derived from a security key, as the agent knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedKey {
    credential: SshCredential,
    /// The credential's public key, which checks the security key's answers.
    credential_key: [u8; AGE_PUBLIC_KEY_BYTES],
    descriptor: Descriptor,
    /// Its public key, of the descriptor's type.
    public: KeyData,
    /// The user's comment, after the descriptor.
    comment: Option<String>,
    /// Whether a derivation showed that its credential derives it: not yet
    /// for a key a load added from the configuration, whose credential is
    /// only the one the security key listed.
    verified: bool,
    /// For a key of the mode `host`: the boot state it was made (or
    /// recovered) in, if this machine knows it. Not for one the
    /// configuration names: that one is derived in the state the machine
    /// is in.
    boot: Option<BootState>,
}

impl DerivedKey {
    /// A key derived from `credential` (whose public key is
    /// `credential_key`), described by `descriptor`, whose public key is
    /// `public`.
    ///
    /// # Errors
    ///
    /// Returns an error for a public key of another type than the
    /// descriptor's, or a comment longer than [`MAX_COMMENT_BYTES`] or with
    /// control characters.
    pub fn new(
        credential: SshCredential,
        credential_key: [u8; AGE_PUBLIC_KEY_BYTES],
        descriptor: Descriptor,
        public: KeyData,
        comment: Option<String>,
    ) -> Result<Self> {
        check_type(&public, &descriptor)?;
        if let Some(comment) = &comment {
            check_comment(comment)?;
        }
        Ok(Self {
            credential,
            credential_key,
            descriptor,
            public,
            comment: comment.filter(|comment| !comment.is_empty()),
            verified: true,
            boot: None,
        })
    }

    /// The same key, made (or recovered) in the boot state `boot`.
    ///
    /// # Errors
    ///
    /// Returns an error if the key isn't bound to a boot state.
    pub fn in_boot_state(self, boot: BootState) -> Result<Self> {
        ensure!(
            self.descriptor.mode == Mode::Host,
            "{} isn't bound to a boot state",
            self.descriptor
        );
        Ok(Self {
            boot: Some(boot),
            ..self
        })
    }

    /// The boot state it was made in, for a key bound to one, where it is
    /// known.
    #[must_use]
    pub fn boot(&self) -> Option<BootState> {
        self.boot
    }

    /// The same key, not yet shown to be derived from its credential: one a
    /// load adds from the configuration.
    #[must_use]
    pub fn unverified(self) -> Self {
        Self {
            verified: false,
            ..self
        }
    }

    /// Whether a derivation showed that its credential derives it.
    #[must_use]
    pub fn verified(&self) -> bool {
        self.verified
    }

    /// The credential it is derived from.
    #[must_use]
    pub fn credential(&self) -> &SshCredential {
        &self.credential
    }

    /// The credential's public key.
    #[must_use]
    pub fn credential_key(&self) -> &[u8; AGE_PUBLIC_KEY_BYTES] {
        &self.credential_key
    }

    /// What recovers it.
    #[must_use]
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    /// Its public key.
    #[must_use]
    pub fn public(&self) -> &KeyData {
        &self.public
    }

    /// The public key as it appears on the wire.
    #[must_use]
    pub fn key_data(&self) -> KeyData {
        self.public.clone()
    }

    /// Whether `key` is this key.
    #[must_use]
    pub fn matches(&self, key: &KeyData) -> bool {
        *key == self.public
    }

    /// `SHA256:...`, as `ssh-add -l` shows it.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.key_data().fingerprint(HashAlg::Sha256).to_string()
    }

    /// The comment: the descriptor, then the user's.
    #[must_use]
    pub fn comment(&self) -> String {
        self.descriptor.comment(self.comment.as_deref())
    }

    /// The user's comment alone, if any.
    #[must_use]
    pub fn user_comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }

    /// What its entry takes of a listing ([`DerivedKey::identity`]).
    #[must_use]
    pub fn listed_bytes(&self) -> usize {
        use ssh_agent_lib::ssh_encoding::Encode as _;
        self.identity().encoded_len().unwrap_or(usize::MAX)
    }

    /// The `REQUEST_IDENTITIES` entry for this key.
    #[must_use]
    pub fn identity(&self) -> Identity {
        Identity {
            credential: PublicCredential::Key(self.key_data()),
            comment: self.comment(),
        }
    }

    /// The public key line: `ssh-ed25519 AAAA… skagent:v1:…`, or another
    /// type's.
    ///
    /// # Errors
    ///
    /// Returns an error if the key can't be encoded.
    pub fn line(&self) -> Result<String> {
        PublicKey::new(self.key_data(), self.comment())
            .to_openssh()
            .context("encoding a derived key's public key")
    }

    /// The credential as routing, the PIN cache and the bindings know it.
    #[must_use]
    pub fn key(&self) -> CredentialKey {
        CredentialKey::new(SSH_DERIVED_RP_ID, self.credential.id())
    }

    /// The key as tickets know it: one of its credential's.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        KeyId::derived(self.key(), self.descriptor.digest())
    }
}

/// The derived keys the agent knows.
///
/// Their file is what recovers them: a key's derivation id is random, and
/// no security key can tell it. It is never replaced by anything the agent
/// didn't read from it: a file that can't be read is left as it is, and
/// nothing changes until it can be ([`DerivedKeys::remembered_in`]). One
/// agent at a time changes it, and only what it read: a change is written
/// down before the agent makes it ([`DerivedKeys::add`],
/// [`DerivedKeys::remove`]). A removed key stays in the file, marked, so
/// that `skagent ssh recover` brings it back.
#[derive(Debug)]
pub struct DerivedKeys {
    known: Vec<DerivedKey>,
    /// Keys removed (`ssh-add -d`, `-D`), kept to recover them.
    removed: Vec<DerivedKey>,
    store: Store,
}

/// Where the derived keys are remembered.
#[derive(Debug)]
enum Store {
    /// Nowhere: the keys last as long as the agent. Only for tests
    /// ([`DerivedKeys::in_memory_for_tests`]); an agent without a place for
    /// its file gets [`Store::Unusable`].
    Memory,
    /// In `path`, which this agent alone writes while `_lock` is open
    /// ([`state_files::lock`]). `text`: what the file held when the agent
    /// last read or wrote it, `None` for no file.
    File {
        path: PathBuf,
        _lock: std::fs::File,
        text: Option<String>,
        sync: fn(&std::fs::File) -> std::io::Result<()>,
        uncertain: bool,
    },
    /// Nowhere, and nothing changes: `reason` says why.
    Unusable {
        reason: String,
        health: state_files::Health,
    },
}

impl Store {
    /// Writes `known` and `removed` down, before the agent's own lists
    /// change: only over what the file held when the agent last read or
    /// wrote it.
    fn write(&mut self, known: &[DerivedKey], removed: &[DerivedKey]) -> Result<()> {
        match self {
            Self::Memory => Ok(()),
            Self::Unusable { reason, .. } => bail!("{reason}"),
            Self::File {
                path,
                text,
                sync,
                uncertain,
                ..
            } => state_files::commit(path, || {
                ensure!(
                    !*uncertain,
                    "{} was replaced but its durability is unknown; inspect it and restart skagent",
                    path.display()
                );
                let now = state_files::read(path)?;
                ensure!(
                    now == *text,
                    "{} changed since skagent read it; it changes nothing in it until the agent is \
                     restarted",
                    path.display()
                );
                let written = remembered_text(known, removed)?;
                if let Err(error) = state_files::write_with(path, &written, *sync) {
                    *uncertain = crate::errors::has::<state_files::DurabilityUnknown>(&error);
                    return Err(error).with_context(|| format!("writing {}", path.display()));
                }
                *text = Some(written);
                Ok(())
            }),
        }
    }
}

impl DerivedKeys {
    /// Keys remembered nowhere, made anyway: each one is lost with the
    /// agent, and with it the only record of its derivation id. For tests
    /// only; an agent without a place for the file gets
    /// [`DerivedKeys::unavailable`], which makes none.
    #[must_use]
    pub fn in_memory_for_tests() -> Self {
        Self::kept_in(Store::Memory)
    }

    fn kept_in(store: Store) -> Self {
        Self {
            known: Vec::new(),
            removed: Vec::new(),
            store,
        }
    }

    /// The keys remembered in `file`, and remembered there from now on, by
    /// this agent alone: it holds the file's lock while it lives.
    ///
    /// A file that can't be read, or holds what skagent wouldn't have
    /// written (two public keys for one credential), is kept as it is: the
    /// agent starts without derived keys and makes none until the file is
    /// fixed or moved away and the agent restarted. While another agent
    /// holds the lock, this one signs with the keys it read and changes
    /// nothing.
    #[must_use]
    pub fn remembered_in(file: PathBuf) -> Self {
        let lock = state_files::lock(&file);
        let (known, removed, text) = match read_remembered(&file) {
            Ok(read) => read,
            Err(error) => {
                let error = format!("{error:#}");
                tracing::error!(
                    file = %file.display(),
                    %error,
                    "can't read the derived SSH keys; their file is kept as it is, and no derived \
                     key is made until it is fixed or moved away"
                );
                return Self::kept_in(Store::Unusable {
                    health: state_files::Health::Unreadable,
                    reason: format!(
                        "{} can't be read ({error}); inspect the file and restart skagent",
                        file.display()
                    ),
                });
            }
        };
        let store = match lock {
            Ok(Some(lock)) => Store::File {
                path: file,
                _lock: lock,
                text,
                sync: std::fs::File::sync_all,
                uncertain: false,
            },
            Ok(None) => {
                tracing::warn!(
                    file = %file.display(),
                    "another skagent holds the derived SSH keys' file: this one signs with the \
                     keys in it and changes nothing"
                );
                Store::Unusable {
                    health: state_files::Health::ReadOnly,
                    reason: format!(
                        "another skagent holds {}; only one agent at a time changes it",
                        file.display()
                    ),
                }
            }
            Err(error) => {
                let error = format!("{error:#}");
                tracing::error!(
                    file = %file.display(),
                    %error,
                    "can't lock the derived SSH keys' file: this agent changes nothing in it"
                );
                Store::Unusable {
                    health: state_files::Health::ReadOnly,
                    reason: format!(
                        "{} can't be locked ({error}), so skagent changes nothing in it",
                        file.display()
                    ),
                }
            }
        };
        Self {
            known,
            removed,
            store,
        }
    }

    /// Simulates a failure of the directory sync after a successful rename.
    #[doc(hidden)]
    pub fn fail_directory_sync_for_tests(&mut self) {
        self.directory_sync_for_tests(|_| {
            Err(std::io::Error::other("injected directory sync failure"))
        });
    }

    /// Injects a controlled storage delay or error at the durability boundary.
    #[doc(hidden)]
    pub fn directory_sync_for_tests(
        &mut self,
        operation: fn(&std::fs::File) -> std::io::Result<()>,
    ) {
        if let Store::File { sync, .. } = &mut self.store {
            *sync = operation;
        }
    }

    /// No derived keys, and none can be made or changed, for `reason`: an
    /// agent with no place for their file.
    #[must_use]
    pub fn unavailable(reason: String) -> Self {
        Self {
            known: Vec::new(),
            removed: Vec::new(),
            store: Store::Unusable {
                reason,
                health: state_files::Health::Memory,
            },
        }
    }

    /// Whether the store can take even the largest possible key.
    ///
    /// # Errors
    ///
    /// Returns an error naming why not.
    pub fn check_room(&self) -> Result<()> {
        self.check_room_for(MAX_IDENTITY_BYTES)
    }

    /// Preflight a creation or recovery before asking the security key. All
    /// three public blobs have fixed widths. Check the actual encoded size
    /// again at commit, including any concurrent additions.
    ///
    /// # Errors
    /// Refuses a store that can't record or list this key.
    pub fn check_new(&self, descriptor: &Descriptor, comment: Option<&str>) -> Result<()> {
        let blob: usize = match descriptor.key_type {
            KeyType::Ed25519 => 51,
            KeyType::MlDsa44Ed25519 => 1371,
            KeyType::MlDsa87P384 => 2717,
        };
        let listed = blob
            .saturating_add(8)
            .saturating_add(descriptor.comment(comment).len());
        self.check_room_for(listed)
    }

    pub(crate) fn check_room_for(&self, listed: usize) -> Result<()> {
        if let Store::File {
            uncertain: true,
            path,
            ..
        } = &self.store
        {
            bail!(
                "{} was replaced but its durability is unknown; inspect it and restart skagent",
                path.display()
            );
        }
        if let Store::Unusable { reason, .. } = &self.store {
            bail!("{reason}");
        }
        ensure!(
            self.known.len().saturating_add(self.removed.len()) < MAX_KEYS,
            "skagent knows {MAX_KEYS} derived keys already, removed ones included"
        );
        self.fits_listing(listed)
    }

    /// What the known keys take of a listing.
    fn listed_bytes(&self) -> usize {
        self.known
            .iter()
            .map(DerivedKey::listed_bytes)
            .fold(0, usize::saturating_add)
    }

    /// Fails unless a key that takes `listed` bytes of a listing fits next
    /// to the known ones ([`MAX_LISTED_BYTES`]).
    fn fits_listing(&self, listed: usize) -> Result<()> {
        ensure!(
            self.listed_bytes().saturating_add(listed) <= MAX_LISTED_BYTES,
            "another derived key wouldn't fit into the listing of keys ssh reads (256 KiB, sk \
             keys included): remove one first"
        );
        Ok(())
    }

    /// Whether the live records are a reliable inventory for a backup.
    #[must_use]
    pub const fn health(&self) -> state_files::Health {
        use state_files::Health;
        match &self.store {
            Store::Unusable { health, .. } => *health,
            Store::File {
                uncertain: true, ..
            } => Health::Uncertain,
            Store::Memory => Health::Memory,
            Store::File { .. } => Health::Ready,
        }
    }

    /// Whether this agent changes the file, so that it may hold seeds:
    /// an unlocked key has to end when it is removed, which only the agent
    /// that writes its removal down can promise. Not for an agent with no
    /// place for the file, one whose file can't be read, or one another
    /// agent holds the lock of.
    #[must_use]
    pub fn owns_file(&self) -> bool {
        !matches!(
            self.store,
            Store::Unusable { .. }
                | Store::File {
                    uncertain: true,
                    ..
                }
        )
    }

    /// Every key in the file: the known ones, then the removed ones.
    fn every(&self) -> impl Iterator<Item = &DerivedKey> {
        self.known.iter().chain(&self.removed)
    }

    /// The public key known for the credential `credential`, if a key
    /// derived from it is known. A credential has one: every key derived
    /// from it is checked against it ([`DerivedKeys::add`]).
    #[must_use]
    pub fn credential_key_of(
        &self,
        credential: &SshCredential,
    ) -> Option<[u8; AGE_PUBLIC_KEY_BYTES]> {
        self.every()
            .find(|known| known.credential == *credential)
            .map(|known| known.credential_key)
    }

    /// The credentials known, each once with its public key.
    #[must_use]
    pub fn credentials(&self) -> Vec<(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])> {
        let mut credentials: Vec<(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])> = Vec::new();
        for known in self.every() {
            if !credentials
                .iter()
                .any(|(credential, _)| *credential == known.credential)
            {
                credentials.push((known.credential.clone(), known.credential_key));
            }
        }
        credentials
    }

    /// The known keys, in the order they were made.
    #[must_use]
    pub fn all(&self) -> &[DerivedKey] {
        &self.known
    }

    /// The key whose public key is `key`.
    #[must_use]
    pub fn find(&self, key: &KeyData) -> Option<&DerivedKey> {
        self.known.iter().find(|known| known.matches(key))
    }

    /// The known key `text` names: by its fingerprint (`SHA256:…`), its
    /// descriptor, or its public key line, whose key has to be the one the
    /// descriptor gives. An empty `text` names the one known key whose
    /// policy unlocks, if there is one alone.
    ///
    /// # Errors
    ///
    /// Returns an error if `text` names no known key, or an empty one more
    /// or less than one.
    pub fn named(&self, text: &str) -> Result<&DerivedKey> {
        let text = text.trim();
        if text.is_empty() {
            let mut unlocking = self
                .known
                .iter()
                .filter(|known| known.descriptor.policy.unlocks());
            return match (unlocking.next(), unlocking.next()) {
                (Some(only), None) => Ok(only),
                (None, _) => bail!("skagent knows no derived key that unlocks"),
                (Some(_), Some(_)) => {
                    bail!("skagent knows several keys that unlock: name one")
                }
            };
        }
        if text.starts_with("SHA256:") {
            return self
                .known
                .iter()
                .find(|known| known.fingerprint() == text)
                .with_context(|| format!("skagent knows no derived key {text}"));
        }
        let named: Recovery = text.parse()?;
        self.resolve(&named)?
            .and_then(|key| self.find(key.public()))
            .with_context(|| format!("skagent knows no active derived key {}", named.descriptor))
    }

    /// A descriptor is unique only within a credential. Never let insertion
    /// order, or a removal, decide which credential a bare descriptor means.
    pub(crate) fn resolve(&self, named: &Recovery) -> Result<Option<&DerivedKey>> {
        use super::control::RecoveryRefusal;
        let mut matches = self
            .every()
            .filter(|known| known.descriptor == named.descriptor);
        let Some(first) = matches.next() else {
            return Ok(None);
        };
        if let Some(public) = &named.public {
            return std::iter::once(first)
                .chain(matches)
                .find(|key| key.public() == public)
                .map(Some)
                .ok_or_else(|| RecoveryRefusal::DifferentKey.into());
        }
        ensure!(matches.next().is_none(), RecoveryRefusal::Ambiguous);
        Ok(Some(first))
    }

    /// The keys derived from the credential `key`.
    pub fn of_credential<'a>(
        &'a self,
        key: &'a CredentialKey,
    ) -> impl Iterator<Item = &'a DerivedKey> {
        self.known.iter().filter(move |known| known.key() == *key)
    }

    /// Whether `key` can be added: see [`DerivedKeys::add`].
    ///
    /// # Errors
    ///
    /// Returns an error naming why not.
    pub fn check(&self, key: &DerivedKey) -> Result<()> {
        self.check_room_for(key.listed_bytes())?;
        self.check_consistent(key)
    }

    /// Whether `key` agrees with the keys known and removed: no public key
    /// or descriptor twice, one public key for its credential. What a file
    /// is read by, which no limit of room refuses: a file of more keys than
    /// make fits now is read whole.
    fn check_consistent(&self, key: &DerivedKey) -> Result<()> {
        ensure!(
            !self.every().any(|known| known.public == key.public
                || (known.credential == key.credential && known.descriptor == key.descriptor)),
            "a derived key with this public key or descriptor is known, or was removed; \
             `skagent ssh recover` brings a removed one back"
        );
        if let Some(known) = self.credential_key_of(&key.credential) {
            ensure!(
                known == key.credential_key,
                "the credential the key is derived from is known with another public key"
            );
        }
        Ok(())
    }

    /// Adds `key`: written down first, then known. Nothing changes if it
    /// can't be written.
    ///
    /// # Errors
    ///
    /// Returns an error if the file couldn't be read, there are too many
    /// keys, a key with its public key or its descriptor is known, its
    /// credential is known with another public key, or the file can't be
    /// written.
    pub fn add(&mut self, key: DerivedKey) -> Result<()> {
        self.check(&key)?;
        let mut staged = self.known.clone();
        staged.push(key);
        self.store
            .write(&staged, &self.removed)
            .context("recording the new derived key")?;
        self.known = staged;
        Ok(())
    }

    /// Adds `keys` at once, see [`DerivedKeys::add`]: written down in one
    /// go, then known, or none of them.
    ///
    /// # Errors
    ///
    /// Returns an error where [`DerivedKeys::add`] does for any of them.
    pub fn add_all(&mut self, keys: Vec<DerivedKey>) -> Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        self.check_room_for(0)?;
        let mut staged = Self {
            known: self.known.clone(),
            removed: self.removed.clone(),
            store: Store::Memory,
        };
        for key in keys {
            staged.check(&key)?;
            staged.known.push(key);
        }
        self.store
            .write(&staged.known, &self.removed)
            .context("recording the imported derived keys")?;
        self.known = staged.known;
        Ok(())
    }

    /// Notes that a derivation of the known key `key` gave it: its
    /// credential is its. Returns whether it wasn't noted before.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be written; the key stays
    /// unverified.
    pub fn verified(&mut self, key: &KeyData) -> Result<bool> {
        let Some(position) = self
            .known
            .iter()
            .position(|known| known.matches(key) && !known.verified)
        else {
            return Ok(false);
        };
        let mut known = self.known.clone();
        if let Some(verified) = known.get_mut(position) {
            verified.verified = true;
        }
        self.store
            .write(&known, &self.removed)
            .context("remembering that the derived key is its credential's")?;
        self.known = known;
        Ok(true)
    }

    /// Lets go of the unverified key `key` whose credential derived another
    /// key: it isn't that credential's, and a load of the security key that
    /// holds it adds it again. Not kept as removed: the configuration names
    /// it still. Returns it, if it was such a key.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be written; the key stays.
    pub fn let_go(&mut self, key: &KeyData) -> Result<Option<DerivedKey>> {
        let Some(position) = self
            .known
            .iter()
            .position(|known| known.matches(key) && !known.verified)
        else {
            return Ok(None);
        };
        let mut known = self.known.clone();
        let gone = known.remove(position);
        self.store
            .write(&known, &self.removed)
            .context("letting go of a derived key that isn't its credential's")?;
        self.known = known;
        Ok(Some(gone))
    }

    /// The keys `configured` names that a load of a security key may add:
    /// those the file doesn't hold (also not as removed: the user removed
    /// those), each derived from `credential`, the one the security key
    /// holds ([`listed_credential`]), unverified. Never a per-host key: a
    /// configuration is shared by machines, and on every one but the
    /// machine that made it the key is another one; this machine's comes
    /// back with `skagent ssh recover`, which checks it against the
    /// configured line. So no per-host key is ever unverified. Only the
    /// ones that name no
    /// security key, or this one (`holds` says whether a name is this
    /// security key's), and none whose descriptor is known on this
    /// credential with another key: the security key derives that one, and
    /// the configured key isn't on it. As many as there is room for, and
    /// none when the store can't be changed.
    ///
    /// # Errors
    ///
    /// Returns an error if a key can't be made of what the configuration
    /// says.
    pub fn configured_additions(
        &self,
        configured: &[crate::config::ConfiguredDerived],
        credential: &SshCredential,
        credential_key: [u8; AGE_PUBLIC_KEY_BYTES],
        holds: impl Fn(&str) -> bool,
    ) -> Result<Vec<DerivedKey>> {
        if self.check_room_for(0).is_err() {
            return Ok(Vec::new());
        }
        let room = MAX_KEYS.saturating_sub(self.every().count());
        let mut listed = self.listed_bytes();
        configured
            .iter()
            .filter(|named| !named.descriptor.mode.per_host())
            .filter(|named| named.security_key.as_deref().is_none_or(&holds))
            .filter(|named| {
                !self.every().any(|known| {
                    known.public == named.public
                        || (known.credential == *credential && known.descriptor == named.descriptor)
                })
            })
            .map(|named| {
                DerivedKey::new(
                    credential.clone(),
                    credential_key,
                    named.descriptor,
                    named.public.clone(),
                    named.comment.clone(),
                )
                .map(DerivedKey::unverified)
            })
            // An oversized composite doesn't consume a slot or the room
            // left for smaller keys later in fingerprint order.
            .filter(|key| {
                let Ok(key) = key else {
                    return true;
                };
                let next = listed.saturating_add(key.listed_bytes());
                if next > MAX_LISTED_BYTES {
                    tracing::warn!(fingerprint = %key.fingerprint(), "skipping configured key: SSH listing byte limit");
                    return false;
                }
                listed = next;
                true
            })
            .take(room)
            .collect()
    }

    /// Removes the key whose public key is `key`: written down as removed,
    /// then no longer known. Returns it, or `None` if it isn't known.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be written: the key stays.
    pub fn remove(&mut self, key: &KeyData) -> Result<Option<DerivedKey>> {
        let Some(position) = self.known.iter().position(|known| known.matches(key)) else {
            return Ok(None);
        };
        let mut known = self.known.clone();
        let removed = known.remove(position);
        let mut staged = self.removed.clone();
        staged.push(removed.clone());
        self.store
            .write(&known, &staged)
            .context("recording removal of the derived key")?;
        self.known = known;
        self.removed = staged;
        Ok(Some(removed))
    }

    /// Removes every key, see [`DerivedKeys::remove`]. Returns them.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be written: every key stays.
    pub fn remove_all(&mut self) -> Result<Vec<DerivedKey>> {
        if self.known.is_empty() {
            return Ok(Vec::new());
        }
        let staged: Vec<DerivedKey> = self.removed.iter().chain(&self.known).cloned().collect();
        self.store
            .write(&[], &staged)
            .context("recording removal of the derived keys")?;
        self.removed = staged;
        Ok(std::mem::take(&mut self.known))
    }

    /// The removed keys, kept to recover them.
    #[must_use]
    pub fn removed(&self) -> &[DerivedKey] {
        &self.removed
    }

    /// Brings back the removed key `descriptor` describes: written down as
    /// known, then known. Returns it, or `None` if no removed key has it.
    ///
    /// # Errors
    ///
    /// Returns an error if two removed keys have it, or the file can't be
    /// written: the key stays removed.
    pub fn recover(&mut self, descriptor: &Descriptor) -> Result<Option<DerivedKey>> {
        self.recover_named(&Recovery {
            descriptor: *descriptor,
            public: None,
            comment: None,
        })
    }

    /// Restore the exact removed key in a public line, or a unique descriptor.
    ///
    /// # Errors
    /// Refuses a conflicting or ambiguous name, a full listing or a failed write.
    pub fn recover_named(&mut self, named: &Recovery) -> Result<Option<DerivedKey>> {
        let Some(found) = self.resolve(named)? else {
            return Ok(None);
        };
        let Some(position) = self
            .removed
            .iter()
            .position(|key| key.public == found.public)
        else {
            return Ok(None);
        };
        let mut removed = self.removed.clone();
        let recovered = removed.remove(position);
        self.fits_listing(recovered.listed_bytes())?;
        let mut known = self.known.clone();
        known.push(recovered.clone());
        self.store
            .write(&known, &removed)
            .context("recording recovery of the derived key")?;
        self.known = known;
        self.removed = removed;
        Ok(Some(recovered))
    }
}

/// The credential SSH keys are derived from, of those a security key
/// `listed`, if it holds one: skagent makes one, and of several takes none,
/// since nothing tells which one the keys known on this machine are derived
/// from. One `known` holds has to have the public key it holds for it.
///
/// # Errors
///
/// Returns an error for several credentials, or one known with another
/// public key.
pub fn listed_credential(
    mut listed: Vec<(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])>,
    known: &[(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])],
) -> Result<Option<(SshCredential, [u8; AGE_PUBLIC_KEY_BYTES])>> {
    ensure!(
        listed.len() <= 1,
        "the security key holds {} credentials SSH keys are derived from (relying party {}); \
         skagent makes one, and takes none of several",
        listed.len(),
        SSH_DERIVED_RP_ID
    );
    let found = listed.pop();
    if let Some((credential, credential_key)) = &found
        && let Some((_, remembered)) = known.iter().find(|(known, _)| known == credential)
        && remembered != credential_key
    {
        bail!(
            "the security key lists the credential SSH keys are derived from with another public \
             key than the one skagent knows for it; no key is made"
        );
    }
    Ok(found)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RememberedFile {
    version: u32,
    #[serde(default)]
    key: Vec<Remembered>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Remembered {
    credential: String,
    credential_key: String,
    public_key: String,
    comment: String,
    /// Removed, and kept to recover it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    removed: bool,
    /// Added from the configuration, and not yet derived.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unverified: bool,
    /// The PCR the boot state is of: 7, another only for tests.
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_pcr: Option<u8>,
    /// For a key bound to the boot state: the PCR's value when it was
    /// made, in hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_state: Option<String>,
}

/// The keys in `file`, known and removed, checked like keys added one by
/// one, and the file's text (`None`: no file).
pub(super) fn read_remembered(
    file: &Path,
) -> Result<(Vec<DerivedKey>, Vec<DerivedKey>, Option<String>)> {
    let Some(text) = state_files::read(file)? else {
        return Ok((Vec::new(), Vec::new(), None));
    };
    let parsed: RememberedFile = state_files::parse(file, &text)?;
    ensure!(
        parsed.key.len() <= MAX_KEYS,
        "{} holds more than {MAX_KEYS} keys",
        file.display()
    );
    // Checked like keys added one by one, in a list of their own.
    let mut known = DerivedKeys::kept_in(Store::Memory);
    for remembered in parsed.key {
        let credential =
            SshCredential::new(parse_hex(&remembered.credential, 1024).context("credential id")?)?;
        let credential_key: [u8; AGE_PUBLIC_KEY_BYTES] =
            parse_hex(&remembered.credential_key, AGE_PUBLIC_KEY_BYTES)
                .context("credential key")?
                .try_into()
                .map_err(|_short: Vec<u8>| anyhow!("a credential key has 32 bytes"))?;
        let public = PublicKey::from_openssh(&remembered.public_key).context("public key")?;
        let (descriptor, user) = Descriptor::from_comment(&remembered.comment)?;
        let key = DerivedKey::new(
            credential,
            credential_key,
            descriptor,
            public.key_data().clone(),
            user.map(str::to_owned),
        )?;
        let key = if remembered.unverified {
            // Only a load adds unverified keys, and never a per-host one.
            ensure!(
                !key.descriptor.mode.per_host(),
                "a per-host key is never unverified"
            );
            key.unverified()
        } else {
            key
        };
        let key = match (&remembered.boot_state, remembered.boot_pcr) {
            (Some(boot), Some(pcr)) => {
                let value: [u8; 32] = parse_hex(boot, 32)
                    .context("boot state")?
                    .try_into()
                    .map_err(|_short: Vec<u8>| anyhow!("a boot state has 32 bytes"))?;
                ensure!(
                    skagent_tpm::Pcr::new(pcr).is_some(),
                    "a boot state of PCR {pcr}, which there is none of"
                );
                key.in_boot_state(BootState { pcr, value })?
            }
            (None, None) => key,
            _ => bail!("a boot state goes with the PCR it is of (boot-state, boot-pcr)"),
        };
        known.check_consistent(&key)?;
        if remembered.removed {
            known.removed.push(key);
        } else {
            known.known.push(key);
        }
    }
    Ok((known.known, known.removed, Some(text)))
}

/// The file that remembers `known` and `removed`.
fn remembered_text(known: &[DerivedKey], removed: &[DerivedKey]) -> Result<String> {
    let key = known
        .iter()
        .map(|key| (key, false))
        .chain(removed.iter().map(|key| (key, true)))
        .map(|(key, removed)| {
            Ok(Remembered {
                credential: hex(key.credential.id()),
                credential_key: hex(&key.credential_key),
                public_key: PublicKey::new(key.key_data(), "")
                    .to_openssh()
                    .context("encoding a derived key's public key")?,
                comment: key.comment(),
                removed,
                unverified: !key.verified,
                boot_pcr: key.boot.map(|boot| boot.pcr),
                boot_state: key.boot.map(|boot| hex(&boot.value)),
            })
        })
        .collect::<Result<_>>()?;
    let contents = RememberedFile {
        version: state_files::FORMAT_VERSION,
        key,
    };
    state_files::text(HEADER, &contents)
}
