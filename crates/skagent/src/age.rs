//! age identities: credentials on security keys whose secret decrypts age
//! files (`docs/age.md`). This is what the agent knows about them and
//! remembers across restarts; the way to a security key's answer is
//! [`crate::signer`]'s.
//!
//! An identity is its credential. Its recipient, the public half, is only
//! known once the agent derived the key on this machine: a security key
//! doesn't give it without a touch.
//!
//! Known identities are remembered in `$XDG_STATE_HOME/skagent/<instance>/age.toml`:
//! the credential's id, its public key and the recipient. Nothing in it is
//! secret. With the id alone the security key still denies that the
//! credential exists; it takes the PIN and a touch to use it.
//!
//! The public key and the recipient are what a security key's answer is
//! checked against ([`check_answer`]), and neither is ever replaced once
//! known: an answer that doesn't fit is refused, not learned.

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize};
use signature::Verifier as _;
use skagent_age::{Identity, Recipient};
use skagent_fido::{AGE_PUBLIC_KEY_BYTES, AGE_RP_ID, AgeCredential, Derivation};
use ssh_agent_lib::ssh_key::public::{Ed25519PublicKey, KeyData};
use ssh_agent_lib::ssh_key::{Algorithm, Signature};

use crate::state_files::{self, hex, parse_hex};
use skagent_core::pin_cache::{CredentialKey, KeyId};

/// The file's name in `$XDG_STATE_HOME/skagent`.
pub const DEFAULT_AGE_NAME: &str = "age.toml";

const HEADER: &str = "\
# skagent: the age identities it found on security keys, and their recipients
# once it derived them. Nothing here is secret; using an identity takes its
# security key, the PIN and a touch. Written by skagent, don't edit.
";

/// Most identities kept. A security key holds 25 to 100 credentials of all
/// kinds.
pub const MAX_IDENTITIES: usize = 256;

/// One age identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgeIdentity {
    credential: AgeCredential,
    /// The credential's public key, as the security key gave it when the
    /// identity was created or listed on this machine.
    credential_key: Option<[u8; AGE_PUBLIC_KEY_BYTES]>,
    recipient: Option<Recipient>,
}

impl AgeIdentity {
    /// Whether `public_key` (if given) and `recipient` fit what is known:
    /// nothing known is contradicted.
    fn fits(&self, public_key: Option<[u8; AGE_PUBLIC_KEY_BYTES]>, recipient: &Recipient) -> bool {
        self.recipient
            .as_ref()
            .is_none_or(|known| known == recipient)
            && self
                .credential_key
                .zip(public_key)
                .is_none_or(|(known, given)| known == given)
    }

    /// The credential on the security key.
    #[must_use]
    pub fn credential(&self) -> &AgeCredential {
        &self.credential
    }

    /// What files for this identity are encrypted to, once known.
    #[must_use]
    pub fn recipient(&self) -> Option<&Recipient> {
        self.recipient.as_ref()
    }

    /// The credential's public key, once known: what checks the security
    /// key's answers.
    #[must_use]
    pub fn credential_key(&self) -> Option<&[u8; AGE_PUBLIC_KEY_BYTES]> {
        self.credential_key.as_ref()
    }

    /// The credential as routing, the PIN cache and the bindings know it.
    #[must_use]
    pub fn key(&self) -> CredentialKey {
        CredentialKey::new(AGE_RP_ID, self.credential.id())
    }

    /// The identity as tickets and a batch's seeds know it: its credential's
    /// one key.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        KeyId::of(self.key())
    }
}

/// Why no identity was chosen for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotChosen {
    /// No identity fits: none is known, or none that could be the one named.
    NoIdentity,
    /// Several fit, and nothing says which.
    Ambiguous,
}

impl std::fmt::Display for NotChosen {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NoIdentity => {
                "no age identity fits the request; `skagent load` finds the ones on a security key"
            }
            Self::Ambiguous => {
                "several age identities fit the request and it names none; use an identity file \
                 from `skagent age identity`"
            }
        })
    }
}

impl std::error::Error for NotChosen {}

/// A security key's answer for an identity doesn't fit what the agent knows
/// of it: its credential's signature or the recipient it gives. It was
/// changed on its way, by a relay that read it, or comes from another key
/// than the one the identity was found on. Nothing of it is used or kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerMismatch {
    /// The credential's signature over the answer doesn't verify.
    Signature,
    /// The answer gives another recipient than the identity's.
    Recipient,
    /// The answer gives another SSH key than the derived key's.
    Key,
}

impl fmt::Display for AnswerMismatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            Self::Signature => "isn't signed by the credential skagent knows",
            Self::Recipient => "gives another recipient than the identity skagent knows",
            Self::Key => "gives another key than the derived SSH key skagent knows",
        };
        write!(
            formatter,
            "the security key's answer {what}: it was changed on its way, or comes from another \
             security key; nothing of it was used or kept"
        )
    }
}

impl std::error::Error for AnswerMismatch {}

/// Whether the credential whose public key is `credential_key` signed
/// `answer`: what it signed, over the client data hash of the request.
#[must_use]
pub fn signed_by(answer: &Derivation, credential_key: &[u8; AGE_PUBLIC_KEY_BYTES]) -> bool {
    ed25519_signed(&answer.signed_message(), &answer.signature, credential_key)
}

/// Whether the credential whose public key is `credential_key` signed the
/// confirming touch `confirmation`, over the client data hash of the
/// request.
#[must_use]
pub fn confirmed_by(
    confirmation: &skagent_fido::Confirmation,
    credential_key: &[u8; AGE_PUBLIC_KEY_BYTES],
) -> bool {
    ed25519_signed(
        &confirmation.signed_message(),
        &confirmation.signature,
        credential_key,
    )
}

/// Whether `signature` is `key`'s Ed25519 signature over `message`.
fn ed25519_signed(message: &[u8], signature: &[u8], key: &[u8; AGE_PUBLIC_KEY_BYTES]) -> bool {
    let key = KeyData::Ed25519(Ed25519PublicKey(*key));
    Signature::new(Algorithm::Ed25519, signature.to_vec())
        .is_ok_and(|signature| key.verify(message, &signature).is_ok())
}

/// Checks a security key's `answer` against what is known of its identity:
/// the credential's signature over it with `credential_key`, and the
/// recipient it gives against `known`, each where it is known. A relay that
/// read the answer had to change it to pass it on: either check fails then.
/// Neither says anything about the PIN, which went through credential
/// management before, unsigned (`docs/ssh-derived.md`).
///
/// # Errors
///
/// Returns [`AnswerMismatch`] for an answer that doesn't fit.
pub fn check_answer(
    answer: &Derivation,
    derived: &Recipient,
    credential_key: Option<&[u8; AGE_PUBLIC_KEY_BYTES]>,
    known: Option<&Recipient>,
) -> Result<(), AnswerMismatch> {
    if credential_key.is_some_and(|credential_key| !signed_by(answer, credential_key)) {
        return Err(AnswerMismatch::Signature);
    }
    if known.is_some_and(|known| known != derived) {
        return Err(AnswerMismatch::Recipient);
    }
    Ok(())
}

/// Snapshot used to distinguish finishing an existing identity from a
/// creation that needs a free inventory slot, before a credential is made.
pub struct CreationInventory {
    finished: Vec<AgeCredential>,
    unfinished: Vec<AgeCredential>,
}

impl CreationInventory {
    /// Choose an operation that can be recorded in this inventory.
    ///
    /// # Errors
    /// Refuses an ambiguous operation or a new entry beyond capacity.
    pub fn plan(
        &self,
        listed: &[(AgeCredential, [u8; AGE_PUBLIC_KEY_BYTES])],
        another: bool,
    ) -> Result<crate::signer::AgePlan> {
        use crate::signer::AgePlan;
        let plan = AgePlan::of(listed, another, &self.finished)?;
        let fits = self.finished.len().saturating_add(self.unfinished.len()) < MAX_IDENTITIES
            || matches!(&plan, AgePlan::Finish(credential, _) if self.unfinished.contains(credential));
        ensure!(
            fits,
            "skagent knows {MAX_IDENTITIES} age identities already"
        );
        Ok(plan)
    }
}

/// The age identities the agent knows.
#[derive(Debug)]
pub struct AgeIdentities {
    known: Vec<AgeIdentity>,
    /// Where they are remembered, if anywhere.
    file: state_files::Snapshot,
}

impl AgeIdentities {
    /// Identities remembered nowhere: those found are forgotten when the
    /// agent ends, and found again by `skagent load`. For an agent without
    /// a place for the file, and for tests.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            known: Vec::new(),
            file: state_files::Snapshot::default(),
        }
    }

    /// The identities remembered in `file`, and remembered there from now
    /// on. A file that can't be read is ignored, with a warning, and
    /// left untouched; new identities live only in memory.
    #[must_use]
    pub fn remembered_in(file: PathBuf) -> Self {
        let known = match read_remembered(&file) {
            Ok(known) => known,
            Err(error) => {
                tracing::warn!(file = %file.display(), error = %format!("{error:#}"), "leaving unreadable age identities untouched");
                return Self {
                    known: Vec::new(),
                    file: state_files::Snapshot::unreadable(),
                };
            }
        };
        Self {
            known,
            file: state_files::Snapshot::at(file),
        }
    }

    /// The known identities, in the order they were found.
    #[must_use]
    pub fn all(&self) -> &[AgeIdentity] {
        &self.known
    }

    /// Whether `credentials` a security key listed can be taken as they
    /// are: none known with another public key, none listed twice with two,
    /// and room for the ones that are new. A load checks this before it
    /// caches the key's PIN or binds a credential to it, so
    /// [`AgeIdentities::found`] then takes every one.
    ///
    /// # Errors
    ///
    /// Returns an error naming what doesn't fit: the key isn't the one
    /// skagent knows, what it knows is wrong, or there is no room, and
    /// nothing is taken from it.
    pub fn check_found(
        &self,
        credentials: &[(AgeCredential, [u8; AGE_PUBLIC_KEY_BYTES])],
    ) -> Result<()> {
        let mut new: Vec<&AgeCredential> = Vec::new();
        for (index, (credential, public_key)) in credentials.iter().enumerate() {
            let known = self
                .position(credential)
                .and_then(|position| self.known.get(position));
            ensure!(
                known
                    .and_then(|identity| identity.credential_key)
                    .is_none_or(|known| known == *public_key),
                "the security key lists an age credential with another public key than the one \
                 skagent knows; nothing is loaded from it"
            );
            let earlier = credentials.iter().take(index);
            ensure!(
                !earlier
                    .clone()
                    .any(|(other, key)| other == credential && key != public_key),
                "the security key lists an age credential twice, with two public keys; nothing \
                 is loaded from it"
            );
            if known.is_none() && !earlier.into_iter().any(|(other, _)| other == credential) {
                new.push(credential);
            }
        }
        ensure!(
            self.known.len().saturating_add(new.len()) <= MAX_IDENTITIES,
            "skagent knows {} age identities, and {} more don't fit next to them (at most \
             {MAX_IDENTITIES}); nothing is loaded from the security key",
            self.known.len(),
            new.len()
        );
        Ok(())
    }

    /// What an age creation can do before it visits the security key.
    ///
    /// # Errors
    /// A full inventory with no unfinished identities can do neither operation.
    pub fn creation_inventory(&self) -> Result<CreationInventory> {
        let mut finished = Vec::new();
        let mut unfinished = Vec::new();
        for identity in &self.known {
            let records = if identity.recipient.is_some() {
                &mut finished
            } else {
                &mut unfinished
            };
            records.push(identity.credential.clone());
        }
        if unfinished.is_empty() {
            self.check_room()?;
        }
        Ok(CreationInventory {
            finished,
            unfinished,
        })
    }

    /// Whether another identity fits: for a request to check before a
    /// security key is asked to create one.
    ///
    /// # Errors
    ///
    /// Returns an error if skagent knows as many identities as it can.
    pub fn check_room(&self) -> Result<()> {
        ensure!(
            self.known.len() < MAX_IDENTITIES,
            "skagent knows {MAX_IDENTITIES} age identities already"
        );
        Ok(())
    }

    /// Whether an identity just created can be noted
    /// ([`AgeIdentities::created`]): its credential isn't known with
    /// another recipient or public key, and a new one fits.
    ///
    /// # Errors
    ///
    /// Returns an error naming which of the two it is.
    pub fn check_created(
        &self,
        credential: &AgeCredential,
        public_key: [u8; AGE_PUBLIC_KEY_BYTES],
        recipient: &Recipient,
    ) -> Result<()> {
        match self
            .position(credential)
            .and_then(|position| self.known.get(position))
        {
            Some(identity) => ensure!(
                identity.fits(Some(public_key), recipient),
                "the new identity's credential is known with another recipient or public key; it \
                 isn't used"
            ),
            None => self.check_room()?,
        }
        Ok(())
    }

    /// Takes note of `credentials` found on a security key, each with its
    /// public key. One known without its public key gets it now (trusted on
    /// first use, like a pairing); one known with another keeps its own.
    /// Returns how many weren't known.
    pub fn found(&mut self, credentials: &[(AgeCredential, [u8; AGE_PUBLIC_KEY_BYTES])]) -> usize {
        let mut new = 0_usize;
        let mut changed = false;
        for (credential, public_key) in credentials {
            match self.position(credential) {
                Some(position) => {
                    let Some(identity) = self.known.get_mut(position) else {
                        continue;
                    };
                    match identity.credential_key {
                        None => {
                            identity.credential_key = Some(*public_key);
                            changed = true;
                        }
                        Some(known) if known != *public_key => tracing::warn!(
                            "a security key lists an age credential with another public key than \
                             the one skagent knows; it keeps the one it knows"
                        ),
                        Some(_) => {}
                    }
                }
                None if self.known.len() < MAX_IDENTITIES => {
                    self.known.push(AgeIdentity {
                        credential: credential.clone(),
                        credential_key: Some(*public_key),
                        recipient: None,
                    });
                    new = new.saturating_add(1);
                }
                None => {}
            }
        }
        if new > 0 || changed || self.file.pending() {
            self.save();
        }
        new
    }

    /// Takes note of the recipient the agent derived for `credential`, which
    /// becomes known if it wasn't, after [`check_answer`] passed. A known
    /// recipient is never replaced: returns whether `recipient` is the
    /// identity's now.
    pub fn derived(&mut self, credential: &AgeCredential, recipient: &Recipient) -> bool {
        self.note(credential, None, recipient)
    }

    /// Takes note of an identity just created: its credential, the public
    /// key the security key gave for it, and its recipient. Returns whether
    /// they are the identity's now; see [`AgeIdentities::derived`].
    pub fn created(
        &mut self,
        credential: &AgeCredential,
        public_key: [u8; AGE_PUBLIC_KEY_BYTES],
        recipient: &Recipient,
    ) -> bool {
        self.note(credential, Some(public_key), recipient)
    }

    /// What [`AgeIdentities::derived`] and [`AgeIdentities::created`] do:
    /// fills in what isn't known, replaces nothing.
    fn note(
        &mut self,
        credential: &AgeCredential,
        public_key: Option<[u8; AGE_PUBLIC_KEY_BYTES]>,
        recipient: &Recipient,
    ) -> bool {
        match self.position(credential) {
            Some(position) => {
                let Some(identity) = self.known.get_mut(position) else {
                    return false;
                };
                if !identity.fits(public_key, recipient) {
                    tracing::warn!(
                        derived = %recipient.abbreviated(),
                        "an age identity's recipient or credential key doesn't fit the one \
                         skagent knows; it keeps the one it knows"
                    );
                    return false;
                }
                if identity.recipient.is_some()
                    && (public_key.is_none() || identity.credential_key.is_some())
                {
                    return true;
                }
                identity.recipient = Some(recipient.clone());
                identity.credential_key = identity.credential_key.or(public_key);
            }
            None if self.known.len() < MAX_IDENTITIES => self.known.push(AgeIdentity {
                credential: credential.clone(),
                credential_key: public_key,
                recipient: Some(recipient.clone()),
            }),
            None => return false,
        }
        self.save();
        true
    }

    /// The identity a request is for. `named`: the recipient its identity
    /// string carries, if any. `at_hand` says whether an identity's
    /// security key is plugged in, and is only asked when more than one
    /// identity fits.
    ///
    /// An identity whose recipient isn't known yet could be the one named;
    /// the derivation tells. Of several such, the first one at hand is
    /// chosen (else the first): once the caller knows its recipient
    /// ([`AgeIdentities::derived`]) and it wasn't the one, the next choice
    /// is another.
    ///
    /// # Errors
    ///
    /// Returns [`NotChosen`] if no identity fits, or the request names none
    /// and it isn't exactly one that is at hand: which one a file is for
    /// only shows by trying, with a touch each, every time.
    pub fn choose(
        &self,
        named: Option<&Recipient>,
        at_hand: impl Fn(&AgeIdentity) -> bool,
    ) -> Result<AgeIdentity, NotChosen> {
        self.select(named, Some(&at_hand))
    }

    /// A missing observation isn't evidence that none of the keys is present.
    pub(crate) fn unplaced(&self, named: Option<&Recipient>) -> Result<AgeIdentity, NotChosen> {
        self.select(named, None)
    }

    fn select(
        &self,
        named: Option<&Recipient>,
        at_hand: Option<&dyn Fn(&AgeIdentity) -> bool>,
    ) -> Result<AgeIdentity, NotChosen> {
        if let Some(named) = named
            && let Some(exact) = self
                .known
                .iter()
                .find(|identity| identity.recipient.as_ref() == Some(named))
        {
            return Ok(exact.clone());
        }
        let candidates: Vec<&AgeIdentity> = self
            .known
            .iter()
            .filter(|identity| named.is_none() || identity.recipient.is_none())
            .collect();
        match candidates.as_slice() {
            [] => Err(NotChosen::NoIdentity),
            [only] => Ok((*only).clone()),
            several => {
                let at_hand = at_hand.ok_or(NotChosen::Ambiguous)?;
                let mut present = several.iter().filter(|identity| at_hand(identity));
                match (present.next(), present.next(), named, several.first()) {
                    (Some(only), None, _, _) => Ok((*only).clone()),
                    (Some(first), Some(_), Some(_), _) | (None, _, Some(_), Some(first)) => {
                        Ok((*first).clone())
                    }
                    _ => Err(NotChosen::Ambiguous),
                }
            }
        }
    }

    /// The identities that `identity` (one of several keys,
    /// [`Identity::AnyOf`]) could be, in the order it prefers them: those
    /// whose recipient it names, by where it names them, then those whose
    /// recipient isn't known yet, which only their derivation tells, in the
    /// order they were found.
    #[must_use]
    pub fn candidates(&self, identity: &Identity) -> Vec<AgeIdentity> {
        let mut named: Vec<(usize, &AgeIdentity)> = self
            .known
            .iter()
            .filter_map(|known| {
                let position = identity.position(known.recipient.as_ref()?)?;
                Some((position, known))
            })
            .collect();
        named.sort_by_key(|(position, _)| *position);
        named
            .into_iter()
            .map(|(_, known)| known)
            .chain(self.known.iter().filter(|known| known.recipient.is_none()))
            .cloned()
            .collect()
    }

    fn position(&self, credential: &AgeCredential) -> Option<usize> {
        self.known
            .iter()
            .position(|identity| identity.credential == *credential)
    }

    /// Current persistence status; loading again retries a failed write.
    #[must_use]
    pub const fn health(&self) -> state_files::Health {
        self.file.health
    }

    fn save(&mut self) {
        let _reported = self
            .file
            .save(true, |file| write_remembered(file, &self.known));
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RememberedFile {
    version: u32,
    #[serde(default)]
    identity: Vec<Remembered>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Remembered {
    credential: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipient: Option<String>,
}

fn read_remembered(file: &Path) -> Result<Vec<AgeIdentity>> {
    let Some(text) = state_files::read(file)? else {
        return Ok(Vec::new());
    };
    let parsed: RememberedFile = state_files::parse(file, &text)?;
    anyhow::ensure!(
        parsed.identity.len() <= MAX_IDENTITIES,
        "{} holds more than {MAX_IDENTITIES} identities",
        file.display()
    );
    let mut known: Vec<AgeIdentity> = Vec::new();
    for remembered in parsed.identity {
        let credential =
            AgeCredential::new(parse_hex(&remembered.credential, 1024).context("credential id")?)?;
        anyhow::ensure!(
            known
                .iter()
                .all(|identity| identity.credential != credential),
            "{} lists a credential twice",
            file.display()
        );
        let recipient = remembered
            .recipient
            .map(|recipient| recipient.parse::<Recipient>())
            .transpose()
            .context("recipient")?;
        let credential_key = remembered
            .credential_key
            .map(|key| {
                parse_hex(&key, AGE_PUBLIC_KEY_BYTES)?
                    .try_into()
                    .map_err(|_short: Vec<u8>| {
                        anyhow::anyhow!("a credential key has {AGE_PUBLIC_KEY_BYTES} bytes")
                    })
            })
            .transpose()
            .context("credential key")?;
        known.push(AgeIdentity {
            credential,
            credential_key,
            recipient,
        });
    }
    Ok(known)
}

/// Replaces `file` with `known`.
fn write_remembered(file: &Path, known: &[AgeIdentity]) -> Result<()> {
    let contents = RememberedFile {
        version: state_files::FORMAT_VERSION,
        identity: known
            .iter()
            .map(|identity| Remembered {
                credential: hex(identity.credential.id()),
                credential_key: identity.credential_key.as_ref().map(|key| hex(key)),
                recipient: identity.recipient.as_ref().map(ToString::to_string),
            })
            .collect(),
    };
    state_files::write(file, &state_files::text(HEADER, &contents)?)
}
