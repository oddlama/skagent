//! What age identities ask of their security keys: the secret a decryption
//! derives its key from, and a new credential.
//!
//! Deriving is a [`Job`]: everything a signature goes through on its way to
//! the security key applies to it unchanged. Creating has no credential to
//! route by yet, so it picks the security key like a load does.

use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context as _, Result, bail, ensure};
use skagent_age::{Recipient, Seed, batch_salt};
use skagent_fido::{
    AGE_PUBLIC_KEY_BYTES, AGE_RP_ID, AGE_USER_ID_BYTES, AgeCredential, DERIVED_SECRET_BYTES,
    Derivation, PairingCredential,
};
use skagent_popup::{CommandLine, Host, Key, Queued, Request, Requester, State as Shown};
use skagent_secret::SecretBuffer;

use super::create::{Creating, Opened, Touches};
use super::{
    Asked, Caching, Candidate, Job, LastWord, Signer, SigningTicket, Work, final_state,
    show_best_effort,
};
use crate::age::{AgeIdentity, check_answer};
use crate::device::Present as _;
use crate::popup::PopupSession;
use crate::routing::RoutedDevice;
use skagent_core::batch::Member;
use skagent_core::device::DeviceIdentity;
use skagent_core::display::{self, MAX_COMMAND_CHARS, MAX_NAME_CHARS};
use skagent_core::pin_cache::{CachePolicy, CredentialKey, policy_for};

/// How an age identity is called where it has no name of its own.
const IDENTITY_NAME: &str = "age identity";

/// Who asks for a decryption, in a sentence: "decrypt a file for agenix",
/// "decrypt ~/secrets/db.age for agenix", "decrypt a file for the host with
/// key … (through your forwarded agent)", "decrypt a file for target
/// (through your agent forwarded to jump, then to bastion)".
#[must_use]
pub fn purpose(by: &Requester) -> String {
    let host = |host: &Host| match host {
        Host::Named { name, others: 0 } => name.clone(),
        Host::Named { name, others: 1 } => format!("{name} or 1 other"),
        Host::Named { name, others } => format!("{name} or {others} others"),
        Host::HostKey { fingerprint } => format!("the host with key {fingerprint}"),
        Host::Unverified => "an unverified host".to_owned(),
    };
    match by {
        Requester::Program { name, file, .. } => {
            let what = file.as_deref().unwrap_or("a file");
            match name {
                Some(name) => format!("decrypt {what} for {name}"),
                None => format!("decrypt {what}"),
            }
        }
        Requester::Forwarded {
            host: from,
            via,
            further,
        } => match via {
            Some(via) => {
                let hops: Vec<String> = std::iter::once(via).chain(further).map(host).collect();
                format!(
                    "decrypt a file for {} (through your agent forwarded to {})",
                    host(from),
                    hops.join(", then to ")
                )
            }
            None => format!(
                "decrypt a file for {} (through your forwarded agent)",
                host(from)
            ),
        },
    }
}

/// What the first decryption of a batch asks the user for: the files the
/// batch's command asks for from then on, for a limited time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Offer {
    /// The command, as the popup shows it.
    command: String,
    /// Where it runs, if known.
    directory: Option<String>,
    /// How long the batch still lasts at most.
    seconds: u64,
    /// How many files it decrypts at most, if it was started with a number.
    files: Option<u64>,
}

impl Offer {
    /// What the batch grants, as the popup's card says it.
    pub fn shown(&self) -> skagent_popup::Grant {
        skagent_popup::Grant {
            what: skagent_popup::Granted::Batch {
                of: skagent_popup::Batched::Files,
                at_most: self.files,
                command: skagent_popup::CommandLine {
                    wrappers: Vec::new(),
                    words: self.command.split_whitespace().map(str::to_owned).collect(),
                },
            },
            lasts_ms: self.seconds.saturating_mul(1000),
        }
    }

    /// What a decryption for `member`'s batch offers.
    pub fn of(member: &Member) -> Self {
        Self {
            command: member.command.clone(),
            directory: member.directory.clone(),
            // Never less than what is granted.
            seconds: member
                .remaining
                .as_secs()
                .saturating_add(u64::from(member.remaining.subsec_nanos() > 0)),
            files: member.allowed,
        }
    }

    /// In a sentence: "decrypt the files … asks for …".
    fn purpose(&self) -> String {
        let files = match self.files {
            Some(1) => "the file".to_owned(),
            Some(files) => format!("up to {files} files"),
            None => "the files".to_owned(),
        };
        format!(
            "decrypt {files} \"{}\" asks for, without another touch, for up to {} (a batch)",
            display::shown(&self.command, MAX_COMMAND_CHARS),
            display::about(self.seconds)
        )
    }
}

/// What a security key answered for an age identity, checked against what
/// is known of it ([`check_answer`]).
pub(crate) struct Derived {
    /// The identity's seed, from the answer for the batch salt.
    pub seed: Seed,
    /// Its recipient.
    pub recipient: Recipient,
    /// The plug-in of the security key that gave it.
    pub device: DeviceIdentity,
}

/// `identity` as the popup shows it: its recipient cut short where an SSH
/// key has its fingerprint.
/// Setting up an age identity for `command`: creating it, finishing one
/// the security key holds, or (`None`) not known yet. What the prompt, the
/// popup and errors say.
fn identity_creating(command: Option<&CommandLine>, finish: Option<bool>) -> Creating<'static> {
    Creating {
        request: creating_identity(command, finish),
        what: "a new age identity",
        doing: "creating",
        done: "created",
        wanted: "to create a new age identity on",
        purpose: "create it (touch the key each time it blinks)",
    }
}

/// Setting up an age identity, as the popup shows it, for `command`:
/// creating it, finishing one the security key holds, or (`None`) not
/// known yet.
fn creating_identity(command: Option<&CommandLine>, finish: Option<bool>) -> Request {
    Request::Create {
        finish,
        command: command.cloned(),
    }
}

fn popup_key(identity: &AgeIdentity) -> Key {
    Key {
        emoji: None,
        label: IDENTITY_NAME.to_owned(),
        fingerprint: identity
            .recipient()
            .map(skagent_age::Recipient::abbreviated)
            .unwrap_or_default(),
        kind: None,
    }
}

/// `identity` for prompts and logs.
fn describe(identity: &AgeIdentity) -> String {
    match identity.recipient() {
        Some(recipient) => format!("{IDENTITY_NAME} ({})", recipient.abbreviated()),
        None => format!("{IDENTITY_NAME} (not used on this machine yet)"),
    }
}

/// The secret of an age identity: what its security key answers for the
/// salt of the identity that may be used in batches.
struct DeriveJob {
    key: CredentialKey,
    credential: AgeCredential,
    /// The credential's public key and the identity's recipient, where
    /// known: what the answer is checked against.
    known: (Option<[u8; AGE_PUBLIC_KEY_BYTES]>, Option<Recipient>),
    popup_key: Key,
    by: Requester,
    /// Set if the request starts a batch: then that is what the user is
    /// asked for, not one file.
    batch: Option<Offer>,
    /// The request follows one whose identity turned out to be another:
    /// the user is asked to touch once more.
    again: bool,
    described: String,
    policy: CachePolicy,
}

impl Job for DeriveJob {
    type Raw = Derivation;
    type Done = Derived;

    fn credential(&self) -> &CredentialKey {
        &self.key
    }

    fn popup_key(&self) -> Key {
        self.popup_key.clone()
    }

    fn popup_request(&self) -> Request {
        Request::Decrypt {
            by: self.by.clone(),
        }
    }

    fn described(&self) -> &str {
        &self.described
    }

    fn name(&self) -> &str {
        IDENTITY_NAME
    }

    fn purpose(&self) -> String {
        match &self.batch {
            Some(offer) => offer.purpose(),
            None => purpose(&self.by),
        }
    }

    fn needs_pin(&self) -> bool {
        // Always: the credential is unusable without it (credProtect 3).
        true
    }

    fn policy(&self) -> CachePolicy {
        self.policy
    }

    fn doing(&self) -> &'static str {
        "decrypting"
    }

    fn work(&self, _touch: bool) -> Work<Derivation> {
        // Always with a touch: the security key refuses hmac-secret without
        // one, and is never asked (`skagent_fido::Device::derive`).
        let credential = self.credential.clone();
        let salt = batch_salt();
        Box::new(move |device, pin| {
            let pin = pin.context("an age identity is never used without the PIN")?;
            device.derive(&credential, &salt, pin)
        })
    }

    fn accept(&self, answer: Derivation, asked: Asked, device: &DeviceIdentity) -> Result<Derived> {
        // The fido layer refused an answer without a touch or without the
        // PIN verified; this is the same rule from this side.
        ensure!(asked.pin, "an age identity was used without the PIN");
        ensure!(
            answer.secret.len() == DERIVED_SECRET_BYTES,
            "the security key's answer has {} bytes, not {DERIVED_SECRET_BYTES}",
            answer.secret.len()
        );
        let seed = Seed::from_device_output(&answer.secret)?;
        let recipient = seed.recipient()?;
        // Before the PIN is cached, a binding made or the recipient noted.
        let (credential_key, known) = &self.known;
        check_answer(&answer, &recipient, credential_key.as_ref(), known.as_ref())?;
        if credential_key.is_none() {
            tracing::debug!(
                identity = %self.described,
                "no public key of the credential is known to check the answer by; \
                 `skagent load` reads it"
            );
        }
        Ok(Derived {
            seed,
            recipient,
            device: device.clone(),
        })
    }

    fn done(&self, security_key: Option<skagent_popup::SecurityKey>) -> Shown {
        Shown::Signed {
            key: self.popup_key(),
            request: self.popup_request(),
            security_key,
            grant: None,
        }
    }

    fn again(&self) -> bool {
        self.again
    }

    /// The batch keeps what this touch derives.
    fn grant(&self) -> Option<skagent_popup::Grant> {
        self.batch.as_ref().map(Offer::shown)
    }
}

/// What making an age identity does on the security key it opened, from
/// the age credentials it lists and those this machine has a recipient for
/// (`finished`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Creates a credential and reads its recipient: two touches.
    Create,
    /// Reads the recipient of the one credential the key holds that this
    /// machine has none for, and creates nothing: one touch. What a missed
    /// second touch leaves, or one made elsewhere; also with `another`,
    /// which gets an identity this machine had none of.
    Finish(AgeCredential, [u8; AGE_PUBLIC_KEY_BYTES]),
}

impl Plan {
    /// The plan for a key that lists `listed`, `another` asked for or not,
    /// where this machine has recipients for `finished`.
    ///
    /// # Errors
    ///
    /// Returns an error where nothing is to be done: without `another`, a
    /// key that holds only identities this machine has recipients for, or
    /// several it has none for, of which nothing says which.
    pub fn of(
        listed: &[(AgeCredential, [u8; AGE_PUBLIC_KEY_BYTES])],
        another: bool,
        finished: &[AgeCredential],
    ) -> Result<Self> {
        let mut unfinished = listed
            .iter()
            .filter(|(credential, _)| !finished.contains(credential));
        match (unfinished.next(), unfinished.next()) {
            (Some((credential, key)), None) => Ok(Self::Finish(credential.clone(), *key)),
            _ if another || listed.is_empty() => Ok(Self::Create),
            (None, _) => bail!(
                "this security key holds an age identity already, and `skagent age list` prints \
                 its recipient; `skagent age new --another` adds one more"
            ),
            (Some(_), Some(_)) => bail!(
                "this security key holds several age identities this machine has no recipient \
                 for, and nothing says which to finish; `skagent load` finds them, and \
                 `skagent age new --another` adds one more"
            ),
        }
    }
}

/// A new age identity on a security key, not yet known to the agent: its
/// credential, the security key's answer for it, and what the agent
/// remembers about the security key once it commits.
pub(crate) struct CreatedIdentity {
    pub credential: AgeCredential,
    /// The public key the security key gave for it.
    pub credential_key: [u8; AGE_PUBLIC_KEY_BYTES],
    /// Its recipient, from the security key's answer for the batch salt,
    /// signed by the credential.
    pub recipient: Recipient,
    /// What the popup showed it as: made, or finished.
    request: Request,
    /// The security key held it already, without a recipient this machine
    /// knew: its recipient was read, nothing created ([`Plan::Finish`]).
    pub finished: bool,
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
    security_key: Option<skagent_popup::SecurityKey>,
}

impl CreatedIdentity {
    /// Shows in the popup that the identity exists.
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
    /// `identity` as one of several keys a request can take (see
    /// [`Signer::any_at_hand`]).
    pub(crate) fn age_candidate(identity: &AgeIdentity) -> Candidate {
        Candidate {
            key: identity.key(),
            popup: popup_key(identity),
            label: describe(identity),
        }
    }

    /// How the popup shows a decryption with `identity` for `by`, or for a
    /// batch: its key and its request, for a popup that goes on to it.
    pub(crate) fn age_popup(identity: &AgeIdentity, by: Requester) -> (Key, Request) {
        (popup_key(identity), Self::age_request(by))
    }

    /// How the popup names a decryption for `by`: also a batch's first,
    /// whose card says what the batch is.
    pub(crate) fn age_request(by: Requester) -> Request {
        Request::Decrypt { by }
    }

    /// Authorizes a request for the age identity `identity`, see
    /// [`Signer::ticket_for`].
    pub async fn ticket_for_age(&self, identity: &AgeIdentity) -> SigningTicket {
        self.ticket_for_key(identity.key_id()).await
    }

    /// How long the PIN of an age identity is cached: `--pin-policy
    /// application=skagent:age,…` applies, else the default.
    pub(super) fn age_policy(&self) -> CachePolicy {
        policy_for(self.default_policy, &self.pin_policies, AGE_RP_ID, "")
    }

    /// What the security key holding `identity` answers for the salt of the
    /// identity that may be used in batches: 32 bytes that never change, and
    /// from which the identity's private key is derived. Goes the way of a
    /// signature: the security key that holds the credential, the PIN from
    /// the cache or the user, a touch. With `batch`, the request starts
    /// one, and the user is asked for that.
    ///
    /// The popup comes back with the answer: whether a file was decrypted
    /// shows only once the caller unwrapped, and the last word is theirs.
    /// `follows`: the last word of a derivation right before this one,
    /// whose identity wasn't the one asked for. This one goes on in its
    /// popup, and asks to touch once more.
    ///
    /// # Errors
    ///
    /// Returns an error where [`Signer::sign`] does.
    pub(crate) async fn derive(
        &self,
        identity: &AgeIdentity,
        by: Requester,
        batch: Option<Offer>,
        ticket: SigningTicket,
        follows: Option<LastWord>,
    ) -> Result<(Derived, LastWord)> {
        let job = DeriveJob {
            key: identity.key(),
            credential: identity.credential().clone(),
            known: (
                identity.credential_key().copied(),
                identity.recipient().cloned(),
            ),
            popup_key: popup_key(identity),
            by,
            batch,
            again: follows.as_ref().is_some_and(LastWord::touched),
            described: describe(identity),
            policy: self.age_policy(),
        };
        self.run_open(&job, ticket, follows).await
    }

    /// Creates an age identity on a security key: picks the key like a load
    /// does (the one plugged in, or the one touched), asks for its PIN,
    /// creates the credential (a touch) and derives its secret (another
    /// touch). A security key that holds an identity already is refused
    /// unless `another` says to add one. Nothing about the new identity is
    /// remembered before [`Signer::commit_created`].
    ///
    /// # Errors
    ///
    /// Returns an error if selection, the PIN prompt or the security key
    /// fails, or the request is revoked or cancelled.
    pub(crate) async fn create_age_identity(
        &self,
        user_id: [u8; AGE_USER_ID_BYTES],
        another: bool,
        finished: Vec<AgeCredential>,
        ticket: SigningTicket,
        command: Option<CommandLine>,
    ) -> Result<CreatedIdentity> {
        let key = Key {
            emoji: None,
            label: format!("New {IDENTITY_NAME}"),
            fingerprint: String::new(),
            kind: None,
        };
        let queued = Queued {
            key: Some(key.clone()),
        };
        let mut session = self.popup_session(&ticket, queued).await?;
        if let Some(session) = session.as_mut() {
            super::show_best_effort(
                session,
                Shown::Finding {
                    key: key.clone(),
                    request: creating_identity(command.as_ref(), None),
                    // Whichever security key is plugged in.
                    security_key: None,
                },
            );
        }
        let mut security_key = None;
        let created = self
            .create_on_device(
                user_id,
                another,
                finished,
                &ticket,
                command.as_ref(),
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
                    && let Some(state) = final_state(
                        &error,
                        &ticket,
                        Some(key),
                        security_key,
                        Some(creating_identity(command.as_ref(), None)),
                    )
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
    async fn create_on_device(
        &self,
        user_id: [u8; AGE_USER_ID_BYTES],
        another: bool,
        finished: Vec<AgeCredential>,
        ticket: &SigningTicket,
        command: Option<&CommandLine>,
        key: &Key,
        mut session: Option<&mut PopupSession>,
        security_key: &mut Option<skagent_popup::SecurityKey>,
    ) -> Result<CreatedIdentity> {
        let creating = identity_creating(command, None);
        // Listing takes the PIN and no touch, so a wrong PIN or an identity
        // that exists already never asks for one.
        let Opened {
            routed,
            pin,
            listed: plan,
            pairing,
        } = self
            .open_to_create(
                ticket,
                session.as_deref_mut(),
                key,
                &creating,
                security_key,
                None,
                Arc::new(move |device, pin| {
                    Plan::of(&device.age_credentials(pin)?, another, &finished)
                }), // The listing refuses what isn't made.
                |_: &Plan| true,
            )
            .await?;
        let device_name = self.device_name(&routed);
        // Finishing an identity the security key holds says so: one touch,
        // nothing created.
        // Known now: created, or finished.
        let decided = identity_creating(command, Some(matches!(plan, Plan::Finish(..))));
        let creating = &decided;
        let shown = Touches {
            ticket,
            key,
            creating,
            security_key: security_key.clone(),
        };
        let (routed, pin, (credential, credential_key), again) = match plan {
            Plan::Finish(credential, credential_key) => {
                tracing::info!(
                    security_key = %device_name,
                    "the security key holds an age identity this machine has no recipient for: \
                     reading its recipient, nothing is created"
                );
                (routed, pin, (credential, credential_key), false)
            }
            Plan::Create => {
                // The first touch creates the credential.
                let (routed, pin, made) = shown
                    .run(
                        session.as_deref_mut(),
                        false,
                        routed,
                        pin,
                        move |device, pin| device.create_age_credential(&user_id, pin),
                    )
                    .await
                    .context("creating an age identity")?;
                tracing::info!(
                    security_key = %device_name,
                    "created an age credential; touch the security key once more to read its \
                     recipient"
                );
                (routed, pin, made, true)
            }
        };

        // The second touch derives its secret, from which the recipient
        // follows.
        let derived = credential.clone();
        let (routed, pin, (answer, retries)) = shown
            .run(session, again, routed, pin, move |device, pin| {
                let answer = device.derive(&derived, &batch_salt(), pin)?;
                let retries = device.pin_retries()?;
                Ok((answer, retries))
            })
            .await
            .context(
                "deriving the new identity's secret; the credential exists, and `skagent age new` \
                 reads its recipient with a touch",
            )?;
        routed
            .identity
            .ensure_present()
            .context("after creating an age identity")?;
        // Signed by the credential that was just created or listed: nothing
        // else knows its public key yet.
        let recipient = Seed::from_device_output(&answer.secret)?.recipient()?;
        check_answer(&answer, &recipient, Some(&credential_key), None)
            .context("deriving the new identity's secret")?;
        drop(answer);
        Ok(CreatedIdentity {
            credential,
            credential_key,
            recipient,
            finished: !again,
            request: creating.request.clone(),
            pin,
            routed,
            retries,
            accepted_at: Instant::now(),
            ticket: ticket.clone(),
            pairing,
            popup: None,
            popup_key: key.clone(),
            security_key: None,
        })
    }

    /// Remembers what creating `created` showed: which security key holds
    /// the credential, and the PIN it accepted. `note`: the caller's own
    /// step, which makes the identity known; it runs once everything here
    /// that can fail passed, and nothing here changes unless it succeeds.
    /// The caller holds the agent's state lock.
    ///
    /// # Errors
    ///
    /// Returns an error if the request was revoked meanwhile, the security
    /// key is gone, locked memory for the PIN can't be had, or `note`
    /// fails.
    pub(crate) async fn commit_created(
        &self,
        created: &mut CreatedIdentity,
        note: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let key = CredentialKey::new(AGE_RP_ID, created.credential.id());
        let mut state = self.state.lock().await;
        let mut bindings = self.router.bindings().await;
        // No awaits from here on: a cancelled caller can't stop halfway.
        created.ticket.check()?;
        let device = &created.routed.identity;
        device
            .ensure_present()
            .context("before remembering the new age identity")?;
        let policy = self.age_policy();
        let cached = if state.caching == Caching::Available && policy.caches() {
            Some(
                SecretBuffer::from_slice(created.pin.expose())
                    .context("allocating the new identity's cached PIN")?,
            )
        } else {
            None
        };
        note()?;
        // Nothing fails from here on.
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
                policy,
            );
        }
        Ok(())
    }

    /// `name`, a program's name from the process list, safe to show.
    #[must_use]
    pub fn shown_program(name: &str) -> String {
        display::plain(name, MAX_NAME_CHARS)
    }
}
