//! Signing with an sk key on its security key: its job, the signatures of a
//! batch's members, and the checks of what the security key signed.

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use sha2::{Digest as _, Sha256};
use signature::Verifier as _;
use skagent_fido::{AssertRequest, Statement};
use skagent_popup::{Caller, Grant as PopupGrant, Key, Request, SecurityKey, State as Shown};
use ssh_agent_lib::ssh_key::{Algorithm, Signature};

use crate::destination::Purpose;
use crate::identities::SkIdentity;
use crate::peer;
use skagent_core::batch::{Keeping, Member, Signed};
use skagent_core::device::DeviceIdentity;
use skagent_core::display::{self, MAX_COMMAND_CHARS};
use skagent_core::pin_cache::{CachePolicy, CredentialKey, KeyId};
use skagent_core::touchless::{self, Decision, Scope, Settings};

use super::batch::{KeptForBatch, SshOffer};
use super::shown::popup_request;
use super::{
    Asked, Candidate, Connection, Job, Signer, Signing, SigningTicket, Touchless, Work, batch,
    credential_key, shown_name,
};

impl Signer {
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
        signing: Signing<'_>,
        ticket: SigningTicket,
        connection: Connection<'_>,
    ) -> Result<Signature> {
        let Signing {
            data,
            purpose,
            caller,
            reach,
        } = signing;
        let peer = connection.peer;
        let (touchless, batch) =
            match touchless::decide(self.touch_settings(identity), purpose.kind(), reach) {
                Decision::Touch => (None, None),
                Decision::Touchless { needs, offers } => (Some(Touchless { needs, offers }), None),
                Decision::Batch { needs, offers } => {
                    let credential = credential_key(identity);
                    let member = match self
                        .signing_batch(peer, &credential, self.policy_for(identity))
                        .await
                    {
                        Ok(member) => member,
                        Err(error) => {
                            self.fail_before_asking(
                                &ticket,
                                self.popup_key(identity),
                                popup_request(purpose, caller),
                                &credential,
                                &error,
                            )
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
                Box::pin(self.sign_as_member(job, ticket, &member, needs, offers)).await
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
    pub(super) async fn sign_as_member(
        &self,
        mut job: SignJob<'_>,
        ticket: SigningTicket,
        member: &Member,
        needs: Scope,
        offers: Scope,
    ) -> Result<Signature> {
        let key = KeyId::of(job.credential.clone());
        let mut turn = None;
        loop {
            match self.sign_in_batch(member.id, &key, needs, job.data).await? {
                Signed::UsedUp => {
                    let error = anyhow::Error::new(self::batch::Spent::of(member));
                    self.fail_before_asking(
                        &ticket,
                        job.popup_key(),
                        job.popup_request(),
                        &job.credential,
                        &error,
                    )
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
                KeptForBatch {
                    batch: member.id,
                    key,
                    keeping: Keeping::Grant,
                    covers: offers,
                    device,
                    credential: &job.credential,
                    policy: job.policy,
                },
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
    pub(super) fn touch_settings(&self, identity: &SkIdentity) -> Settings {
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
}

/// A signature of a batch's member.
#[derive(Debug, Clone)]
pub(super) enum InBatch {
    /// The batch's grant for the key covers it: no touch. The batch's
    /// command, which a PIN prompt names.
    Granted(String),
    /// The member's first with the key: its touch starts the batch for the
    /// key, if the user saw that.
    Offered(SshOffer),
}

/// A signature with an SSH key.
pub(super) struct SignJob<'a> {
    pub(super) identity: &'a SkIdentity,
    pub(super) data: &'a [u8],
    pub(super) purpose: &'a Purpose,
    /// Who asks, as the process list tells.
    pub(super) caller: Option<&'a Caller>,
    pub(super) credential: CredentialKey,
    pub(super) popup_key: Key,
    pub(super) described: String,
    pub(super) name: String,
    pub(super) policy: CachePolicy,
    pub(super) touchless: Option<Touchless>,
    /// For a batch's member: whether the batch granted it, or what this
    /// signature's touch starts.
    pub(super) batch: Option<InBatch>,
    /// For a login: the keys ssh offers after this one.
    pub(super) next: &'a [Candidate],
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

    fn grant(&self) -> Option<PopupGrant> {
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

/// Logs what the first signature of `member` with the key `described` did
/// for its batch: started it for the key (`kept`), or why not.
pub(super) fn log_started(described: &str, member: &Member, kept: bool, granted: bool) {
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

/// Length of an Ed25519 signature.
pub(super) const ED25519_SIGNATURE_BYTES: usize = 64;

pub(super) struct OwnedAssertRequest {
    pub(super) rp_id: String,
    pub(super) client_data_hash: [u8; 32],
    pub(super) key_handle: Vec<u8>,
    pub(super) user_presence: bool,
}
