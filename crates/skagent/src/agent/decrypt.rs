//! Opening a file locally or on a forwarded connection.
use super::{AgentSession, asked_for};
use crate::age::{AgeIdentity, AnswerMismatch, MAX_IDENTITIES, NotChosen};
use crate::bindings::Presence;
use crate::cancel::Hangup;
use crate::destination::Remote;
use crate::peer::Program;
use crate::signer::{
    self, BatchOutcome, Candidate, Derived, LastWord, Offer, SeedForBatch, Signer, SigningTicket,
    decryption_purpose,
};
use anyhow::{Context as _, Result, anyhow, ensure};
use skagent_age::wire::{Refusal, UNWRAP_EXTENSION, UnwrapReply, UnwrapRequest};
use skagent_age::{FileKey, Recipient};
use skagent_core::batch::{Counted, Member, Membership, Served};
use skagent_core::display::{self, MAX_COMMAND_CHARS};
use skagent_fido::AgeCredential;
use skagent_popup::{Failure, Forwarded, Requester};
use ssh_agent_lib::proto::{Extension, Unparsed};
use std::sync::Arc;
use tokio::sync::OwnedMutexGuard;

impl AgentSession {
    /// Answers local `Unwrap`. Only a malformed request is an error;
    /// everything else is a reply that says what happened.
    pub(super) async fn age_unwrap(&self, details: &[u8]) -> Result<Vec<u8>> {
        let reply = match self.control_peer(Program::Plugin) {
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
        Ok(reply.encode())
    }

    /// Answers `age-unwrap@skagent` on the ssh-agent socket: for another
    /// machine, as far as anyone can tell. One file key for a touch, never
    /// from a batch.
    pub(super) async fn forwarded_unwrap(&self, details: &[u8]) -> Result<Extension> {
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
                    let refusal = signer::shown::Diagnostic::of(&error, &ticket).refusal;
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
            match state.age.unplaced(named) {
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
                    "{}", if file_key.is_some() { "decrypted in a batch, without a touch" } else { "no matching stanza in batch" }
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
            "{}", if unwrapped.is_some() { "decrypted" } else { "no matching stanza" }
        );
        Ok(unwrapped.map_or(Opened::Nothing, |file_key| {
            Opened::FileKey(file_key, started)
        }))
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
    let refusal = ticket.map_or(Refusal::Failed, |ticket| {
        signer::shown::Diagnostic::of(error, ticket).refusal
    });
    tracing::warn!(reason = %format!("{error:#}"), ?refusal, "refused to decrypt");
    UnwrapReply::Refused(refusal)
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
