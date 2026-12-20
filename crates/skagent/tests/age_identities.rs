//! What the agent knows about age identities: which one a request is for,
//! and what is remembered across restarts.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use signature::Signer as _;
use skagent::age::{
    AgeIdentities, AgeIdentity, AnswerMismatch, MAX_IDENTITIES, NotChosen, check_answer,
    confirmed_by, default_age_path,
};
use skagent_age::{Entry, Identity, Recipient, RecipientHash, Seed};
use skagent_fido::{AgeCredential, Confirmation, Derivation};
use skagent_secret::SecretBuffer;
use ssh_agent_lib::ssh_key::Signature;
use ssh_agent_lib::ssh_key::private::Ed25519Keypair;

fn credential(byte: u8) -> Result<AgeCredential> {
    AgeCredential::new(vec![byte; 32])
}

/// `credential(byte)` as a security key lists it, with a public key.
fn listed(byte: u8) -> Result<(AgeCredential, [u8; 32])> {
    Ok((credential(byte)?, [byte; 32]))
}

fn recipient(byte: u8) -> Result<Recipient> {
    Seed::from_bytes(&[byte; 32])?.recipient()
}

/// Whether `identity` is the one with `credential(byte)`.
fn is(identity: &AgeIdentity, byte: u8) -> bool {
    identity.credential().id() == [byte; 32]
}

#[test]
fn found_credentials_become_identities_once() -> Result<()> {
    let mut known = AgeIdentities::in_memory();
    ensure!(known.found(&[listed(1)?, listed(2)?]) == 2);
    ensure!(
        known.found(&[listed(2)?, listed(3)?]) == 1,
        "counted a known one"
    );
    ensure!(known.found(&[]) == 0);
    let order: Vec<_> = known
        .all()
        .iter()
        .filter_map(|identity| identity.credential().id().first().copied())
        .collect();
    ensure!(order == [1, 2, 3], "{order:?}");
    ensure!(
        known
            .all()
            .iter()
            .all(|identity| identity.recipient().is_none())
    );
    Ok(())
}

#[test]
fn a_derivation_tells_the_recipient_and_makes_an_identity_known() -> Result<()> {
    let mut known = AgeIdentities::in_memory();
    known.found(&[listed(1)?]);
    known.derived(&credential(1)?, &recipient(1)?);
    known.derived(&credential(2)?, &recipient(2)?);
    ensure!(known.all().len() == 2);
    for (identity, byte) in known.all().iter().zip([1, 2]) {
        ensure!(is(identity, byte) && identity.recipient() == Some(&recipient(byte)?));
    }
    // The key of an identity is its credential under the age relying party.
    let key = format!("{:?}", known.all().first().context("empty")?.key());
    ensure!(key.contains("skagent:age"), "{key}");
    Ok(())
}

#[test]
fn a_request_without_a_name_takes_the_only_identity_or_the_one_at_hand() -> Result<()> {
    let mut known = AgeIdentities::in_memory();
    ensure!(known.choose(None, |_| true) == Err(NotChosen::NoIdentity));

    known.found(&[listed(1)?]);
    // The only one: nobody is asked what is plugged in.
    let chosen = known.choose(None, |_| false).map_err(anyhow::Error::new)?;
    ensure!(is(&chosen, 1));

    known.derived(&credential(2)?, &recipient(2)?);
    ensure!(
        known.choose(None, |_| false) == Err(NotChosen::Ambiguous),
        "none at hand"
    );
    ensure!(
        known.choose(None, |_| true) == Err(NotChosen::Ambiguous),
        "both at hand"
    );
    let chosen = known
        .choose(None, |identity| is(identity, 2))
        .map_err(anyhow::Error::new)?;
    ensure!(is(&chosen, 2));
    Ok(())
}

#[test]
fn a_named_request_takes_its_identity_or_one_that_could_be_it() -> Result<()> {
    let mut known = AgeIdentities::in_memory();
    known.derived(&credential(1)?, &recipient(1)?);
    known.derived(&credential(2)?, &recipient(2)?);

    // Known by its recipient: that one, whatever is plugged in.
    let chosen = known
        .choose(Some(&recipient(2)?), |_| false)
        .map_err(anyhow::Error::new)?;
    ensure!(is(&chosen, 2));
    // Another recipient, and every identity's recipient is known: none fits.
    ensure!(known.choose(Some(&recipient(9)?), |_| true) == Err(NotChosen::NoIdentity));

    // An identity found but never used could be the one named.
    known.found(&[listed(3)?]);
    let chosen = known
        .choose(Some(&recipient(9)?), |_| false)
        .map_err(anyhow::Error::new)?;
    ensure!(is(&chosen, 3));
    // Two of them: the one at hand. With both at hand, or none, the first:
    // the security key's answer says whether it was the one.
    known.found(&[listed(4)?]);
    let chosen = known
        .choose(Some(&recipient(9)?), |identity| is(identity, 4))
        .map_err(anyhow::Error::new)?;
    ensure!(is(&chosen, 4));
    for at_hand in [true, false] {
        let chosen = known
            .choose(Some(&recipient(9)?), |_| at_hand)
            .map_err(anyhow::Error::new)?;
        ensure!(is(&chosen, 3), "at hand: {at_hand}");
    }
    // An identity with a known recipient is never a candidate for another's.
    let chosen = known
        .choose(Some(&recipient(9)?), |identity| is(identity, 1))
        .map_err(anyhow::Error::new)?;
    ensure!(is(&chosen, 3));

    // It wasn't the one named. Its recipient is known now, so the next
    // choice is the other one, and after that nothing is left to try.
    known.derived(&credential(3)?, &recipient(3)?);
    let chosen = known
        .choose(Some(&recipient(9)?), |_| true)
        .map_err(anyhow::Error::new)?;
    ensure!(is(&chosen, 4));
    known.derived(&credential(4)?, &recipient(4)?);
    ensure!(known.choose(Some(&recipient(9)?), |_| true) == Err(NotChosen::NoIdentity));
    // What the tries taught serves the requests that name those identities.
    let chosen = known
        .choose(Some(&recipient(3)?), |_| false)
        .map_err(anyhow::Error::new)?;
    ensure!(is(&chosen, 3));
    Ok(())
}

/// An identity of several keys could be the agent's identities whose
/// recipients it names, in its order, and those whose recipients aren't
/// known yet; none whose recipient is known and not named.
#[test]
fn an_identity_of_several_keys_is_any_it_names_or_could_name() -> Result<()> {
    let mut known = AgeIdentities::in_memory();
    known.found(&[listed(1)?, listed(2)?, listed(3)?, listed(4)?]);
    known.derived(&credential(1)?, &recipient(1)?);
    known.derived(&credential(2)?, &recipient(2)?);
    known.derived(&credential(3)?, &recipient(3)?);
    // 4 isn't known yet.
    let line = Identity::AnyOf(vec![
        Entry::Hashed(RecipientHash::of(&recipient(3)?)),
        Entry::Full(recipient(9)?),
        Entry::Full(recipient(1)?),
    ]);
    let order: Vec<u8> = known
        .candidates(&line)
        .iter()
        .filter_map(|identity| identity.credential().id().first().copied())
        .collect();
    ensure!(order == [3, 1, 4], "{order:?}");
    let nobodys = Identity::AnyOf(vec![Entry::Full(recipient(9)?)]);
    let order: Vec<bool> = known
        .candidates(&nobodys)
        .iter()
        .map(|identity| is(identity, 4))
        .collect();
    ensure!(order == [true], "only the one not known yet could be it");
    Ok(())
}

#[test]
fn identities_are_remembered_in_a_private_file() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("state").join("age.toml");
    {
        let mut known = AgeIdentities::remembered_in(file.clone());
        ensure!(known.all().is_empty());
        known.found(&[listed(1)?, listed(2)?]);
        known.derived(&credential(2)?, &recipient(2)?);
    }
    let mode = std::fs::metadata(&file)?.permissions().mode() & 0o777;
    ensure!(mode == 0o600, "mode {mode:o}");
    let text = std::fs::read_to_string(&file)?;
    ensure!(text.starts_with("# skagent"), "{text}");
    ensure!(text.matches("[[identity]]").count() == 2, "{text}");
    ensure!(
        text.contains(&format!("credential = \"{}\"", "01".repeat(32))),
        "{text}"
    );
    ensure!(text.matches("recipient = \"age1pq1").count() == 1, "{text}");

    let known = AgeIdentities::remembered_in(file);
    ensure!(known.all().len() == 2);
    let first = known.all().first().context("empty")?;
    let second = known.all().get(1).context("one")?;
    ensure!(is(first, 1) && first.recipient().is_none());
    ensure!(is(second, 2) && second.recipient() == Some(&recipient(2)?));
    // The public keys the listing gave come back too.
    ensure!(first.credential_key() == Some(&[1; 32]));
    ensure!(second.credential_key() == Some(&[2; 32]));
    Ok(())
}

#[test]
fn a_known_recipient_or_credential_key_is_never_replaced() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("age.toml");
    {
        let mut known = AgeIdentities::remembered_in(file.clone());
        known.found(&[listed(1)?]);
        ensure!(known.derived(&credential(1)?, &recipient(1)?));
        ensure!(
            known.derived(&credential(1)?, &recipient(1)?),
            "the same again"
        );
        // Another answer for the same credential isn't learned.
        ensure!(!known.derived(&credential(1)?, &recipient(9)?));
        // Nor another public key from a listing.
        known.found(&[(credential(1)?, [9; 32])]);
        let only = known.all().first().context("empty")?;
        ensure!(only.recipient() == Some(&recipient(1)?));
        ensure!(only.credential_key() == Some(&[1; 32]));
        // A created identity whose credential is known with another
        // recipient or key isn't noted either.
        ensure!(!known.created(&credential(1)?, [1; 32], &recipient(9)?));
        ensure!(!known.created(&credential(1)?, [9; 32], &recipient(1)?));
        ensure!(known.created(&credential(2)?, [2; 32], &recipient(2)?));
    }
    let known = AgeIdentities::remembered_in(file);
    let first = known.all().first().context("empty")?;
    let second = known.all().get(1).context("one")?;
    ensure!(first.recipient() == Some(&recipient(1)?) && first.credential_key() == Some(&[1; 32]));
    ensure!(
        second.recipient() == Some(&recipient(2)?) && second.credential_key() == Some(&[2; 32])
    );
    Ok(())
}

#[test]
fn an_identity_known_without_its_credential_key_learns_it_from_a_listing() -> Result<()> {
    let mut known = AgeIdentities::in_memory();
    // Known from a derivation, before credential keys were remembered.
    ensure!(known.derived(&credential(1)?, &recipient(1)?));
    ensure!(
        known
            .all()
            .first()
            .context("empty")?
            .credential_key()
            .is_none()
    );
    ensure!(known.found(&[listed(1)?]) == 0, "not a new identity");
    let only = known.all().first().context("empty")?;
    ensure!(only.credential_key() == Some(&[1; 32]));
    ensure!(only.recipient() == Some(&recipient(1)?));
    Ok(())
}

#[test]
fn a_remembered_credential_key_has_32_bytes() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("age.toml");
    let id = "01".repeat(32);
    std::fs::write(
        &file,
        format!(
            "[[identity]]\ncredential = \"{id}\"\ncredential-key = \"{}\"\n",
            "02".repeat(31)
        ),
    )?;
    ensure!(
        AgeIdentities::remembered_in(file.clone()).all().is_empty(),
        "a short key accepted"
    );
    std::fs::write(
        &file,
        format!(
            "[[identity]]\ncredential = \"{id}\"\ncredential-key = \"{}\"\n",
            "02".repeat(32)
        ),
    )?;
    let known = AgeIdentities::remembered_in(file);
    ensure!(known.all().first().context("empty")?.credential_key() == Some(&[2; 32]));
    Ok(())
}

/// A credential that signs like a security key's, and what it signed for a
/// derivation with `secret`.
fn signed_answer(keypair: &Ed25519Keypair, authenticator_data: &[u8]) -> Result<Derivation> {
    let client_data_hash = [7; 32];
    let mut message = authenticator_data.to_vec();
    message.extend_from_slice(&client_data_hash);
    let signature: Signature = keypair.try_sign(&message)?;
    Ok(Derivation {
        secret: SecretBuffer::from_slice(&[1; 32])?,
        authenticator_data: authenticator_data.to_vec(),
        client_data_hash,
        signature: signature.as_bytes().to_vec(),
    })
}

#[test]
fn an_answer_is_checked_against_the_credential_and_the_recipient_known() -> Result<()> {
    let credential = Ed25519Keypair::from_seed(&[5; 32]);
    let public_key = credential.public.0;
    let answer = signed_answer(&credential, b"authenticator data with the answer")?;
    let derived = recipient(1)?;

    ensure!(check_answer(&answer, &derived, (Some(&public_key), Some(&derived))).is_ok());
    // Nothing known: nothing to check against.
    ensure!(check_answer(&answer, &derived, (None, None)).is_ok());

    // The answer changed after it was signed, as a relay that read it
    // would pass it on.
    let mut changed = signed_answer(&credential, b"authenticator data with the answer")?;
    if let Some(last) = changed.authenticator_data.last_mut() {
        *last ^= 1;
    }
    ensure!(
        check_answer(&changed, &derived, (Some(&public_key), None))
            == Err(AnswerMismatch::Signature)
    );
    // Signed for another request.
    let mut replayed = signed_answer(&credential, b"authenticator data with the answer")?;
    replayed.client_data_hash = [8; 32];
    ensure!(
        check_answer(&replayed, &derived, (Some(&public_key), None))
            == Err(AnswerMismatch::Signature)
    );
    // Signed by another credential.
    let other = Ed25519Keypair::from_seed(&[6; 32]).public.0;
    ensure!(
        check_answer(&answer, &derived, (Some(&other), None)) == Err(AnswerMismatch::Signature)
    );
    // A signature that isn't one.
    let mut garbled = signed_answer(&credential, b"authenticator data with the answer")?;
    garbled.signature.truncate(10);
    ensure!(
        check_answer(&garbled, &derived, (Some(&public_key), None))
            == Err(AnswerMismatch::Signature)
    );
    // Another recipient than the one known, with or without a key to check.
    let known = recipient(2)?;
    ensure!(
        check_answer(&answer, &derived, (None, Some(&known))) == Err(AnswerMismatch::Recipient)
    );
    ensure!(
        check_answer(&answer, &derived, (Some(&public_key), Some(&known)))
            == Err(AnswerMismatch::Recipient)
    );
    Ok(())
}

#[test]
fn a_file_that_cant_be_used_is_ignored_and_replaced() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let good = format!("[[identity]]\ncredential = \"{}\"\n", "01".repeat(32));
    let cases = [
        ("not TOML", "[[identity".to_owned()),
        ("an unknown key", format!("{good}secret = \"x\"\n")),
        ("an unknown table", format!("{good}\n[[other]]\nx = 1\n")),
        (
            "a credential that isn't hex",
            "[[identity]]\ncredential = \"zz\"\n".to_owned(),
        ),
        (
            "an empty credential",
            "[[identity]]\ncredential = \"\"\n".to_owned(),
        ),
        ("a credential twice", format!("{good}\n{good}")),
        (
            "a recipient that isn't one",
            format!("{good}recipient = \"age1pq1qqqq\"\n"),
        ),
    ];
    for (what, content) in cases {
        let file = directory.path().join("age.toml");
        std::fs::write(&file, content)?;
        let mut known = AgeIdentities::remembered_in(file.clone());
        ensure!(known.all().is_empty(), "{what} was used");
        known.found(&[listed(5)?]);
        let known = AgeIdentities::remembered_in(file);
        ensure!(known.all().len() == 1, "{what} wasn't replaced");
    }
    Ok(())
}

#[test]
fn the_file_lives_in_the_state_directory() -> Result<()> {
    ensure!(
        default_age_path(Some(OsStr::new("/state")), Some(OsStr::new("/home/alice")))?
            == Path::new("/state/skagent/age.toml")
    );
    ensure!(
        default_age_path(None, Some(OsStr::new("/home/alice")))?
            == Path::new("/home/alice/.local/state/skagent/age.toml")
    );
    ensure!(default_age_path(None, None).is_err());
    Ok(())
}

/// A load checks what a security key lists before it takes anything from
/// it: a credential known with another public key stops it.
#[test]
fn a_listing_with_another_public_key_for_a_known_credential_is_refused() -> Result<()> {
    let mut known = AgeIdentities::in_memory();
    known.found(&[listed(1)?]);
    ensure!(known.check_found(&[listed(1)?, listed(2)?]).is_ok());
    ensure!(known.check_found(&[]).is_ok());
    ensure!(
        known
            .check_found(&[listed(2)?, (credential(1)?, [9; 32])])
            .is_err()
    );
    // Known without its public key: learned on first use, nothing to
    // contradict.
    let mut without = AgeIdentities::in_memory();
    ensure!(without.derived(&credential(3)?, &recipient(3)?));
    ensure!(without.check_found(&[(credential(3)?, [9; 32])]).is_ok());
    Ok(())
}

/// A load checks everything it would take before it takes anything: a
/// credential listed twice with two public keys, and more new identities
/// than fit, stop it, so that nothing is primed for an identity that is
/// then dropped.
#[test]
fn a_listing_is_checked_whole_before_anything_of_it_is_taken() -> Result<()> {
    let known = AgeIdentities::in_memory();
    ensure!(
        known
            .check_found(&[(credential(1)?, [1; 32]), (credential(1)?, [2; 32])])
            .is_err(),
        "one credential, two public keys"
    );
    // Listed twice alike: one identity.
    ensure!(known.check_found(&[listed(1)?, listed(1)?]).is_ok());

    let mut full = AgeIdentities::in_memory();
    let every: Vec<_> = (0..MAX_IDENTITIES)
        .map(|index| {
            let id = u16::try_from(index)?.to_be_bytes();
            Ok((
                AgeCredential::new([id.as_slice(), &[7; 30]].concat())?,
                [9; 32],
            ))
        })
        .collect::<Result<_>>()?;
    ensure!(full.found(&every) == MAX_IDENTITIES);
    // The known ones again fit; one more doesn't, and is said so.
    ensure!(full.check_found(&every).is_ok());
    let more = full
        .check_found(&[listed(1)?])
        .err()
        .context("one too many")?;
    ensure!(format!("{more:#}").contains("don't fit"), "{more:#}");
    ensure!(full.check_room().is_err());
    // A new identity is refused for the room, not for its metadata.
    let refused = full
        .check_created(&credential(1)?, [1; 32], &recipient(1)?)
        .err()
        .context("created past the room")?;
    ensure!(format!("{refused:#}").contains("already"), "{refused:#}");
    ensure!(AgeIdentities::in_memory().check_room().is_ok());
    Ok(())
}

/// What a new identity's credential is known with decides whether it can
/// be noted.
#[test]
fn a_created_identity_is_checked_against_what_is_known() -> Result<()> {
    let mut known = AgeIdentities::in_memory();
    ensure!(
        known
            .check_created(&credential(1)?, [1; 32], &recipient(1)?)
            .is_ok()
    );
    known.found(&[listed(1)?]);
    let (_, key) = listed(1)?;
    ensure!(
        known
            .check_created(&credential(1)?, key, &recipient(1)?)
            .is_ok()
    );
    ensure!(
        known
            .check_created(&credential(1)?, [3; 32], &recipient(1)?)
            .is_err()
    );
    ensure!(known.derived(&credential(1)?, &recipient(1)?));
    ensure!(
        known
            .check_created(&credential(1)?, key, &recipient(2)?)
            .is_err()
    );
    Ok(())
}

/// A confirming touch counts only as the credential's own signature over
/// this request's challenge.
#[test]
fn a_confirming_touch_is_the_credentials_signature_over_its_challenge() -> Result<()> {
    let credential = Ed25519Keypair::from_seed(&[5; 32]);
    let public_key = credential.public.0;
    let confirmation = |authenticator_data: &[u8]| -> Result<Confirmation> {
        let answer = signed_answer(&credential, authenticator_data)?;
        Ok(Confirmation {
            authenticator_data: answer.authenticator_data,
            client_data_hash: answer.client_data_hash,
            signature: answer.signature,
        })
    };
    let confirmed = confirmation(b"authenticator data, touched")?;
    ensure!(confirmed_by(&confirmed, &public_key));
    // Another credential's, another challenge's, changed on the way.
    ensure!(!confirmed_by(
        &confirmed,
        &Ed25519Keypair::from_seed(&[6; 32]).public.0
    ));
    let mut replayed = confirmation(b"authenticator data, touched")?;
    replayed.client_data_hash = [8; 32];
    ensure!(!confirmed_by(&replayed, &public_key));
    let mut changed = confirmation(b"authenticator data, touched")?;
    if let Some(last) = changed.authenticator_data.last_mut() {
        *last ^= 1;
    }
    ensure!(!confirmed_by(&changed, &public_key));
    let mut garbled = confirmation(b"authenticator data, touched")?;
    garbled.signature.truncate(10);
    ensure!(!confirmed_by(&garbled, &public_key));
    Ok(())
}

/// What `skagent age new` does on a security key, by the age credentials
/// it lists and those this machine has a recipient for: it finishes the
/// one identity it has none for (what a missed second touch leaves),
/// creates one where there is none or `--another` asks, and refuses where
/// nothing says what to do.
#[test]
fn a_new_identity_finishes_the_one_a_missed_touch_left() -> Result<()> {
    use skagent::signer::AgePlan;
    let listed = |bytes: &[u8]| -> Result<Vec<_>> {
        bytes
            .iter()
            .map(|&byte| Ok((credential(byte)?, [byte; 32])))
            .collect()
    };
    let finished =
        |bytes: &[u8]| -> Result<Vec<_>> { bytes.iter().map(|&byte| credential(byte)).collect() };
    for another in [false, true] {
        ensure!(AgePlan::of(&[], (another, &[]))? == AgePlan::Create);
        // One this machine has no recipient for: finished, also next to
        // others it has, and also with --another.
        ensure!(
            AgePlan::of(&listed(&[1])?, (another, &[]))?
                == AgePlan::Finish(credential(1)?, [1; 32])
        );
        ensure!(
            AgePlan::of(&listed(&[1, 2])?, (another, &finished(&[2])?))?
                == AgePlan::Finish(credential(1)?, [1; 32])
        );
    }
    // Only finished ones: refused, before any touch; another one on
    // request.
    ensure!(AgePlan::of(&listed(&[1])?, (false, &finished(&[1])?)).is_err());
    ensure!(AgePlan::of(&listed(&[1])?, (true, &finished(&[1])?))? == AgePlan::Create);
    // Several it has no recipient for: nothing says which, so refused;
    // another one on request.
    ensure!(AgePlan::of(&listed(&[1, 2])?, (false, &[])).is_err());
    ensure!(AgePlan::of(&listed(&[1, 2])?, (true, &[]))? == AgePlan::Create);
    Ok(())
}
