//! Which of several keys is at hand: the request and reply on the wire,
//! the choice, and what `skagent.signingKey` may say.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Context as _, Result, ensure};
use skagent::at_hand::{KeyAtHandReply, KeyAtHandRequest, MAX_KEYS, choose, names_of_all};
use skagent::bindings::Presence;
use skagent::git_signing::{Wanted, for_git, listed, selectors, wanted};
use ssh_agent_lib::ssh_key::public::KeyData;
use ssh_agent_lib::ssh_key::{HashAlg, PublicKey};

/// Two security-key SSH keys, as OpenSSH writes them.
const WORK: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIDcm7RsH0R4C1JXzCQEyLCqdJ+v8ytMVIvwrYvJ7I33aAAAABHNzaDo= work";
const BACKUP: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBK2hjUOPHHl0K9bxR+cpTx8z0D9HqzLrZ2sF7z2Y1YVAAAABHNzaDo= backup";

fn key(line: &str) -> Result<KeyData> {
    Ok(PublicKey::from_openssh(line)
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .key_data()
        .clone())
}

#[test]
fn a_request_names_keys_in_order_and_is_read_strictly() -> Result<()> {
    let request = KeyAtHandRequest {
        keys: vec![
            key(WORK)?.fingerprint(HashAlg::Sha256).to_string(),
            key(BACKUP)?.fingerprint(HashAlg::Sha256).to_string(),
        ],
    };
    let details = request.encode()?;
    ensure!(KeyAtHandRequest::decode(&details)? == request);
    for length in 0..details.len() {
        ensure!(
            KeyAtHandRequest::decode(details.get(..length).context("cut")?).is_err(),
            "{length}"
        );
    }
    let mut longer = details.clone();
    longer.push(0);
    ensure!(KeyAtHandRequest::decode(&longer).is_err(), "trailing byte");
    ensure!(
        KeyAtHandRequest { keys: Vec::new() }.encode().is_err(),
        "no keys"
    );
    let many = KeyAtHandRequest {
        keys: vec![key(WORK)?.fingerprint(HashAlg::Sha256).to_string(); MAX_KEYS + 1],
    };
    ensure!(many.encode().is_err(), "too many");
    let mut other_version = details;
    if let Some(version) = other_version.first_mut() {
        *version = 2;
    }
    ensure!(KeyAtHandRequest::decode(&other_version).is_err());

    let reply = KeyAtHandReply { key: key(BACKUP)? };
    ensure!(KeyAtHandReply::decode(&reply.encode()?)? == reply);
    ensure!(KeyAtHandReply::decode(&[1]).is_err());
    Ok(())
}

#[test]
fn the_first_key_at_hand_is_chosen_in_the_order_asked() {
    use Presence::{Absent, Present, Unknown};
    assert_eq!(choose(&[Present, Present], true), Some(0));
    assert_eq!(choose(&[Absent, Present], true), Some(1));
    assert_eq!(
        choose(&[Unknown, Present], true),
        Some(1),
        "a placed key first"
    );
    // A key skagent can't place, if a security key is there at all:
    // signing then finds it like for any such key.
    assert_eq!(choose(&[Absent, Unknown], true), Some(1));
    assert_eq!(choose(&[Absent, Unknown], false), None);
    // Nothing at hand: wait for a plug-in.
    assert_eq!(choose(&[Absent, Absent], true), None);
    assert_eq!(choose(&[], true), None);
}

#[test]
fn a_signing_key_is_named_like_git_names_one() -> Result<()> {
    let home = tempfile::tempdir()?;
    std::fs::write(home.path().join("work.pub"), format!("# my key\n{WORK}\n"))?;
    let named = |value: &str| wanted(value, Some(home.path()));
    ensure!(named(&format!("key::{WORK}"))? == Wanted::Key(key(WORK)?));
    ensure!(named(BACKUP)? == Wanted::Key(key(BACKUP)?));
    ensure!(named("  SHA256:abc  ").is_err());
    ensure!(named("~/work.pub")? == Wanted::Key(key(WORK)?));
    ensure!(
        format!(
            "{:#}",
            named("sk-absent.pub").err().context("unexpected file")?
        )
        .contains("reading sk-absent.pub")
    );
    let absolute = home.path().join("work.pub");
    ensure!(named(&absolute.to_string_lossy())? == Wanted::Key(key(WORK)?));
    ensure!(named("~/missing.pub").is_err());
    let missing = named("ssh-work backup.pub")
        .err()
        .context("missing path accepted")?;
    ensure!(missing.to_string().contains("reading ssh-work backup.pub"));
    ensure!(named("key::not a key").is_err());
    ensure!(wanted("~/work.pub", None).is_err(), "~ without a home");
    Ok(())
}

#[test]
fn fingerprints_are_the_agents_keys_and_git_gets_a_key_line() -> Result<()> {
    let fingerprint = key(BACKUP)?.fingerprint(HashAlg::Sha256).to_string();
    let keys = selectors(&[
        Wanted::Fingerprint(fingerprint.clone()),
        Wanted::Key(key(WORK)?),
    ]);
    ensure!(
        keys == [
            fingerprint,
            key(WORK)?.fingerprint(HashAlg::Sha256).to_string()
        ]
    );
    let line = for_git(&key(WORK)?)?;
    ensure!(
        line.starts_with("key::sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1l"),
        "{line}"
    );
    ensure!(
        key(line.trim_start_matches("key::"))? == key(WORK)?,
        "git can't read it back"
    );
    Ok(())
}

/// git lists the system's values, the user's, then the repository's: an
/// empty one clears what came before, so a repository can have keys of its
/// own instead of adding to the user's.
#[test]
fn an_empty_value_starts_the_list_anew() {
    assert_eq!(listed("SHA256:a\nSHA256:b\n"), ["SHA256:a", "SHA256:b"]);
    assert_eq!(listed("SHA256:a\nSHA256:b\n\nSHA256:c\n"), ["SHA256:c"]);
    assert_eq!(listed("SHA256:a\n\n"), Vec::<String>::new());
    assert_eq!(listed(""), Vec::<String>::new());
}

#[test]
fn security_keys_are_named_only_if_all_are_known() {
    let name = |serial: &u32| format!("YubiKey {serial}");
    assert_eq!(
        names_of_all(&[Some(1), Some(2), Some(1)], name),
        ["YubiKey 1", "YubiKey 2"],
        "each once, in order"
    );
    // Two keys on one YubiKey, under one name.
    assert_eq!(names_of_all(&[Some(1), Some(1)], name), ["YubiKey 1"]);
    // One unknown: naming the other would leave it out.
    assert_eq!(names_of_all(&[Some(1), None], name), Vec::<String>::new());
    assert_eq!(names_of_all(&[None, Some(2)], name), Vec::<String>::new());
    assert_eq!(names_of_all(&[], name), Vec::<String>::new());
}
