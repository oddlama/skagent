//! `skagent new`: what it reads from the agent's listing, and the command
//! it names that does the same without questions.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Result, bail, ensure};
use clap::Parser as _;
use skagent::cli::{Cli, Command, SshCommand};
use skagent::derived::{KeyType, Mode, NewKey, Policy};
use skagent::listing::{AgeIdentity, DerivedKey, Keys, Listing, SecurityKey};
use skagent::wizard::{age_command, first_ssh_key, knows_age_identity, shell_word, ssh_command};

fn derived() -> DerivedKey {
    DerivedKey {
        label: "work laptop".to_owned(),
        ..DerivedKey::default()
    }
}

/// A machine that knows no derived key makes its first one, which may
/// create the credential; any derived key it knows, where ever it is
/// listed, removed ones too, makes the next one another.
#[test]
fn a_first_ssh_key_is_one_this_machine_knows_none_before() -> Result<()> {
    let mut listing = Listing::default();
    ensure!(first_ssh_key(&listing));
    listing.security_keys.push(SecurityKey {
        plugged_in: true,
        keys: Keys {
            age_identities: vec![AgeIdentity::default()],
            ..Keys::default()
        },
        ..SecurityKey::default()
    });
    ensure!(first_ssh_key(&listing), "an age identity is no SSH key");
    ensure!(knows_age_identity(&listing));

    let mut on_a_security_key = listing.clone();
    if let Some(security_key) = on_a_security_key.security_keys.first_mut() {
        security_key.keys.derived_keys.push(derived());
    }
    ensure!(!first_ssh_key(&on_a_security_key));
    let mut unbound = listing.clone();
    unbound.unbound.derived_keys.push(derived());
    ensure!(!first_ssh_key(&unbound));
    let mut removed = listing;
    removed.removed.push(derived());
    ensure!(!first_ssh_key(&removed));
    ensure!(!knows_age_identity(&Listing::default()));
    Ok(())
}

/// The command named at the end makes the same key: it is skagent's own
/// command line, read back.
#[test]
fn the_command_without_questions_makes_the_same_key() -> Result<()> {
    let keys = [
        NewKey::portable(KeyType::Ed25519, Policy::Touch, None),
        NewKey {
            mode: Mode::Host,
            create_credential: true,
            ..NewKey::portable(
                KeyType::MlDsa44Ed25519,
                Policy::UnlockedDetached,
                Some("lab"),
            )
        },
        NewKey {
            create_credential: true,
            ..NewKey::portable(KeyType::Ed25519, Policy::Unlocked, Some("work-laptop"))
        },
    ];
    for key in keys {
        let command = ssh_command(&key);
        let cli = Cli::try_parse_from(command.split(' '))?;
        let Command::Ssh(args) = cli.command else {
            bail!("{command} isn't skagent ssh");
        };
        let SshCommand::New {
            comment,
            key_type,
            policy,
            host,
            create_credential,
            ..
        } = args.command
        else {
            bail!("{command} isn't skagent ssh new");
        };
        ensure!(
            NewKey {
                mode: if host { Mode::Host } else { Mode::Portable },
                key_type,
                policy,
                comment,
                create_credential,
                permit: None,
            } == key,
            "{command}"
        );
    }
    ensure!(
        ssh_command(&NewKey::portable(KeyType::Ed25519, Policy::Touch, None)) == "skagent ssh new"
    );
    ensure!(
        ssh_command(&NewKey::portable(
            KeyType::Ed25519,
            Policy::Touch,
            Some("work laptop")
        )) == "skagent ssh new --comment 'work laptop'"
    );
    ensure!(
        age_command(false) == "skagent age new" && age_command(true) == "skagent age new --another"
    );
    Ok(())
}

/// A comment is one word for the shell: quoted where anything in it is
/// special, a quote in it too.
#[test]
fn a_comment_is_one_word_for_the_shell() -> Result<()> {
    for (text, word) in [
        ("laptop", "laptop"),
        ("work-laptop.2", "work-laptop.2"),
        ("work laptop", "'work laptop'"),
        ("it's", r"'it'\''s'"),
        ("$HOME", "'$HOME'"),
        ("a;b", "'a;b'"),
        ("Ünïcødé", "'Ünïcødé'"),
        ("", "''"),
    ] {
        ensure!(shell_word(text) == word, "{text:?}: {}", shell_word(text));
    }
    Ok(())
}
