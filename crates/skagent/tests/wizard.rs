//! `skagent new`: what it reads from the agent's listing, and the command
//! it names that does the same without questions.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::path::Path;

use anyhow::{Result, bail, ensure};
use clap::Parser as _;
use skagent::cli::{Cli, Command, SshCommand};
use skagent::derived::control::NewKey;
use skagent::derived::descriptor::{Mode, Policy};
use skagent::listing::{AgeIdentity, DerivedKey, Keys, Listing, SecurityKey};
use skagent::wizard::{
    age_command, first_ssh_key, knows_age_identity, named_socket, shell_word, ssh_command,
};
use skagent_core::seed::KeyType;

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

/// No ambiguous host flag or implicit choice between the two policies.
#[test]
fn per_host_choices_are_named_and_exclusive() -> Result<()> {
    for option in ["--host-secure-boot", "--host-any-boot"] {
        Cli::try_parse_from(["skagent", "ssh", "new", option])?;
    }
    let Some(retired) = Cli::try_parse_from(["skagent", "ssh", "new", "--host"]).err() else {
        bail!("accepted an ambiguous host flag");
    };
    ensure!(
        retired.to_string().contains("--host-secure-boot"),
        "{retired}"
    );
    ensure!(
        !retired.to_string().contains("--host-any-boot"),
        "{retired}"
    );
    ensure!(
        Cli::try_parse_from([
            "skagent",
            "ssh",
            "new",
            "--host-secure-boot",
            "--host-any-boot"
        ])
        .is_err()
    );
    Ok(())
}

/// The command named at the end makes the same key through the same
/// socket: it is skagent's own command line, read back, also for a
/// comment that starts like an option.
#[test]
fn the_command_without_questions_makes_the_same_key() -> Result<()> {
    let socket = Path::new("/run/user/1000/elsewhere-age.sock");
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
        NewKey {
            mode: Mode::HostAnyBoot,
            ..NewKey::portable(KeyType::Ed25519, Policy::Touch, Some("lab"))
        },
        NewKey::portable(KeyType::Ed25519, Policy::Touch, Some("--help")),
        NewKey::portable(KeyType::Ed25519, Policy::Touch, Some("-prod")),
    ];
    for key in keys {
        for named in [None, Some(socket)] {
            let command = ssh_command(&key, named);
            let cli = Cli::try_parse_from(command.split(' '))
                .map_err(|error| anyhow::anyhow!("{command}: {error}"))?;
            let Command::Ssh(args) = cli.command else {
                bail!("{command} isn't skagent ssh");
            };
            let SshCommand::New {
                socket: given,
                comment,
                key_type,
                policy,
                host_secure_boot,
                host_any_boot,
                create_credential,
            } = args.command
            else {
                bail!("{command} isn't skagent ssh new");
            };
            ensure!(given.age_socket.as_deref() == named, "{command}");
            ensure!(
                NewKey {
                    mode: match (host_secure_boot, host_any_boot) {
                        (true, false) => Mode::Host,
                        (false, true) => Mode::HostAnyBoot,
                        (false, false) => Mode::Portable,
                        (true, true) => bail!("{command}: both"),
                    },
                    key_type,
                    policy,
                    comment,
                    create_credential,
                    permit: None,
                } == key,
                "{command}"
            );
        }
    }
    ensure!(
        ssh_command(
            &NewKey::portable(KeyType::Ed25519, Policy::Touch, None),
            None
        ) == "skagent ssh new"
    );
    ensure!(
        ssh_command(
            &NewKey::portable(KeyType::Ed25519, Policy::Touch, Some("work laptop")),
            None
        ) == "skagent ssh new --comment='work laptop'"
    );
    ensure!(age_command(false, None) == "skagent age new");
    ensure!(
        age_command(true, Some(socket))
            == "skagent age new --age-socket /run/user/1000/elsewhere-age.sock --another"
    );
    let Command::Age(age) =
        Cli::try_parse_from(age_command(true, Some(socket)).split(' '))?.command
    else {
        bail!("not skagent age");
    };
    ensure!(matches!(
        age.command,
        skagent::cli::AgeCommand::New { another: true, .. }
    ));
    Ok(())
}

/// The socket is named where the environment doesn't name it already.
#[test]
fn a_socket_is_named_where_the_environment_doesnt() -> Result<()> {
    let socket = Path::new("/run/user/1000/skagent-age.sock");
    ensure!(named_socket(socket, None) == Some(socket));
    ensure!(named_socket(socket, Some(socket.as_os_str())).is_none());
    ensure!(named_socket(socket, Some(std::ffi::OsStr::new("/elsewhere.sock"))) == Some(socket));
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
