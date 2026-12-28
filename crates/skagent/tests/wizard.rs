//! `skagent new`: what it reads from the agent's listing, and the command
//! it names that does the same without questions.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Result, bail, ensure};
use clap::Parser as _;
use skagent::cli::{Cli, Command, SshCommand};
use skagent::derived::control::NewKey;
use skagent::derived::descriptor::{Mode, Policy};
use skagent::listing::{AgeIdentity, DerivedKey, Keys, Listing, SecurityKey};
use skagent::wizard::{
    age_command, enrollment, first_ssh_key, knows_age_identity, shell_word, ssh_command,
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
    ensure!(Cli::try_parse_from(["skagent", "ssh", "new", "--host"]).is_err());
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

/// A saved line recovers a portable key elsewhere, never a per-host one.
#[test]
fn recovery_advice_names_the_inputs_and_the_instance() -> Result<()> {
    for mode in Mode::ALL {
        let advice = enrollment(mode, Some("work"));
        ensure!(advice.contains("complete public key line as key.pub"));
        ensure!(advice.contains("skagent: comment holds a random ID"));
        ensure!(advice.contains(r#"skagent --instance work ssh recover "$(cat key.pub)""#));
        ensure!(advice.contains("skagent --instance work ssh export backup.json"));
        ensure!(advice.contains("recover elsewhere") == (mode == Mode::Portable));
        ensure!(advice.contains("this TPM") == mode.per_host());
        ensure!(advice.contains("same Secure Boot state") == (mode == Mode::Host));
    }
    Ok(())
}

/// The command named at the end makes the same key through the same
/// socket: it is skagent's own command line, read back, also for a
/// comment that starts like an option.
#[test]
fn the_command_without_questions_makes_the_same_key() -> Result<()> {
    let socket = "elsewhere";
    let keys = [
        NewKey::portable(KeyType::Ed25519, Policy::Touch, None),
        NewKey::portable(KeyType::MlDsa87P384, Policy::Unlocked, Some("build")),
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
                comment,
                key_type: skagent::cli::SshType::Derived(key_type),
                application: None,
                policy,
                host_secure_boot,
                host_any_boot,
                create_credential,
            } = args.command
            else {
                bail!("{command} isn't skagent ssh new");
            };
            ensure!(
                cli.instance.name() == named.unwrap_or("default"),
                "{command}"
            );
            ensure!(
                NewKey {
                    mode: match (host_secure_boot, host_any_boot) {
                        (true, false) => Mode::Host,
                        (false, true) => Mode::HostAnyBoot,
                        (false, false) => Mode::Portable,
                        (true, true) => bail!("{command}: both"),
                    },
                    key_type,
                    policy: policy.unwrap_or(Policy::Touch),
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
        ) == "skagent ssh new --type ed25519"
    );
    ensure!(
        ssh_command(
            &NewKey::portable(KeyType::Ed25519, Policy::Touch, Some("work laptop")),
            None
        ) == "skagent ssh new --type ed25519 --comment='work laptop'"
    );
    ensure!(age_command(false, None) == "skagent age new");
    ensure!(age_command(true, Some(socket)) == "skagent age new --instance elsewhere --another");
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
