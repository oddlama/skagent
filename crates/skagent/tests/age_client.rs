//! What the command line prints for an identity, and how the sockets
//! systemd passes are told apart.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::os::unix::net::UnixListener;

use anyhow::{Context as _, Result, ensure};
use skagent::client::{any_of_identity_file, identity_file};
use skagent::serve::Activated;
use skagent_age::{Identity, Seed};
use skagent_fds::Passed;

#[test]
fn an_identity_file_names_its_recipient_twice() -> Result<()> {
    let recipient = Seed::from_bytes(&[1; 32])?.recipient()?;
    let file = identity_file(&recipient)?;
    let lines: Vec<&str> = file.lines().collect();
    let [comment, in_words, identity] = lines.as_slice() else {
        anyhow::bail!("{} lines", lines.len());
    };
    ensure!(file.ends_with('\n'));
    // For people, and for tools that read the recipient from a comment.
    ensure!(
        comment.starts_with("# ") && comment.contains("no secret"),
        "{comment}"
    );
    ensure!(*in_words == format!("# Recipient: {recipient}"));
    // For age: the identity, which carries the recipient itself.
    ensure!(identity.parse::<Identity>()? == Identity::Named(recipient));
    Ok(())
}

/// An identity file for several keys names them in a comment each, in the
/// order they are tried, and in full or by hash on the identity's line.
#[test]
fn an_identity_file_for_several_keys_names_each() -> Result<()> {
    let first = Seed::from_bytes(&[1; 32])?.recipient()?;
    let second = Seed::from_bytes(&[2; 32])?.recipient()?;
    let both = [first.clone(), second.clone()];
    for short in [false, true] {
        let file = any_of_identity_file(&both, short)?;
        let lines: Vec<&str> = file.lines().collect();
        let named: Vec<&str> = lines
            .iter()
            .filter_map(|line| line.strip_prefix("# Recipient: "))
            .collect();
        ensure!(
            named == [first.to_string(), second.to_string()],
            "{named:?}"
        );
        let identity = lines.last().context("no identity")?.parse::<Identity>()?;
        ensure!(identity.position(&first) == Some(0) && identity.position(&second) == Some(1));
        ensure!(identity.recipients().is_ok() != short, "short: {short}");
        ensure!(file.contains("age -r") == short, "{file}");
        ensure!(lines.iter().filter(|line| !line.starts_with('#')).count() == 1);
    }
    let short = any_of_identity_file(&both, true)?;
    ensure!(short.lines().last().is_some_and(|line| line.len() < 100));
    ensure!(any_of_identity_file(&[], false).is_err());
    Ok(())
}

#[test]
fn exports_fit_the_stock_reader_and_the_plugin() -> Result<()> {
    let one = Seed::from_bytes(&[1; 32])?.recipient()?;
    for count in [1, 33, 34, 68, 256] {
        let keys = vec![one.clone(); count];
        for short in [false, true] {
            let file = any_of_identity_file(&keys, short);
            if !short && count > 33 {
                ensure!(file.is_err(), "exported {count} full entries");
                continue;
            }
            let file = file?;
            let line = file.lines().last().context("missing identity")?;
            ensure!(format!("-> add-identity {line}\n").len() <= 65536);
            let read = line.parse::<Identity>()?;
            if count == 1 && !short {
                ensure!(read == Identity::Named(one.clone()));
            } else {
                ensure!(matches!(read, Identity::AnyOf(entries) if entries.len() == count));
            }
        }
    }
    Ok(())
}

fn passed(directory: &tempfile::TempDir, file: &str, name: Option<&str>) -> Result<Passed> {
    Ok(Passed {
        name: name.map(str::to_owned),
        listener: UnixListener::bind(directory.path().join(file))?,
    })
}

#[test]
fn activation_needs_a_matched_pair_in_either_order() -> Result<()> {
    for (first, second) in [("control", "ssh"), ("ssh", "control")] {
        let dir = tempfile::tempdir()?;
        let sockets = Activated::from_passed(vec![
            passed(&dir, first, Some(first))?,
            passed(&dir, second, Some(second))?,
        ])?;
        for (name, listener) in [("ssh", sockets.ssh), ("control", sockets.control)] {
            ensure!(
                listener.context("listener")?.local_addr()?.as_pathname()
                    == Some(dir.path().join(name).as_path())
            );
        }
    }
    for name in [None, Some("age"), Some("ssh"), Some("control")] {
        let dir = tempfile::tempdir()?;
        ensure!(Activated::from_passed(vec![passed(&dir, "first", name)?]).is_err());
        ensure!(
            Activated::from_passed(vec![
                passed(&dir, "left", name)?,
                passed(&dir, "right", name)?
            ])
            .is_err()
        );
    }
    Ok(())
}
