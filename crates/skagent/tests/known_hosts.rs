//! Names for hosts from `known_hosts` files: what a line names, which name
//! a key gets, and what names nothing.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::fs;

use anyhow::{Context as _, Result, ensure};
use skagent::known_hosts::{KnownHosts, Name, default_files, fingerprint, host_of};
use ssh_agent_lib::ssh_key::{HashAlg, PublicKey};

/// A reader wedged on a home volume must not hold up the runtime at exit.
/// The test opens a real FIFO, never a user's host file.
#[tokio::test]
async fn a_delayed_read_is_bounded_and_never_used_for_later_requests() -> Result<()> {
    use rustix::fs::{CWD, FileType, Mode, mknodat};
    use skagent::known_hosts::HostFiles;
    use std::time::Duration;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("known_hosts");
    mknodat(CWD, &path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    let files = HostFiles::new(vec![path.clone()]);
    let (a, b) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(files.read(), files.read())
    })
    .await?;
    ensure!(a.is_empty() && b.is_empty());
    // Release the worker. A read finishing after its deadline cannot seed a cache.
    let old = dir.path().join("old");
    fs::rename(&path, &old)?;
    fs::write(&path, format!("new {OTHER}\n"))?;
    let writer = rustix::fs::open(
        &old,
        rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    rustix::io::write(&writer, format!("old {KEY}\n").as_bytes())?;
    drop(writer);
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let hosts = files.read().await;
            if !hosts.keys_for("new").is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await?;
    Ok(())
}

/// Two host keys from `ssh-keygen -t ed25519`, and what `ssh-keygen -lf`
/// prints for them.
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIdBPBw5mXLmK+KUY/EPhQN13fuzP3NssK9TWOt89DSb";
const KEY_FINGERPRINT: &str = "SHA256:r9Vt9Av2Zu2h7t5O/97vrTmQ3dhSjNT7J4IoepVYxw8";
const OTHER: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP3jBrdvsC+B3+DTF5IwD1VVWxIWY7yxINMC1p7to5qj";
const OTHER_FINGERPRINT: &str = "SHA256:htcWMOT1KbaeMCFAPSXegcN0fNJTsqplQnVmH7WlFB4";

/// `build01.example.com` with [`KEY`], as `ssh-keygen -H` hashed it.
const HASHED: &str = "|1|9xRkfW806IKishS7NWSgpHGjgE0=|i4TPGUEJZCa83VuM0lzS9s7GQq0=";

/// What the key is called in a file of `text`, and how many others are.
fn called(text: &str, asked: Option<&str>) -> Option<Name> {
    KnownHosts::parse(text).name(KEY_FINGERPRINT, asked)
}

/// The same, as a prompt says it.
fn name(text: &str, asked: Option<&str>) -> Option<String> {
    called(text, asked).map(|name| name.to_string())
}

#[test]
fn a_key_has_the_fingerprint_openssh_prints() -> Result<()> {
    for (line, expected) in [(KEY, KEY_FINGERPRINT), (OTHER, OTHER_FINGERPRINT)] {
        let key = PublicKey::from_openssh(line).context("parsing the key")?;
        // What a session binding's host key is shown as.
        ensure!(key.fingerprint(HashAlg::Sha256).to_string() == expected);
        ensure!(fingerprint(&key.to_bytes().context("encoding the key")?) == expected);
    }
    Ok(())
}

#[test]
fn a_host_is_called_what_its_line_says() {
    assert_eq!(
        name(&format!("github.com {KEY}"), None).as_deref(),
        Some("github.com")
    );
    // With a comment after the key, tabs between the fields, in any case.
    assert_eq!(
        name(&format!("# hosts\n\nGitHub.com\t{KEY} added 2026\n"), None).as_deref(),
        Some("github.com")
    );
    // Another key's line says nothing about this one.
    assert_eq!(name(&format!("github.com {OTHER}"), None), None);
    assert_eq!(name("", None), None);
    assert!(KnownHosts::parse("# nothing\n").is_empty());
}

#[test]
fn a_hosts_name_comes_before_its_address_and_has_its_port() {
    assert_eq!(
        name(
            &format!("192.0.2.7,2001:db8::7,build01.example.com {KEY}"),
            None
        )
        .as_deref(),
        Some("build01.example.com")
    );
    assert_eq!(
        name(&format!("192.0.2.7 {KEY}"), None).as_deref(),
        Some("192.0.2.7")
    );
    assert_eq!(
        name(&format!("[build01.example.com]:2222 {KEY}"), None).as_deref(),
        Some("build01.example.com:2222")
    );
    assert_eq!(
        name(
            &format!("[192.0.2.7]:2222,[build01.example.com]:2222 {KEY}"),
            None
        )
        .as_deref(),
        Some("build01.example.com:2222")
    );
}

#[test]
fn hosts_sharing_a_key_are_counted() {
    // Names on one line are one host's.
    assert_eq!(
        name(&format!("build01,build01.example.com {KEY}"), None).as_deref(),
        Some("build01")
    );
    // Lines are hosts: the session could be with any of them.
    let cluster = format!("web1 {KEY}\nweb2 {KEY}\nweb3 {KEY}\nweb1 {KEY}\nother {OTHER}\n");
    assert_eq!(
        called(&cluster, None),
        Some(Name {
            name: "web1".to_owned(),
            others: 2
        })
    );
    assert_eq!(name(&cluster, None).as_deref(), Some("web1 or 2 others"));
    assert_eq!(
        name(&format!("web1 {KEY}\nweb2 {KEY}\n"), None).as_deref(),
        Some("web1 or 1 other")
    );
    // The one ssh was told to connect to, if the key is known for it.
    assert_eq!(name(&cluster, Some("web3")).as_deref(), Some("web3"));
    assert_eq!(name(&cluster, Some("WEB3")).as_deref(), Some("web3"));
    // Told something else, the key is still what the files say, not that.
    assert_eq!(
        name(&cluster, Some("github.com")).as_deref(),
        Some("web1 or 2 others")
    );
    assert_eq!(name(&format!("web1 {OTHER}"), Some("web1")), None);
}

#[test]
fn patterns_name_only_what_was_asked_for() {
    let wildcard = format!("*.example.com,!bad.example.com {KEY}");
    // A pattern is no name.
    assert_eq!(name(&wildcard, None), None);
    assert_eq!(
        name(&wildcard, Some("build01.example.com")).as_deref(),
        Some("build01.example.com")
    );
    assert_eq!(name(&wildcard, Some("bad.example.com")), None);
    assert_eq!(name(&wildcard, Some("example.org")), None);
    // A name next to a pattern is one.
    assert_eq!(
        name(&format!("*.example.com,gateway {KEY}"), None).as_deref(),
        Some("gateway")
    );
    // Asked for without the port ssh was given elsewhere.
    assert_eq!(
        name(
            &format!("[build01.example.com]:2222 {KEY}"),
            Some("build01.example.com")
        )
        .as_deref(),
        Some("build01.example.com:2222")
    );
}

#[test]
fn a_hashed_name_is_found_only_by_asking_for_it() {
    let hashed = format!("{HASHED} {KEY}");
    assert_eq!(name(&hashed, None), None);
    assert_eq!(name(&hashed, Some("build02.example.com")), None);
    assert_eq!(
        name(&hashed, Some("build01.example.com")).as_deref(),
        Some("build01.example.com")
    );
    // ssh hashes names in lower case.
    assert_eq!(
        name(&hashed, Some("Build01.Example.com")).as_deref(),
        Some("build01.example.com")
    );
    // A hashed line next to one that can be read.
    let both = format!("{hashed}\nbuild01 {KEY}\n");
    assert_eq!(name(&both, None).as_deref(), Some("build01"));
    assert_eq!(
        name(&both, Some("build01.example.com")).as_deref(),
        Some("build01.example.com")
    );
    // The key is part of it.
    assert_eq!(
        KnownHosts::parse(&format!("{HASHED} {OTHER}"))
            .name(KEY_FINGERPRINT, Some("build01.example.com")),
        None
    );
}

#[test]
fn a_revoked_key_has_no_name() {
    let revoked = format!("github.com {KEY}\n@revoked * {KEY}\n");
    assert_eq!(name(&revoked, None), None);
    assert_eq!(name(&revoked, Some("github.com")), None);
    // Another key's revocation changes nothing.
    assert_eq!(
        name(&format!("github.com {KEY}\n@revoked * {OTHER}\n"), None).as_deref(),
        Some("github.com")
    );
}

#[test]
fn what_isnt_a_hosts_line_names_nothing() {
    for line in [
        // A certificate authority's key is no host's.
        format!("@cert-authority *.example.com {KEY}"),
        // A marker from a newer OpenSSH could mean anything.
        format!("@trusted github.com {KEY}"),
        // No key, a key that isn't base64, an empty one.
        "github.com ssh-ed25519".to_owned(),
        "github.com ssh-ed25519 not/base64!".to_owned(),
        "github.com".to_owned(),
        // A hashed name without its hash, or that isn't base64.
        format!("|1|9xRkfW806IKishS7NWSgpHGjgE0= {KEY}"),
        format!("|1|salt!|hash! {KEY}"),
        // Only what isn't a name.
        format!("!github.com {KEY}"),
        format!(", {KEY}"),
    ] {
        assert_eq!(name(&line, Some("github.com")), None, "{line}");
    }
    // And doesn't keep the next line from naming.
    assert_eq!(
        name(&format!("github.com ssh-ed25519\ngithub.com {KEY}\n"), None).as_deref(),
        Some("github.com")
    );
}

#[test]
fn the_host_asked_for_is_read_from_sshs_destination() {
    for (destination, host) in [
        ("github.com", Some("github.com")),
        ("git@GitHub.com", Some("github.com")),
        ("ssh://git@github.com", Some("github.com")),
        ("ssh://git@github.com:2222", Some("github.com")),
        ("ssh://github.com:22/", Some("github.com")),
        ("ssh://alice@[2001:db8::7]:22", Some("2001:db8::7")),
        // An address has colons of its own.
        ("alice@2001:db8::7", Some("2001:db8::7")),
        ("ssh://2001:db8::7", Some("2001:db8::7")),
        // Whatever is before the last `@` is the user.
        ("me@work@jump", Some("jump")),
        ("git@", None),
        ("", None),
    ] {
        assert_eq!(host_of(destination).as_deref(), host, "{destination}");
    }
}

#[test]
fn files_are_read_in_order_and_missing_ones_skipped() -> Result<()> {
    let dir = tempfile::tempdir().context("creating a temp dir")?;
    let user = dir.path().join("known_hosts");
    let system = dir.path().join("ssh_known_hosts");
    fs::write(&user, format!("mine {KEY}\n")).context("writing the user's file")?;
    // A comment in another encoding doesn't hide the line after it.
    let mut text = b"# caf\xe9\n".to_vec();
    text.extend_from_slice(format!("everyones {KEY}\nother {OTHER}\n").as_bytes());
    fs::write(&system, text).context("writing the system's file")?;
    let hosts = KnownHosts::read(&[dir.path().join("none"), user.clone(), system.clone()]);
    ensure!(
        hosts.name(KEY_FINGERPRINT, None)
            == Some(Name {
                name: "mine".to_owned(),
                others: 1
            })
    );
    ensure!(
        hosts.name(OTHER_FINGERPRINT, None)
            == Some(Name {
                name: "other".to_owned(),
                others: 0
            })
    );
    ensure!(
        KnownHosts::read(&[system, user])
            .name(KEY_FINGERPRINT, None)
            .map(|name| name.name)
            == Some("everyones".to_owned())
    );

    // A file no `known_hosts` is the size of isn't read.
    let huge = dir.path().join("huge");
    let mut text = format!("mine {KEY}\n").into_bytes();
    text.resize(8 * 1024 * 1024 + 1, b'\n');
    fs::write(&huge, text).context("writing a large file")?;
    ensure!(KnownHosts::read(&[huge]).is_empty());
    // Neither is a directory: nothing is named, nothing fails.
    ensure!(KnownHosts::read(&[dir.path().to_owned()]).is_empty());
    Ok(())
}

#[test]
fn the_default_files_are_opensshs() {
    let files = default_files(Some(std::path::Path::new("/home/alice")));
    let files: Vec<&str> = files.iter().filter_map(|file| file.to_str()).collect();
    assert_eq!(
        files,
        [
            "/home/alice/.ssh/known_hosts",
            "/home/alice/.ssh/known_hosts2",
            "/etc/ssh/ssh_known_hosts",
            "/etc/ssh/ssh_known_hosts2"
        ]
    );
    assert_eq!(default_files(None).len(), 2);
}

/// A host's keys, as `ssh-add -h` looks them up for a destination: by
/// pattern and by hashed name, each key once and in order, never a key a
/// line revokes or a certificate authority's.
#[test]
fn a_hosts_keys_are_looked_up_like_ssh_add_h() -> Result<()> {
    let keys = |text: &str, host: &str| -> Vec<String> {
        KnownHosts::parse(text)
            .keys_for(host)
            .iter()
            .map(|key| fingerprint(key))
            .collect()
    };
    let text = format!(
        "build01.example.com,10.0.0.1 {KEY}\n\
         *.example.com,!build02.example.com {OTHER}\n\
         {HASHED} {KEY}\n"
    );
    let both = [KEY_FINGERPRINT, OTHER_FINGERPRINT];
    ensure!(keys(&text, "build01.example.com") == both);
    ensure!(keys(&text, "Build01.Example.COM") == both);
    ensure!(keys(&text, "10.0.0.1") == [KEY_FINGERPRINT]);
    ensure!(keys(&text, "build03.example.com") == [OTHER_FINGERPRINT]);
    ensure!(keys(&text, "build02.example.com").is_empty(), "negated");
    ensure!(keys(&text, "example.com").is_empty());
    // By its hashed name alone.
    ensure!(keys(&format!("{HASHED} {KEY}\n"), "build01.example.com") == [KEY_FINGERPRINT]);
    // A key revoked by any line is no host's.
    ensure!(
        keys(
            &format!("{text}@revoked * {OTHER}\n"),
            "build01.example.com"
        ) == [KEY_FINGERPRINT]
    );
    ensure!(
        keys(
            &format!("@revoked other.example.com {KEY}\n{text}"),
            "10.0.0.1"
        )
        .is_empty()
    );
    // A certificate authority's key is no host's.
    ensure!(
        keys(
            &format!("@cert-authority *.example.com {KEY}\n"),
            "build01.example.com"
        )
        .is_empty()
    );
    Ok(())
}
