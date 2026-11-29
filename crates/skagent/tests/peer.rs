//! Who is at the other end of a connection: which program, and what
//! started it.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use skagent::peer::{
    Client, FileId, OwnPrograms, PLUGIN_BINARY, Peer, Program, asked_by, completed_name, described,
    home_relative, parse_stat, requester, shared_connection, ssh_destination,
};
use skagent_popup::Caller;
use tokio::net::UnixStream;

#[test]
fn the_plugin_is_called_what_age_looks_for() {
    assert_eq!(PLUGIN_BINARY, "age-plugin-skagent");
}

#[test]
fn a_file_is_itself_under_any_path_and_no_other() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("program");
    let link = directory.path().join("link");
    let symlink = directory.path().join("symlink");
    let copy = directory.path().join("copy");
    std::fs::write(&file, "x")?;
    std::fs::hard_link(&file, &link)?;
    std::os::unix::fs::symlink(&file, &symlink)?;
    std::fs::copy(&file, &copy)?;
    let id = FileId::of(&file)?;
    ensure!(FileId::of(&link)? == id && FileId::of(&symlink)? == id);
    ensure!(FileId::of(&copy)? != id, "a copy is another file");
    ensure!(FileId::of(&directory.path().join("missing")).is_err());
    Ok(())
}

#[test]
fn a_peer_is_one_of_ours_only_by_its_executable() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let mut ids = Vec::new();
    for name in ["agent", "plugin", "other"] {
        let path = directory.path().join(name);
        std::fs::write(&path, name)?;
        ids.push(FileId::of(&path)?);
    }
    let [agent, plugin, other] = ids.as_slice() else {
        anyhow::bail!("three files");
    };
    let own = OwnPrograms::new(*agent, Some(*plugin));
    ensure!(own.has_plugin());
    ensure!(own.program(*agent) == Program::Agent);
    ensure!(own.program(*plugin) == Program::Plugin);
    ensure!(own.program(*other) == Program::Other);

    let without = OwnPrograms::new(*agent, None);
    ensure!(!without.has_plugin());
    ensure!(without.program(*plugin) == Program::Other);
    Ok(())
}

#[test]
fn the_agents_own_programs_are_found_next_to_it() -> Result<()> {
    let own = OwnPrograms::locate()?;
    ensure!(own.program(FileId::of(Path::new("/proc/self/exe"))?) == Program::Agent);
    ensure!(own.plugin_path().file_name() == Some(PLUGIN_BINARY.as_ref()));
    ensure!(own.plugin_path().parent() == std::env::current_exe()?.parent());
    Ok(())
}

#[tokio::test]
async fn the_peer_of_a_connection_is_looked_up_by_its_pid() -> Result<()> {
    let this = FileId::of(Path::new("/proc/self/exe"))?;
    let directory = tempfile::tempdir()?;
    let stranger = directory.path().join("stranger");
    std::fs::write(&stranger, "x")?;
    let stranger = FileId::of(&stranger)?;

    // Both ends of a socket pair are this process.
    let (ours, _theirs) = UnixStream::pair()?;
    let peer = Peer::inspect(&ours, &OwnPrograms::new(this, None))?;
    ensure!(peer.pid() == std::process::id());
    ensure!(peer.program() == Program::Agent);
    ensure!(
        Peer::inspect(&ours, &OwnPrograms::new(stranger, Some(this)))?.program() == Program::Plugin
    );
    ensure!(Peer::inspect(&ours, &OwnPrograms::new(stranger, None))?.program() == Program::Other);

    // What started what started this process has a name.
    let started_by = peer.started_by().context("no parents")?;
    ensure!(!started_by.is_empty());
    Ok(())
}

#[test]
fn a_process_is_named_and_placed_by_its_stat_line() {
    assert_eq!(
        parse_stat("4242 (age) S 4100 4242 4100 34816 4242 4194304 100 0"),
        Some(("age".to_owned(), 4100))
    );
    // The name is whatever the program calls itself: spaces and parentheses
    // included. It ends at the last one.
    assert_eq!(
        parse_stat("7 (a) b) (c) R 1 7 7 0"),
        Some(("a) b) (c".to_owned(), 1))
    );
    assert_eq!(parse_stat("7 () Z 3 7"), Some((String::new(), 3)));
    for malformed in [
        "",
        "7",
        "7 age S 1",
        "7 (age)",
        "7 (age) S",
        "7 (age) S x",
        "7 (age S 1",
    ] {
        assert_eq!(parse_stat(malformed), None, "{malformed:?}");
    }
}

#[test]
fn a_request_comes_from_what_started_age_unless_that_only_launches() {
    assert_eq!(requester("age", &["agenix", "zsh"]), "agenix");
    assert_eq!(
        requester("rage", &[".agenix-rekey-wrapped"]),
        ".agenix-rekey-wrapped"
    );
    for launcher in [
        "bash", "sh", "zsh", "fish", "nu", "su", "sudo", "env", "systemd",
    ] {
        // Not what is above the shell either: that is a terminal.
        assert_eq!(requester("age", &[launcher, "foot"]), "age", "{launcher}");
    }
    assert_eq!(requester("rage", &[]), "rage");
}

#[test]
fn a_wrapper_around_age_is_not_who_asks() {
    // What agenix-rekey 87e5d5f runs for `agenix edit` and `agenix rekey`,
    // as its processes were listed: rage, started by its ageWrapper,
    // started by the script of the command.
    assert_eq!(
        requester("rage", &["ageWrapper", "agenix-edit-view", "zsh"]),
        "agenix-edit-view"
    );
    assert_eq!(
        requester("rage", &["ageWrapper", "agenix-rekey", "agenix-rekey"]),
        "agenix-rekey"
    );
    // A wrapper that a shell started, or nothing known: the client.
    assert_eq!(requester("rage", &["ageWrapper", "bash", "foot"]), "rage");
    assert_eq!(requester("rage", &["ageWrapper"]), "rage");
}

#[test]
fn a_name_the_process_list_cut_is_completed_from_the_command_line() {
    // A script: the interpreter, then the script's path.
    let script =
        b"/nix/store/abc-bash/bin/bash\0/nix/store/def-check/bin/skagent-age-check\0--files\08\0";
    assert_eq!(
        completed_name("skagent-age-che", script),
        "skagent-age-check"
    );
    // A program of its own.
    assert_eq!(
        completed_name(
            "nixos-rebuild-n",
            b"/run/current-system/sw/bin/nixos-rebuild-ng\0switch\0"
        ),
        "nixos-rebuild-ng"
    );
    // Exactly 15 bytes, and nothing longer on the command line.
    assert_eq!(
        completed_name("fifteen-letters", b"fifteen-letters\0"),
        "fifteen-letters"
    );
    assert_eq!(completed_name("fifteen-letters", b""), "fifteen-letters");
    // A shorter name was never cut: an argument that starts like it is
    // something else.
    assert_eq!(completed_name("age", b"age\0agenix\0"), "age");
    assert_eq!(
        completed_name("sh", b"/bin/dash\0shutdown-everything\0"),
        "sh"
    );
    // Only the program and what it runs are looked at, not its arguments.
    assert_eq!(
        completed_name("fifteen-letters", b"sh\0-c\0x\0fifteen-letters-and-more\0"),
        "fifteen-letters"
    );
    // A name a process gave itself, which no file has.
    assert_eq!(
        completed_name("renamed-by-prct", b"/usr/bin/worker\0"),
        "renamed-by-prct"
    );
    assert_eq!(
        completed_name("fifteen-letters", &[0xff, 0xfe, 0]),
        "fifteen-letters"
    );
}

/// A command line as `/proc/<pid>/cmdline` has it.
fn command_line(arguments: &[&str]) -> Vec<u8> {
    arguments
        .iter()
        .flat_map(|argument| argument.bytes().chain([0]))
        .collect()
}

#[test]
fn where_ssh_connects_is_its_first_argument_that_isnt_an_option() {
    let destination = |arguments: &[&str]| ssh_destination(&command_line(arguments));
    assert_eq!(destination(&["ssh", "xyz"]).as_deref(), Some("xyz"));
    assert_eq!(
        destination(&["ssh", "-p", "2222", "-l", "root", "host", "uptime"]).as_deref(),
        Some("host")
    );
    assert_eq!(
        destination(&["ssh", "-p2222", "host"]).as_deref(),
        Some("host")
    );
    assert_eq!(
        destination(&["ssh", "-vvvA", "alice@host"]).as_deref(),
        Some("alice@host")
    );
    assert_eq!(
        destination(&["ssh", "-o", "ProxyJump=jump", "-J", "jump", "host"]).as_deref(),
        Some("host")
    );
    assert_eq!(
        destination(&["ssh", "-oBatchMode=yes", "host"]).as_deref(),
        Some("host")
    );
    // git runs ssh like this.
    assert_eq!(
        destination(&[
            "/usr/bin/ssh",
            "-T",
            "-o",
            "SendEnv=GIT_PROTOCOL",
            "git@github.com",
            "git-upload-pack 'a/b.git'"
        ])
        .as_deref(),
        Some("git@github.com")
    );
    assert_eq!(destination(&["ssh", "--", "-odd"]).as_deref(), Some("-odd"));
    assert_eq!(
        destination(&["ssh", "-W", "target:22", "jump"]).as_deref(),
        Some("jump")
    );
    assert_eq!(destination(&["ssh"]), None);
    assert_eq!(destination(&["ssh", "-p"]), None);
}

#[test]
fn a_connection_ssh_shares_is_told_by_its_title() {
    let title = |title: &[u8]| shared_connection(title);
    assert_eq!(
        title(b"ssh: /home/alice/.ssh/cm/alice@host:22 [mux]\0\0\0").as_deref(),
        Some("alice@host:22")
    );
    assert_eq!(
        title(b"ssh: /run/user/1000/ssh-8f2c [mux]   ").as_deref(),
        Some("ssh-8f2c")
    );
    assert_eq!(title(&command_line(&["ssh", "host"])), None);
    assert_eq!(title(b"ssh: something else"), None);
}

#[test]
fn who_asks_is_what_started_ssh_unless_that_was_a_shell() {
    // From a terminal: ssh itself.
    assert_eq!(asked_by(&["ssh", "zsh", "kitty"]), (0, None));
    assert_eq!(asked_by(&["ssh-keygen", "bash", "su"]), (0, None));
    // git, from a terminal or from an editor.
    assert_eq!(asked_by(&["ssh", "git", "zsh", "kitty"]), (1, None));
    assert_eq!(
        asked_by(&["ssh-keygen", "git", "code", "systemd"]),
        (1, Some(2))
    );
    // A shell between them hides git: only what is sure is said.
    assert_eq!(asked_by(&["ssh", "sh", "git"]), (0, None));
    // Wrappers are passed over.
    assert_eq!(asked_by(&["ssh", "ageWrapper", "agenix", "zsh"]), (2, None));
    // Nothing above it, or the service manager.
    assert_eq!(asked_by(&["ssh"]), (0, None));
    assert_eq!(asked_by(&["ssh", "systemd"]), (0, None));
}

#[test]
fn the_home_directory_is_shown_as_a_tilde() {
    let home = Some(Path::new("/home/alice"));
    assert_eq!(
        home_relative(Path::new("/home/alice/projects/x"), home),
        "~/projects/x"
    );
    assert_eq!(home_relative(Path::new("/home/alice"), home), "~");
    assert_eq!(
        home_relative(Path::new("/home/alicesmith"), home),
        "/home/alicesmith"
    );
    assert_eq!(home_relative(Path::new("/srv/repo"), home), "/srv/repo");
    assert_eq!(home_relative(Path::new("/srv/repo"), None), "/srv/repo");
}

#[test]
fn who_asks_is_said_in_words_for_prompts_and_the_log() {
    let git = Caller {
        program: "git".to_owned(),
        started_by: Some("code".to_owned()),
        destination: Some("git@github.com".to_owned()),
        ..Caller::default()
    };
    assert_eq!(described(&git), "git, started by code, for git@github.com");
    let signing = Caller {
        program: "ssh-keygen".to_owned(),
        directory: Some("~/docs".to_owned()),
        ..Caller::default()
    };
    assert_eq!(described(&signing), "ssh-keygen, in ~/docs");
    let shared = Caller {
        program: "ssh".to_owned(),
        shared: Some("alice@host:22".to_owned()),
        ..Caller::default()
    };
    assert_eq!(
        described(&shared),
        "a shared ssh connection (alice@host:22)"
    );
}

/// The process on the other end of a connection is this test, started by
/// whatever runs it: where it runs is read when data is signed, and nothing
/// of ssh's is made up for a program that isn't ssh.
#[tokio::test]
async fn a_client_is_read_from_the_process_list() -> Result<()> {
    let (one, _other) = UnixStream::pair()?;
    let client = Client::of(&one).context("no peer credentials")?;
    let caller = client.caller(true).context("this process is gone")?;
    ensure!(!caller.program.is_empty(), "{caller:?}");
    let directory = caller
        .directory
        .as_deref()
        .context("no working directory")?;
    ensure!(
        directory.starts_with('~') || directory.starts_with('/'),
        "{caller:?}"
    );
    ensure!(
        caller.destination.is_none() && caller.shared.is_none(),
        "{caller:?}"
    );
    let login = client.caller(false).context("this process is gone")?;
    ensure!(
        login.directory.is_none() && login.destination.is_none(),
        "{login:?}"
    );
    Ok(())
}
