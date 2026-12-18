//! Who is at the other end of a connection: which program, and what
//! started it.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use skagent::peer::{
    Client, FileId, Link, OwnPrograms, PLUGIN_BINARY, Peer, Program, age_input, asked, asked_by,
    completed_name, described, git_over_ssh, git_subcommand, home_relative, parse_stat, requester,
    sanitized, shared_connection, ssh_destination, ssh_invocation,
};
use skagent_popup::{Caller, CommandLine};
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
    for launcher in ["bash", "sh", "zsh", "fish", "nu", "su", "systemd"] {
        // Not what is above the shell either: that is a terminal.
        assert_eq!(requester("age", &[launcher, "foot"]), "age", "{launcher}");
    }
    // What runs a command for someone is passed over, to the shell.
    for wrapper in ["sudo", "env", "doas", "timeout", "nice"] {
        assert_eq!(
            requester("age", &[wrapper, "zsh", "foot"]),
            "age",
            "{wrapper}"
        );
        assert_eq!(
            requester("age", &[wrapper, "agenix", "zsh"]),
            "agenix",
            "{wrapper}"
        );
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
fn what_ssh_runs_on_the_host_is_the_rest_after_the_destination() {
    let invoked = |arguments: &[&str]| {
        let (destination, command) = ssh_invocation(&command_line(arguments));
        (destination, command)
    };
    let some = |text: &str| Some(text.to_owned());
    assert_eq!(invoked(&["ssh", "jump"]), (some("jump"), None));
    assert_eq!(
        invoked(&["ssh", "-A", "jump", "sudo", "nixos-rebuild", "switch"]),
        (some("jump"), some("sudo nixos-rebuild switch"))
    );
    // Options after the destination are ssh's, up to the command.
    assert_eq!(
        invoked(&["ssh", "host", "-p", "2222", "-t", "uptime", "-s"]),
        (some("host"), some("uptime -s"))
    );
    // A command in one argument, as git and scripts hand it over.
    assert_eq!(
        invoked(&["ssh", "host", "age -d -i ~/id.txt ~/secret.age"]),
        (some("host"), some("age -d -i ~/id.txt ~/secret.age"))
    );
    // After `--` nothing is an option.
    assert_eq!(
        invoked(&["ssh", "--", "host", "-v"]),
        (some("host"), some("-v"))
    );
    assert_eq!(invoked(&["ssh", "-p", "22"]), (None, None));
}

#[test]
fn what_age_decrypts_is_its_one_argument_that_isnt_an_option() {
    let input = |arguments: &[&str]| age_input(&command_line(arguments));
    // age, and agenix-rekey's call of rage.
    assert_eq!(
        input(&["age", "-d", "-i", "id.txt", "secret.age"]).as_deref(),
        Some("secret.age")
    );
    assert_eq!(
        input(&[
            "rage",
            "-d",
            "-i",
            "/run/agenix/master",
            "-o",
            "/tmp/out",
            "/home/alice/nixos-config/secrets/db.age"
        ])
        .as_deref(),
        Some("/home/alice/nixos-config/secrets/db.age")
    );
    // Values attached, several letters in one, age's long options after
    // one dash or two.
    assert_eq!(
        input(&["age", "--decrypt", "--identity=id.txt", "x.age"]).as_deref(),
        Some("x.age")
    );
    assert_eq!(
        input(&["rage", "-di", "id.txt", "x.age"]).as_deref(),
        Some("x.age")
    );
    assert_eq!(
        input(&["rage", "-did.txt", "x.age"]).as_deref(),
        Some("x.age")
    );
    assert_eq!(
        input(&["age", "-identity", "id.txt", "-d", "x.age"]).as_deref(),
        Some("x.age")
    );
    assert_eq!(
        input(&[
            "rage",
            "-d",
            "-j",
            "skagent",
            "--max-work-factor",
            "22",
            "x.age"
        ])
        .as_deref(),
        Some("x.age")
    );
    assert_eq!(
        input(&["age", "-d", "--", "-x.age"]).as_deref(),
        Some("-x.age")
    );
    // Standard input, said or not.
    assert_eq!(
        input(&["age", "-d", "-i", "id.txt", "-"]).as_deref(),
        Some("-")
    );
    assert_eq!(input(&["age", "-d", "-i", "id.txt"]), None);
    assert_eq!(input(&["age", "-d", "-i"]), None);
}

#[test]
fn gits_subcommand_comes_after_its_own_options() {
    let subcommand = |arguments: &[&str]| git_subcommand(&command_line(arguments));
    assert_eq!(
        subcommand(&["git", "commit", "-S", "-m", "x"]).as_deref(),
        Some("commit")
    );
    assert_eq!(
        subcommand(&[
            "/run/current-system/sw/bin/git",
            "-C",
            "repo",
            "-c",
            "user.signingkey=x",
            "--no-pager",
            "--git-dir=.git",
            "tag",
            "-s",
            "v1"
        ])
        .as_deref(),
        Some("tag")
    );
    assert_eq!(
        subcommand(&["git", "--work-tree", "/srv", "push", "--signed"]).as_deref(),
        Some("push")
    );
    assert_eq!(subcommand(&["git"]), None);
    assert_eq!(subcommand(&["git", "-C"]), None);
    assert_eq!(subcommand(&["git", "--version"]), None);
}

#[test]
fn git_over_ssh_says_what_it_does_and_where() {
    let service = |command: &str| git_over_ssh(command);
    assert_eq!(
        service("git-upload-pack 'oddlama/skagent.git'"),
        Some(("fetch", "oddlama/skagent.git".to_owned()))
    );
    assert_eq!(
        service("git-receive-pack '/srv/git/it'\\''s.git'"),
        Some(("push", "/srv/git/it's.git".to_owned()))
    );
    assert_eq!(
        service("git-upload-archive 'a'\\!'b'"),
        Some(("archive", "a!b".to_owned()))
    );
    // Without quotes, as other clients may send it.
    assert_eq!(
        service("git-receive-pack repo.git"),
        Some(("push", "repo.git".to_owned()))
    );
    assert_eq!(service("git-upload-pack ''"), None);
    assert_eq!(service("git-upload-pack"), None);
    assert_eq!(service("sudo git-receive-pack 'x'"), None);
    assert_eq!(service("uptime"), None);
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
    // `git pull` runs `git fetch`: the pull is what the user ran, started
    // by what started it.
    assert_eq!(asked_by(&["ssh", "git", "git", "zsh"]), (2, None));
    assert_eq!(asked_by(&["ssh", "git", "git", "lazygit"]), (2, Some(3)));
    // Wrappers are passed over, to what runs them.
    assert_eq!(asked_by(&["ssh", "timeout", "zsh"]), (0, None));
    assert_eq!(asked_by(&["ssh", "sudo", "sudo", "zsh"]), (0, None));
    assert_eq!(asked_by(&["ssh", "git", "timeout", "code"]), (1, Some(3)));
}

/// A chain of processes, each with its command line.
fn chain<'chain>(processes: &'chain [(&'chain str, Vec<u8>)]) -> Vec<Link<'chain>> {
    processes
        .iter()
        .map(|(name, command_line)| Link { name, command_line })
        .collect()
}

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn the_command_is_what_the_user_ran_with_its_wrappers_in_front() {
    // `git push origin main` from a shell: git's command line.
    let push = [
        (
            "ssh",
            command_line(&[
                "ssh",
                "-o",
                "SendEnv=GIT_PROTOCOL",
                "git@github.com",
                "git-receive-pack 'a.git'",
            ]),
        ),
        (
            "git",
            command_line(&["/run/current-system/sw/bin/git", "push", "origin", "main"]),
        ),
        ("zsh", command_line(&["-zsh"])),
    ];
    let who = asked(&chain(&push));
    assert_eq!((who.asking, who.started), (1, None));
    assert_eq!(
        who.command,
        Some(CommandLine {
            wrappers: Vec::new(),
            words: words("git push origin main"),
        })
    );
    // `skagent batch -- ansible-playbook site.yml`: the playbook asks, with
    // the batch in front of it, as typed.
    let batched = [
        ("ssh", command_line(&["ssh", "web1", "python3"])),
        (
            "ansible-playbook",
            command_line(&["ansible-playbook", "site.yml"]),
        ),
        (
            "skagent",
            command_line(&[
                "skagent",
                "batch",
                "--signatures",
                "50",
                "--",
                "ansible-playbook",
                "site.yml",
            ]),
        ),
        ("zsh", command_line(&["zsh"])),
    ];
    let who = asked(&chain(&batched));
    assert_eq!((who.asking, who.started), (1, None));
    assert_eq!(
        who.command,
        Some(CommandLine {
            wrappers: words("skagent batch --signatures 50 --"),
            words: words("ansible-playbook site.yml"),
        })
    );
    // `timeout 40 ssh build01 sudo nixos-rebuild switch`: ssh asks, with
    // `timeout 40` in front.
    let rebuild = [
        (
            "ssh",
            command_line(&["ssh", "build01", "sudo", "nixos-rebuild", "switch"]),
        ),
        (
            "timeout",
            command_line(&[
                "timeout",
                "40",
                "ssh",
                "build01",
                "sudo",
                "nixos-rebuild",
                "switch",
            ]),
        ),
        ("zsh", command_line(&["zsh"])),
    ];
    let who = asked(&chain(&rebuild));
    assert_eq!((who.asking, who.started), (0, None));
    assert_eq!(
        who.command,
        Some(CommandLine {
            wrappers: words("timeout 40"),
            words: words("ssh build01 sudo nixos-rebuild switch"),
        })
    );
    // sudo waits in a second sudo, said once; an outer wrapper in front of
    // the inner one.
    let sudo = [
        ("ssh", command_line(&["ssh", "host"])),
        ("sudo", command_line(&["sudo", "-E", "ssh", "host"])),
        ("sudo", command_line(&["sudo", "-E", "ssh", "host"])),
        (
            "timeout",
            command_line(&["timeout", "5m", "sudo", "-E", "ssh", "host"]),
        ),
        ("bash", command_line(&["bash"])),
    ];
    let who = asked(&chain(&sudo));
    assert_eq!(
        who.command.map(|command| command.wrappers),
        Some(words("timeout 5m sudo -E"))
    );
}

#[test]
fn a_script_shells_and_editors_are_seen_through() {
    // git runs ssh through `sh -c` for core.sshCommand: git still asks,
    // and nothing of the shell is shown.
    let through_shell = [
        ("ssh", command_line(&["ssh", "-i", "key", "git@github.com"])),
        (
            "sh",
            command_line(&[
                "/bin/sh",
                "-c",
                "ssh -i key \"$@\"",
                "ssh",
                "git@github.com",
            ]),
        ),
        ("git", command_line(&["git", "fetch", "origin"])),
        ("code", command_line(&["/usr/share/code/code"])),
    ];
    let who = asked(&chain(&through_shell));
    assert_eq!((who.asking, who.started), (2, Some(3)));
    assert_eq!(
        who.command,
        Some(CommandLine {
            wrappers: Vec::new(),
            words: words("git fetch origin"),
        })
    );
    // A script is named by its file, not by its interpreter.
    let script = [
        (
            "rage",
            command_line(&["rage", "-d", "-i", "id", "secrets/wifi.age"]),
        ),
        (
            "agenix",
            command_line(&[
                "/nix/store/x-bash/bin/bash",
                "/nix/store/y-agenix/bin/agenix",
                "-e",
                "secrets/wifi.age",
            ]),
        ),
        ("zsh", command_line(&["zsh"])),
    ];
    let who = asked(&chain(&script));
    assert_eq!(who.asking, 1);
    assert_eq!(
        who.command.map(|command| command.words),
        Some(words("agenix -e secrets/wifi.age"))
    );
    // An interactive shell is no wrapper: what is above it is the terminal.
    let interactive = [
        ("ssh", command_line(&["ssh", "host"])),
        ("bash", command_line(&["bash", "--login", "-i"])),
        ("foot", command_line(&["foot"])),
    ];
    assert_eq!(asked(&chain(&interactive)).asking, 0);
    // `nix develop -c` runs a command; `nix develop` alone is a program.
    let develop = [
        ("ssh", command_line(&["ssh", "host"])),
        (
            "nix",
            command_line(&["nix", "develop", "-c", "ssh", "host"]),
        ),
        ("zsh", command_line(&["zsh"])),
    ];
    assert_eq!(
        asked(&chain(&develop))
            .command
            .map(|command| command.wrappers),
        Some(words("nix develop -c"))
    );
}

#[test]
fn a_command_line_is_made_safe_and_bounded() {
    let long = CommandLine {
        wrappers: vec!["env\u{1b}[31m".to_owned()],
        words: (0..100).map(|number| number.to_string()).collect(),
    };
    let shown = sanitized(&long, None);
    assert!(!shown.wrappers.concat().contains('\u{1b}'), "{shown:?}");
    assert_eq!(shown.words.len(), 49);
    assert_eq!(shown.words.last().map(String::as_str), Some("…"));
    // The home directory as `~`, as the prompt has it; nothing else.
    let paths = CommandLine {
        wrappers: Vec::new(),
        words: [
            "rage",
            "-i",
            "/home/alice/.config/id",
            "/home/alice",
            "/home/alicesmith/x",
            "x/home/alice",
        ]
        .map(str::to_owned)
        .to_vec(),
    };
    assert_eq!(
        sanitized(&paths, Some(Path::new("/home/alice"))).words,
        [
            "rage",
            "-i",
            "~/.config/id",
            "~",
            "/home/alicesmith/x",
            "x/home/alice"
        ]
    );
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
    let push = Caller {
        program: "git".to_owned(),
        action: Some("push".to_owned()),
        repository: Some("oddlama/skagent.git".to_owned()),
        started_by: Some("lazygit".to_owned()),
        destination: Some("git@github.com".to_owned()),
        ..Caller::default()
    };
    assert_eq!(
        described(&push),
        "git push (oddlama/skagent.git), started by lazygit, for git@github.com"
    );
    let login = Caller {
        program: "ssh".to_owned(),
        destination: Some("jump".to_owned()),
        remote_command: Some("uptime".to_owned()),
        ..Caller::default()
    };
    assert_eq!(described(&login), "ssh, for jump, running uptime");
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
