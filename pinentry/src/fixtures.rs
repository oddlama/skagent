//! The design's screens with example data, for `--preview`: one of each
//! kind, with the values of design v7.1's reference screens.

use skagent_popup::{
    Caller, CommandLine, Failure, Host, Key, Mistake, Queued, Request, Requester, SecurityKey,
    State, Wait,
};

/// The screens, by name.
pub const NAMES: [&str; 31] = [
    "finding",
    "finding-unknown",
    "pin",
    "pin-details",
    "pin-host-key",
    "pin-via-hops",
    "pin-via-hops-details",
    "wrong-pin",
    "touch",
    "touch-again",
    "touch-unnamed-yubikey",
    "signed",
    "decrypt-touch",
    "batch-touch",
    "batch-started",
    "select",
    "select-load",
    "load-pin",
    "loaded",
    "pair",
    "wrong-key",
    "any-key",
    "no-key-known",
    "no-key-unknown",
    "no-key-ending",
    "replug",
    "locked",
    "new-pin",
    "timeout",
    "failed",
    "queue",
];

fn key(emoji: &str, label: &str) -> Key {
    Key {
        emoji: Some(emoji.to_owned()),
        label: label.to_owned(),
        fingerprint: "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ".to_owned(),
        kind: None,
    }
}

fn octopus() -> Key {
    key("🐙", "github-work")
}

/// A security key the user named and gave an emoji.
fn own(name: &str, emoji: &str, serial: u32) -> SecurityKey {
    SecurityKey {
        serial: Some(serial),
        own_name: true,
        emoji: Some(emoji.to_owned()),
        ..SecurityKey::named(name)
    }
}

fn desk() -> SecurityKey {
    own("Desk 5C NFC", "🦊", 41_183_222)
}

fn nano() -> SecurityKey {
    own("Keychain 5 Nano", "🐢", 12_345_678)
}

/// A YubiKey nobody named: its model over its serial.
fn unnamed() -> SecurityKey {
    SecurityKey {
        model: Some("YubiKey 5C NFC".to_owned()),
        serial: Some(41_183_222),
        ..SecurityKey::named("YubiKey 41 183 222")
    }
}

/// An age identity, as the agent names it.
fn identity() -> Key {
    Key {
        emoji: None,
        label: "age identity".to_owned(),
        fingerprint: "age1pq1x34nzs…fzv49zc0k".to_owned(),
        kind: None,
    }
}

fn rekey() -> Request {
    Request::Batch {
        command: "agenix rekey".to_owned(),
        seconds: 600,
        files: None,
        directory: Some("~/nixos-config".to_owned()),
    }
}

/// A command line of `words`, with nothing in front.
fn ran(words: &str) -> CommandLine {
    CommandLine {
        wrappers: Vec::new(),
        words: words.split_whitespace().map(str::to_owned).collect(),
    }
}

fn agenix() -> Request {
    Request::Decrypt {
        by: Requester::Program {
            name: Some("agenix".to_owned()),
            file: Some("~/nixos-config/secrets/wifi.age".to_owned()),
            directory: Some("~/nixos-config".to_owned()),
            command: Some(ran("agenix -e secrets/wifi.age")),
        },
    }
}

/// `git push origin main`, to GitHub.
fn github_from(host: Host) -> Request {
    Request::Login {
        user: "git".to_owned(),
        host,
        via: None,
        further: Vec::new(),
        by: Some(Caller {
            program: "git".to_owned(),
            action: Some("push".to_owned()),
            repository: Some("oddlama/skagent.git".to_owned()),
            destination: Some("git@github.com".to_owned()),
            command: Some(ran("git push origin main")),
            ..Caller::default()
        }),
    }
}

/// Forwarded on and on: to a jump host, from there to a bastion, from
/// there to one nobody here knows the key of, and on to the target.
fn hops() -> Request {
    let named = |name: &str| Host::Named {
        name: name.to_owned(),
        others: 0,
    };
    Request::Login {
        user: "root".to_owned(),
        host: named("build01.prod.example.com"),
        via: Some(named("jump.example.com")),
        further: vec![
            named("bastion.example.com"),
            Host::HostKey {
                fingerprint: "SHA256:Zx6RsvKWz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA".to_owned(),
            },
        ],
        by: Some(Caller {
            program: "ssh".to_owned(),
            command: Some(ran("ssh build01 uptime")),
            ..Caller::default()
        }),
    }
}

fn github() -> Request {
    github_from(Host::Named {
        name: "github.com".to_owned(),
        others: 0,
    })
}

/// `git commit`, signed.
fn commit() -> Request {
    Request::Sign {
        namespace: "git".to_owned(),
        by: Some(Caller {
            program: "git".to_owned(),
            action: Some("commit".to_owned()),
            directory: Some("~/projects/skagent".to_owned()),
            command: Some(ran("git commit")),
            ..Caller::default()
        }),
        from: None,
    }
}

/// A screen to preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixture {
    /// What the agent would send.
    pub state: State,
    /// The requests waiting behind it.
    pub waiting: Vec<Queued>,
    /// Whether Details is open.
    pub details: bool,
}

/// The screen `name`.
#[must_use]
pub fn fixture(name: &str) -> Option<Fixture> {
    if name == "queue" {
        let (state, waiting) = queue();
        return Some(Fixture {
            state,
            waiting,
            details: false,
        });
    }
    signing(name)
        .or_else(|| others(name))
        .or_else(|| waiting(name))
        .map(|state| Fixture {
            state,
            waiting: Vec::new(),
            details: name.ends_with("-details"),
        })
}

fn touch(key: Key, request: Request, security_key: SecurityKey, again: bool) -> State {
    State::Touch {
        key,
        request,
        security_key: Some(security_key),
        timeout_ms: 15_000,
        again,
        grant: None,
        warning: None,
    }
}

/// The screens of a signature.
fn signing(name: &str) -> Option<State> {
    Some(match name {
        "finding" | "finding-unknown" => State::Finding {
            key: octopus(),
            request: github(),
            security_key: (name == "finding").then(desk),
        },
        "pin" | "pin-details" | "wrong-pin" => State::Pin {
            key: octopus(),
            request: github(),
            security_key: Some(desk()),
            mistake: (name == "wrong-pin").then_some(Mistake { tries_left: 6 }),
            grant: None,
            warning: None,
        },
        "pin-host-key" => State::Pin {
            key: octopus(),
            request: github_from(Host::HostKey {
                fingerprint: "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU".to_owned(),
            }),
            security_key: Some(desk()),
            mistake: None,
            grant: None,
            warning: None,
        },
        "pin-via-hops" | "pin-via-hops-details" => State::Pin {
            key: key("🛰️", "deploy-prod"),
            request: hops(),
            security_key: Some(desk()),
            mistake: None,
            grant: None,
            warning: None,
        },
        "touch" | "touch-again" => touch(octopus(), github(), desk(), name == "touch-again"),
        "touch-unnamed-yubikey" => touch(octopus(), github(), unnamed(), false),
        "signed" => State::Signed {
            key: octopus(),
            request: commit(),
            security_key: Some(desk()),
            grant: None,
        },
        "select" => State::Select {
            key: Some(octopus()),
            devices: 3,
            timeout_ms: 30_000,
            security_keys: vec![Some(desk()), Some(nano()), None],
            request: Some(github()),
        },
        _ => return None,
    })
}

/// Decrypting, a batch, and loading keys.
fn others(name: &str) -> Option<State> {
    Some(match name {
        "decrypt-touch" => touch(identity(), agenix(), desk(), false),
        "batch-touch" => touch(identity(), rekey(), desk(), false),
        "batch-started" => State::Signed {
            key: identity(),
            request: rekey(),
            security_key: Some(desk()),
            grant: None,
        },
        "select-load" => State::Select {
            key: None,
            devices: 2,
            timeout_ms: 30_000,
            security_keys: vec![Some(desk()), Some(unnamed())],
            request: None,
        },
        "load-pin" => State::LoadPin {
            security_key: Some(desk()),
            mistake: None,
        },
        "loaded" => State::Loaded {
            security_key: Some(desk()),
            keys: vec![
                octopus(),
                key("🖋️", "github-sign"),
                key("🛰️", "deploy-prod"),
            ],
        },
        "pair" => State::Pair {
            security_key: Some(desk()),
            timeout_ms: 15_000,
        },
        _ => return None,
    })
}

/// Two minutes, the agent's wait for a security key, with `left` seconds
/// of it to go.
fn wait(left: u64) -> Wait {
    Wait {
        total_ms: 120_000,
        left_ms: left.saturating_mul(1000),
    }
}

/// The screens that wait for the user, and the dead ends.
fn waiting(name: &str) -> Option<State> {
    Some(match name {
        "wrong-key" => State::WrongKey {
            key: octopus(),
            security_key: Some(desk()),
            other: Some(nano()),
            request: Some(github()),
            wait: Some(wait(74)),
        },
        "any-key" => State::AnyKey {
            keys: vec![octopus(), octopus()],
            security_keys: vec![desk(), nano()],
            holders: vec![Some(desk()), Some(nano())],
            request: Some(commit()),
            wait: Some(wait(103)),
        },
        "no-key-known" | "no-key-unknown" | "no-key-ending" => State::NoKey {
            key: Some(octopus()),
            security_key: (name != "no-key-unknown").then(desk),
            request: Some(github()),
            wait: Some(wait(match name {
                "no-key-known" => 118,
                "no-key-unknown" => 83,
                _ => 7,
            })),
        },
        "replug" => State::Replug {
            key: Some(octopus()),
            security_key: Some(desk()),
            tries_left: Some(5),
            request: Some(github()),
        },
        "locked" => State::Locked {
            key: Some(octopus()),
            security_key: Some(desk()),
            request: Some(github()),
        },
        "new-pin" => State::NewPin {
            key: Some(octopus()),
            security_key: Some(desk()),
            request: Some(github()),
        },
        "timeout" => State::Timeout {
            key: Some(octopus()),
            security_key: Some(desk()),
            request: Some(github()),
        },
        "failed" => State::Failed {
            key: Some(octopus()),
            security_key: Some(desk()),
            reason: Failure::Unplugged,
            request: Some(github()),
            named: None,
            used_up: None,
        },
        _ => return None,
    })
}

/// A PIN prompt with two requests waiting.
fn queue() -> (State, Vec<Queued>) {
    let waiting = vec![
        Queued {
            key: Some(key("🖋️", "github-sign")),
        },
        Queued {
            key: Some(key("🛰️", "deploy-prod")),
        },
    ];
    let state = State::Pin {
        key: octopus(),
        request: github(),
        security_key: Some(desk()),
        mistake: None,
        grant: None,
        warning: None,
    };
    (state, waiting)
}
