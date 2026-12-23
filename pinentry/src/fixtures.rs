//! The design's screens with example data, for `--preview`: one of each
//! kind, with the values of design v7.2's reference screens.

use jiff::Zoned;
use jiff::civil::date;
use jiff::tz::TimeZone;
use skagent_popup::{
    Batched, Caller, CommandLine, Counted, Failure, Grant, Granted, Host, Key, KeyKind, Mistake,
    Queued, ReplugStep, Request, Requester, Scope, SecurityKey, State, TouchPolicy, UsedUp, Wait,
    Warning,
};

/// When a preview's state arrives: grants end at the design's 23:04.
#[must_use]
pub fn preview_time() -> Zoned {
    date(2026, 12, 18)
        .at(22, 4, 0, 0)
        .to_zoned(TimeZone::UTC)
        .unwrap_or_else(|_| Zoned::now())
}

/// The screens, by name.
pub const NAMES: [&str; 76] = [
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
    "replug-unplug",
    "replug-plug-in",
    "pin-after-replug",
    "failed-not-replugged",
    "pin-grant-logins-details",
    "locked",
    "new-pin",
    "timeout",
    "failed",
    "pin-grant-logins",
    "pin-grant-signatures",
    "pin-grant-forwarded",
    "touch-grant-logins",
    "touch-grant-signatures",
    "touch-grant-forwarded",
    "signed-grant-logins",
    "signed-grant-signatures",
    "signed-grant-forwarded",
    "pin-unlock",
    "touch-unlock",
    "ssh-unlock",
    "ssh-unlock-detached",
    "signed-unlock",
    "pin-batch-sign",
    "touch-batch-sign",
    "signed-batch-sign",
    "pin-remote-unlocked",
    "touch-remote-unlocked",
    "batch-pin",
    "batch-touch",
    "batch-long-command",
    "batch-started",
    "failed-no-credential",
    "failed-other-key",
    "failed-answer-changed",
    "failed-tpm-other-key",
    "failed-batch-used-up",
    "failed-tpm-unavailable",
    "failed-boot-state-changed",
    "new-pin-other-make",
    "locked-other-make",
    "pair-unnamed",
    "create-ssh-pin",
    "create-ssh-touch",
    "created-ssh",
    "finish-identity-touch",
    "finished-identity",
    "key-post-quantum",
    "key-this-machine",
    "key-both-long",
    "key-details",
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
        .or_else(|| granting(name))
        .or_else(|| making(name))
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
        "pin" | "pin-details" | "wrong-pin" | "pin-after-replug" => State::Pin {
            key: octopus(),
            request: github(),
            security_key: Some(desk()),
            mistake: match name {
                "wrong-pin" => Some(Mistake::wrong(6)),
                "pin-after-replug" => Some(Mistake {
                    tries_left: 5,
                    replugged: true,
                }),
                _ => None,
            },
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
            derived_keys: 0,
            age_identities: 0,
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
        "replug" | "replug-unplug" | "replug-plug-in" => State::Replug {
            key: Some(octopus()),
            security_key: Some(desk()),
            tries_left: Some(5),
            request: Some(github()),
            step: if name == "replug-plug-in" {
                ReplugStep::PlugIn
            } else {
                ReplugStep::Unplug
            },
            // One wait across both steps.
            wait: match name {
                "replug-unplug" => Some(wait(112)),
                "replug-plug-in" => Some(wait(91)),
                _ => None,
            },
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

/// A command line of these words, one of which may hold a space.
fn words(words: &[&str]) -> CommandLine {
    CommandLine {
        wrappers: Vec::new(),
        words: words.iter().map(|word| (*word).to_owned()).collect(),
    }
}

/// The work laptop's key: derived from the security key.
fn laptop() -> Key {
    Key {
        kind: Some(KeyKind {
            algorithm: "ssh-ed25519".to_owned(),
            post_quantum: false,
            this_machine: false,
            any_boot: false,
            touch: Some(TouchPolicy::Unlocked),
        }),
        ..key("💼", "work laptop")
    }
}

/// A key of `kind`, with a label that long when `long`.
fn of_kind(post_quantum: bool, this_machine: bool, long: bool) -> Key {
    Key {
        kind: Some(KeyKind {
            algorithm: if post_quantum {
                "ssh-mldsa44-ed25519"
            } else {
                "ssh-ed25519"
            }
            .to_owned(),
            post_quantum,
            this_machine,
            any_boot: false,
            touch: Some(TouchPolicy::Unlocked),
        }),
        ..key(
            "💼",
            if long {
                "infrastructure-deploy-production-eu-west-1"
            } else {
                "work laptop"
            },
        )
    }
}

/// An hour, as a grant's PIN has left.
const HOUR_MS: u64 = 3_600_000;

fn grant(what: Granted, lasts_ms: u64) -> Grant {
    Grant { what, lasts_ms }
}

fn scope(signatures: bool, forwarded: bool) -> Scope {
    Scope {
        logins: true,
        signatures,
        forwarded,
    }
}

/// No touch for logins (`logins`), and signatures, and forwarded requests.
fn no_touch(name: &str) -> Grant {
    let scope = match name.rsplit('-').next() {
        Some("logins") => scope(false, false),
        Some("signatures") => scope(true, false),
        _ => scope(true, true),
    };
    grant(Granted::NoTouch { scope }, HOUR_MS)
}

fn unlock(detached: bool) -> Grant {
    grant(
        Granted::Unlock {
            scope: scope(false, false),
            detached,
        },
        HOUR_MS,
    )
}

fn sign_batch(at_most: Option<u64>) -> Grant {
    grant(
        Granted::Batch {
            of: Batched::Signatures {
                scope: scope(false, false),
            },
            at_most,
            command: ran("ansible-playbook site.yml"),
        },
        600_000,
    )
}

fn file_batch(at_most: Option<u64>, minutes: u64, command: &str) -> Grant {
    grant(
        Granted::Batch {
            of: Batched::Files,
            at_most,
            command: ran(command),
        },
        minutes.saturating_mul(60_000),
    )
}

/// A command `skagent batch` runs.
fn batched(words: &str) -> CommandLine {
    CommandLine {
        wrappers: vec!["skagent".to_owned(), "batch".to_owned(), "--".to_owned()],
        ..ran(words)
    }
}

/// A login the batch's command asks for.
fn deploy() -> Request {
    Request::Login {
        user: "deploy".to_owned(),
        host: Host::Named {
            name: "web1.example.com".to_owned(),
            others: 0,
        },
        via: None,
        further: Vec::new(),
        by: Some(Caller {
            program: "ansible-playbook".to_owned(),
            command: Some(batched("ansible-playbook site.yml")),
            ..Caller::default()
        }),
    }
}

/// The first file a batch decrypts.
fn decrypting(file: &str, words: &str) -> Request {
    Request::Decrypt {
        by: Requester::Program {
            name: Some("agenix".to_owned()),
            file: Some(format!("~/nixos-config/secrets/{file}")),
            directory: None,
            command: Some(batched(words)),
        },
    }
}

/// A login through a forwarded agent, from a remote host.
fn remote() -> Request {
    Request::Login {
        user: "git".to_owned(),
        host: Host::Named {
            name: "github.com".to_owned(),
            others: 0,
        },
        via: Some(Host::Named {
            name: "build01.prod.example.com".to_owned(),
            others: 0,
        }),
        further: Vec::new(),
        by: None,
    }
}

fn pin_with(key: Key, request: Request, grant: Option<Grant>, warning: Option<Warning>) -> State {
    State::Pin {
        key,
        request,
        security_key: Some(desk()),
        mistake: None,
        grant,
        warning,
    }
}

fn touch_with(key: Key, request: Request, grant: Option<Grant>, warning: Option<Warning>) -> State {
    State::Touch {
        key,
        request,
        security_key: Some(desk()),
        timeout_ms: 15_000,
        again: false,
        grant,
        warning,
    }
}

fn signed_with(key: Key, request: Request, grant: Option<Grant>) -> State {
    State::Signed {
        key,
        request,
        security_key: Some(desk()),
        grant,
    }
}

fn unlocking() -> Request {
    Request::Unlock {
        command: Some(words(&["skagent", "ssh", "unlock", "work laptop"])),
    }
}

/// What agreeing also grants: design v7.2's cards.
fn granting(name: &str) -> Option<State> {
    Some(match name {
        "pin-grant-logins" | "pin-grant-signatures" | "pin-grant-forwarded" => {
            pin_with(octopus(), github(), Some(no_touch(name)), None)
        }
        // Details with what the grant covers.
        "pin-grant-logins-details" => pin_with(
            octopus(),
            github(),
            Some(no_touch("pin-grant-logins")),
            None,
        ),
        "touch-grant-logins" | "touch-grant-signatures" | "touch-grant-forwarded" => {
            touch_with(octopus(), github(), Some(no_touch(name)), None)
        }
        "signed-grant-logins" | "signed-grant-signatures" | "signed-grant-forwarded" => {
            signed_with(octopus(), github(), Some(no_touch(name)))
        }
        "pin-unlock" => pin_with(laptop(), github(), Some(unlock(false)), None),
        "touch-unlock" => touch_with(laptop(), github(), Some(unlock(false)), None),
        "ssh-unlock" => touch_with(laptop(), unlocking(), Some(unlock(false)), None),
        "ssh-unlock-detached" => touch_with(laptop(), unlocking(), Some(unlock(true)), None),
        "signed-unlock" => signed_with(laptop(), unlocking(), Some(unlock(false))),
        "pin-batch-sign" => pin_with(
            key("🛰️", "deploy-prod"),
            deploy(),
            Some(sign_batch(Some(50))),
            None,
        ),
        "touch-batch-sign" => touch_with(
            key("🛰️", "deploy-prod"),
            deploy(),
            Some(sign_batch(None)),
            None,
        ),
        "signed-batch-sign" => signed_with(
            key("🛰️", "deploy-prod"),
            deploy(),
            Some(sign_batch(Some(50))),
        ),
        "pin-remote-unlocked" => {
            pin_with(laptop(), remote(), None, Some(Warning::RemoteUsesUnlocked))
        }
        "touch-remote-unlocked" => {
            touch_with(laptop(), remote(), None, Some(Warning::RemoteUsesUnlocked))
        }
        "batch-pin" => pin_with(
            identity(),
            decrypting("wifi.age", "agenix rekey"),
            Some(file_batch(None, 10, "agenix rekey")),
            None,
        ),
        "batch-touch" => touch_with(
            identity(),
            decrypting("wifi.age", "agenix rekey"),
            Some(file_batch(Some(30), 10, "agenix rekey")),
            None,
        ),
        "batch-long-command" => touch_with(
            identity(),
            decrypting(
                "db-password.age",
                "nix run .#agenix-rekey.x86_64-linux.rekey",
            ),
            Some(file_batch(
                Some(300),
                120,
                "nix run .#agenix-rekey.x86_64-linux.rekey",
            )),
            None,
        ),
        "batch-started" => signed_with(
            identity(),
            decrypting("wifi.age", "agenix rekey"),
            Some(file_batch(Some(30), 10, "agenix rekey")),
        ),
        _ => return None,
    })
}

fn failing(key: Option<Key>, request: Request, reason: Failure) -> State {
    State::Failed {
        key,
        security_key: Some(desk()),
        reason,
        request: Some(request),
        named: (reason == Failure::OtherSecurityKey).then(|| SecurityKey::named("test key two")),
        used_up: (reason == Failure::BatchUsedUp).then(|| UsedUp {
            of: Counted::Signatures,
            count: 3,
            command: ran("ansible-playbook site.yml"),
        }),
    }
}

/// Making keys, the failures to act on, the kinds of key.
fn making(name: &str) -> Option<State> {
    let creating = || Request::CreateSshKey {
        command: Some(words(&["skagent", "ssh", "new", "--comment=work laptop"])),
    };
    let finishing = Request::Create {
        finish: Some(true),
        command: Some(ran("skagent age new")),
    };
    let this_machine = of_kind(false, true, false);
    Some(match name {
        "create-ssh-pin" => pin_with(laptop(), creating(), None, None),
        "create-ssh-touch" => touch_with(laptop(), creating(), None, None),
        "created-ssh" => signed_with(of_kind(true, true, false), creating(), None),
        "finish-identity-touch" => touch_with(identity(), finishing, None, None),
        "finished-identity" => signed_with(identity(), finishing, None),
        "failed-no-credential" => failing(Some(laptop()), creating(), Failure::NoCredential),
        "failed-other-key" => failing(None, creating(), Failure::OtherSecurityKey),
        "failed-answer-changed" => failing(Some(octopus()), github(), Failure::AnswerChanged),
        "failed-tpm-other-key" => failing(Some(this_machine), github(), Failure::TpmOtherKey),
        "failed-batch-used-up" => failing(
            Some(key("🛰️", "deploy-prod")),
            Request::Login {
                user: "deploy".to_owned(),
                host: Host::Named {
                    name: "web4.example.com".to_owned(),
                    others: 0,
                },
                via: None,
                further: Vec::new(),
                by: None,
            },
            Failure::BatchUsedUp,
        ),
        "failed-tpm-unavailable" => failing(Some(this_machine), github(), Failure::TpmUnavailable),
        "failed-boot-state-changed" => {
            failing(Some(this_machine), github(), Failure::BootStateChanged)
        }
        "failed-not-replugged" => failing(Some(octopus()), github(), Failure::NotReplugged),
        "new-pin-other-make" => State::NewPin {
            key: Some(octopus()),
            security_key: Some(SecurityKey::named("Nitrokey 3")),
            request: Some(github()),
        },
        "locked-other-make" => State::Locked {
            key: Some(octopus()),
            security_key: Some(SecurityKey::named("Nitrokey 3")),
            request: Some(github()),
        },
        "pair-unnamed" => State::Pair {
            security_key: Some(unnamed()),
            timeout_ms: 15_000,
        },
        "key-post-quantum" => pin_with(of_kind(true, false, false), github(), None, None),
        "key-this-machine" => touch_with(of_kind(false, true, false), github(), None, None),
        "key-both-long" | "key-details" => pin_with(
            of_kind(true, true, name == "key-both-long"),
            github(),
            None,
            None,
        ),
        _ => return None,
    })
}
