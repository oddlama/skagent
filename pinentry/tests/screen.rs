//! The copy and layout of every screen, against design B+.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Context as _, Result, ensure};
use skagent_pinentry::fixtures::{NAMES, fixture};
use skagent_pinentry::screen::{
    Anchor, Badge, Body, Close, Glyph, Screen, Tone, about, caller_line, glyph, one_of,
    request_subtitle, short_fingerprint, short_path, tries_left,
};
use skagent_popup::{Caller, Failure, Host, Key, Request, Requester, SecurityKey, State};

fn screen(name: &str) -> Result<Screen> {
    let (state, _) = fixture(name).with_context(|| format!("no fixture {name}"))?;
    Ok(Screen::of(&state))
}

/// Title and subtitle of each designed screen, word for word.
#[test]
fn every_screen_says_what_the_design_says() -> Result<()> {
    let expected = [
        ("finding", "github-work", "github.com"),
        ("pin", "github-work", "github.com"),
        ("wrong-pin", "github-work", "Wrong PIN · 6 tries left"),
        ("touch", "Touch your security key", "Desk 5C NFC"),
        (
            "touch-again",
            "Touch once more",
            "Desk 5C NFC · now to sign",
        ),
        ("done", "Signed", "github.com"),
        (
            "batch-touch",
            "Touch your security key",
            "Decrypt files for 10 min · agenix rekey",
        ),
        (
            "batch-done",
            "Batch started",
            "Decrypt files for 10 min · agenix rekey",
        ),
        (
            "select",
            "Touch the right security key",
            "The one holding github-work",
        ),
        (
            "select-load",
            "Touch a security key",
            "to load its keys into skagent",
        ),
        ("load-pin", "Desk 5C NFC", "Load keys into skagent"),
        ("load-done", "Loaded 3 keys", "from Desk 5C NFC"),
        (
            "wrong-key",
            "Plug in Desk 5C NFC",
            "Keychain 5 Nano doesn't hold github-work",
        ),
        (
            "any-key",
            "Plug in a security key",
            "Desk 5C NFC or Keychain 5 Nano",
        ),
        ("nokey-known", "Plug in Desk 5C NFC", "It holds github-work"),
        (
            "nokey-unknown",
            "Plug in your security key",
            "The one holding github-work",
        ),
        (
            "replug",
            "Unplug and reinsert",
            "Desk 5C NFC paused after 3 wrong PINs",
        ),
        (
            "locked",
            "PIN locked",
            "Desk 5C NFC can only be reset now. A reset erases every key on it.",
        ),
        (
            "new-pin",
            "Set a new PIN first",
            "Desk 5C NFC still has a temporary PIN",
        ),
        (
            "timeout",
            "Timed out",
            "Desk 5C NFC wasn't touched · PIN kept",
        ),
        (
            "failed",
            "Couldn't sign",
            "Desk 5C NFC was unplugged mid-signature",
        ),
        ("queue", "github-work", "Git signature"),
    ];
    ensure!(expected.len() == NAMES.len(), "a screen isn't checked");
    for (name, title, subtitle) in expected {
        let screen = screen(name)?;
        ensure!(screen.title == title, "{name}: title {:?}", screen.title);
        ensure!(
            screen.subtitle.text() == subtitle,
            "{name}: subtitle {:?}",
            screen.subtitle.text()
        );
    }
    Ok(())
}

#[test]
fn badges_and_buttons_follow_the_design() -> Result<()> {
    let expected = [
        ("pin", None, Close::Cancel),
        ("touch-again", Some(Badge::Again), Close::Cancel),
        ("done", Some(Badge::Done), Close::None),
        ("load-done", Some(Badge::Done), Close::None),
        ("wrong-key", Some(Badge::Swap), Close::Cancel),
        ("nokey-known", Some(Badge::Plug), Close::Cancel),
        ("replug", Some(Badge::Replug), Close::Cancel),
        ("locked", Some(Badge::Lock), Close::Close),
        ("new-pin", Some(Badge::Pencil), Close::Close),
        ("timeout", Some(Badge::Clock), Close::Cancel),
        ("failed", Some(Badge::Failed), Close::Close),
    ];
    for (name, badge, close) in expected {
        let screen = screen(name)?;
        ensure!(screen.badge == badge, "{name}: badge {:?}", screen.badge);
        ensure!(screen.close == close, "{name}: close {:?}", screen.close);
    }
    ensure!(matches!(
        screen("wrong-pin")?.body,
        Body::Pin { error: true, .. }
    ));
    ensure!(screen("wrong-pin")?.subtitle.tone == Tone::Error);
    ensure!(screen("select")?.body == Body::Devices(3));
    ensure!(screen("replug")?.body == Body::Tries(5));
    ensure!(matches!(screen("load-pin")?.anchor, Anchor::Device { .. }));
    ensure!(matches!(
        screen("nokey-known")?.anchor,
        Anchor::Key { missing: true, .. }
    ));
    ensure!(matches!(
        screen("touch")?.anchor,
        Anchor::Countdown { pulse: true, .. }
    ));
    ensure!(matches!(
        screen("select")?.anchor,
        Anchor::Countdown { pulse: false, .. }
    ));
    ensure!(screen("failed")?.lingers.is_some() && screen("done")?.lingers.is_some());
    Ok(())
}

/// While the agent looks for the security key, the popup already shows
/// the PIN screen's picture and words: only the spinner gives way to the
/// field, so a quick request doesn't flicker.
#[test]
fn finding_the_key_is_the_pin_screen_with_a_spinner() -> Result<()> {
    let finding = screen("finding")?;
    let pin = screen("pin")?;
    ensure!(finding.anchor == pin.anchor, "{:?}", finding.anchor);
    ensure!(finding.title == pin.title && finding.subtitle == pin.subtitle);
    // In the field's room: what is above doesn't move when it comes.
    ensure!(finding.body == Body::FieldSpinner, "{:?}", finding.body);
    ensure!(finding.badge.is_none() && finding.close == Close::Cancel);
    ensure!(finding.lingers.is_none(), "not a final screen");
    Ok(())
}

/// Who asks is said on a line of its own, where the user decides: with
/// the PIN and the touch, not with the result.
#[test]
fn who_asks_for_a_signature_is_said_apart() -> Result<()> {
    let git = Caller {
        program: "git".to_owned(),
        started_by: Some("code".to_owned()),
        destination: Some("git@github.com".to_owned()),
        ..Caller::default()
    };
    assert_eq!(
        caller_line(&git),
        "from git (started by code) · git@github.com"
    );
    let signing = Caller {
        program: "git".to_owned(),
        directory: Some("~/projects/skagent".to_owned()),
        ..Caller::default()
    };
    assert_eq!(caller_line(&signing), "from git · in ~/projects/skagent");
    let commit = Caller {
        action: Some("commit".to_owned()),
        ..signing.clone()
    };
    assert_eq!(
        caller_line(&commit),
        "from git commit · in ~/projects/skagent"
    );
    let push = Caller {
        program: "git".to_owned(),
        action: Some("push".to_owned()),
        started_by: Some("lazygit".to_owned()),
        repository: Some("oddlama/skagent.git".to_owned()),
        destination: Some("git@github.com".to_owned()),
        ..Caller::default()
    };
    assert_eq!(
        caller_line(&push),
        "from git push (started by lazygit) · oddlama/skagent.git · git@github.com"
    );
    let login = Caller {
        program: "ssh".to_owned(),
        destination: Some("jump".to_owned()),
        remote_command: Some("uptime".to_owned()),
        ..Caller::default()
    };
    assert_eq!(caller_line(&login), "from ssh · jump · runs uptime");
    let shared = Caller {
        program: "ssh".to_owned(),
        shared: Some("alice@host:22".to_owned()),
        ..Caller::default()
    };
    assert_eq!(
        caller_line(&shared),
        "from a shared ssh connection · alice@host:22"
    );

    let (pin, _) = fixture("pin").context("the PIN fixture")?;
    let State::Pin { request, .. } = &pin else {
        anyhow::bail!("not a PIN state");
    };
    let said = Some("from git · git@github.com".to_owned());
    for name in ["finding", "pin", "touch"] {
        ensure!(
            screen(name)?.note == said,
            "{name}: {:?}",
            screen(name)?.note
        );
    }
    // The subtitle stays what the agent verified.
    ensure!(screen("pin")?.subtitle.text() == "github.com");
    ensure!(screen("done")?.note.is_none(), "the result names who asked");
    ensure!(screen("failed")?.note.is_none());
    // Without a caller, no line.
    let Request::Login {
        user, host, via, ..
    } = request.clone()
    else {
        anyhow::bail!("not a login");
    };
    let anonymous = Screen::of(&State::Pin {
        key: Key {
            emoji: None,
            label: "k".to_owned(),
            fingerprint: String::new(),
        },
        request: Request::Login {
            user,
            host,
            via,
            by: None,
        },
        security_key: None,
        mistake: None,
    });
    ensure!(anonymous.note.is_none());
    Ok(())
}

#[test]
fn any_of_several_keys_is_asked_for_by_name() {
    assert_eq!(one_of(&[]), "");
    assert_eq!(one_of(&["A"]), "A");
    assert_eq!(one_of(&["A", "B"]), "A or B");
    assert_eq!(one_of(&["A", "B", "C"]), "A, B or C");
    // Without names of YubiKeys, the keys they hold.
    let unnamed = Screen::of(&State::AnyKey {
        keys: vec![
            work_key(),
            Key {
                emoji: None,
                label: "backup-sign".to_owned(),
                fingerprint: String::new(),
            },
        ],
        security_keys: Vec::new(),
        holders: Vec::new(),
        request: Some(Request::Sign {
            namespace: "git".to_owned(),
            by: None,
        }),
    });
    assert_eq!(unnamed.title, "Plug in a security key");
    assert_eq!(unnamed.subtitle.text(), "One holding work or backup-sign");
    // What for, on the line under it.
    assert_eq!(unnamed.note.as_deref(), Some("Git signature"));
    assert_eq!(unnamed.body, Body::Spinner);
    assert_eq!(unnamed.close, Close::Cancel);
}

#[test]
fn any_of_several_age_identities_is_asked_for_once() {
    let identity = |fingerprint: &str| Key {
        emoji: None,
        label: "age identity".to_owned(),
        fingerprint: fingerprint.to_owned(),
    };
    let state = |security_keys: Vec<SecurityKey>| State::AnyKey {
        keys: vec![identity("age1pq1aaaa…"), identity("age1pq1bbbb…")],
        security_keys,
        holders: Vec::new(),
        request: Some(Request::Decrypt {
            by: Requester::Program {
                name: Some("age".to_owned()),
                file: None,
                directory: None,
            },
        }),
    };
    let unnamed = Screen::of(&state(Vec::new()));
    assert_eq!(unnamed.subtitle.text(), "One holding age identity");
    assert_eq!(unnamed.note.as_deref(), Some("Decrypt a file · age"));
    assert!(unnamed.announcement.ends_with(", Decrypt a file · age"));
    let named = Screen::of(&state(vec![
        SecurityKey {
            name: "Desk 5C NFC".to_owned(),
            model: None,
            serial: None,
            own_name: false,
            emoji: None,
        },
        SecurityKey {
            name: "Keychain 5 Nano".to_owned(),
            model: None,
            serial: None,
            own_name: false,
            emoji: None,
        },
    ]));
    assert_eq!(named.subtitle.text(), "Desk 5C NFC or Keychain 5 Nano");
    // From an agent that doesn't say what for, no line.
    let unsaid = Screen::of(&State::AnyKey {
        keys: vec![identity("age1pq1aaaa…")],
        security_keys: Vec::new(),
        holders: Vec::new(),
        request: None,
    });
    assert_eq!(unsaid.note, None);
}

#[test]
fn none_of_several_keys_coming_is_said_for_the_request() {
    let failed = |request: Request| {
        Screen::of(&State::Failed {
            key: None,
            security_key: None,
            reason: Failure::NotPluggedIn,
            request: Some(request),
        })
    };
    let signature = failed(Request::Sign {
        namespace: "git".to_owned(),
        by: None,
    });
    assert_eq!(signature.title, "Couldn't sign");
    assert_eq!(signature.subtitle.text(), "No security key was plugged in");
    let decryption = failed(Request::Decrypt {
        by: Requester::Program {
            name: None,
            file: None,
            directory: None,
        },
    });
    assert_eq!(decryption.title, "Couldn't decrypt");
}

#[test]
fn subtitles_name_what_is_signed() {
    let named = |name: &str| Host::Named {
        name: name.to_owned(),
        others: 0,
    };
    let login = |host, via| Request::Login {
        user: "git".to_owned(),
        host,
        via,
        by: None,
    };
    let fingerprint = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU".to_owned();
    let cases = [
        (login(named("github.com"), None), "github.com"),
        (
            login(named("target"), Some(named("jump"))),
            "target · via jump",
        ),
        (
            login(Host::HostKey { fingerprint }, None),
            "Unknown host · SHA256:+DiY3wvv…",
        ),
        (login(Host::Unverified, None), "Unknown host"),
        (
            Request::Sign {
                namespace: "git".to_owned(),
                by: None,
            },
            "Git signature",
        ),
        (
            Request::Sign {
                namespace: "file".to_owned(),
                by: None,
            },
            "Signature for \"file\"",
        ),
        (Request::Unknown, "Unknown request"),
    ];
    for (request, expected) in cases {
        assert_eq!(request_subtitle(&request).text(), expected);
    }
    assert_eq!(request_subtitle(&Request::Unknown).tone, Tone::Warning);
    let unknown = request_subtitle(&login(
        Host::HostKey {
            fingerprint: "SHA256:abc".to_owned(),
        },
        None,
    ));
    assert!(
        unknown
            .spans
            .iter()
            .any(|span| span.mono && span.text == "SHA256:abc")
    );
}

/// Who asks for a decryption: a program here, or a host elsewhere, named so
/// that it fits the line.
#[test]
fn a_decryption_names_who_asks() {
    let named = |name: &str| Host::Named {
        name: name.to_owned(),
        others: 0,
    };
    let cases = [
        (
            Request::Decrypt {
                by: Requester::Program {
                    name: Some("agenix".to_owned()),
                    file: None,
                    directory: None,
                },
            },
            "Decrypt a file · agenix",
        ),
        (
            Request::Decrypt {
                by: Requester::Program {
                    name: None,
                    file: None,
                    directory: None,
                },
            },
            "Decrypt a file",
        ),
        (
            Request::Decrypt {
                by: Requester::Forwarded {
                    host: named("build-host"),
                    via: None,
                },
            },
            "Decrypt a file · for build-host",
        ),
        (
            Request::Decrypt {
                by: Requester::Forwarded {
                    host: Host::Unverified,
                    via: None,
                },
            },
            "Decrypt a file · for Unknown host",
        ),
        (
            Request::Decrypt {
                by: Requester::Forwarded {
                    host: named("build-host"),
                    via: Some(named("jump")),
                },
            },
            // Of several hops, the one this machine's ssh connected to.
            "Decrypt a file · via jump",
        ),
        (
            Request::Decrypt {
                by: Requester::Forwarded {
                    host: Host::HostKey {
                        fingerprint: "SHA256:+DiY3wvvV6TuJJhbpZisF".to_owned(),
                    },
                    via: None,
                },
            },
            "Decrypt a file · for SHA256:+DiY3wvv…",
        ),
    ];
    for (request, expected) in cases {
        assert_eq!(request_subtitle(&request).text(), expected);
    }
}

#[test]
fn small_words_and_fallbacks() {
    assert_eq!(tries_left(1), "1 try left");
    assert_eq!(tries_left(0), "0 tries left");
    assert_eq!(short_fingerprint("SHA256:abcdefghij"), "SHA256:abcdefgh…");
    let key = |emoji: Option<&str>, label: &str| Key {
        emoji: emoji.map(ToOwned::to_owned),
        label: label.to_owned(),
        fingerprint: String::new(),
    };
    assert_eq!(
        glyph(&key(None, "github-work")),
        Glyph::Initial("G".to_owned())
    );
    assert_eq!(glyph(&key(None, "  ")), Glyph::Initial("?".to_owned()));
    assert_eq!(glyph(&key(Some("🦊"), "x")), Glyph::Emoji("🦊".to_owned()));
}

/// A decryption goes through the screens of a signature, with its own words.
#[test]
fn a_decryption_is_decrypted_not_signed() {
    let identity = || Key {
        emoji: None,
        label: "age identity".to_owned(),
        fingerprint: "age1pq1x34nzs…fzv49zc0k".to_owned(),
    };
    let request = || Request::Decrypt {
        by: Requester::Program {
            name: Some("agenix".to_owned()),
            file: None,
            directory: None,
        },
    };
    let done = Screen::of(&State::Signed {
        key: identity(),
        request: request(),
        security_key: None,
    });
    assert_eq!(done.title, "Decrypted");
    assert_eq!(done.subtitle.text(), "Decrypt a file · agenix");
    assert_eq!(done.announcement, "Decrypted, Decrypt a file · agenix");

    let again = |security_key| {
        Screen::of(&State::Touch {
            key: identity(),
            request: request(),
            security_key,
            timeout_ms: 15_000,
            again: true,
        })
    };
    assert_eq!(again(None).subtitle.text(), "now to decrypt");
    assert_eq!(
        again(Some(SecurityKey {
            name: "Desk 5C NFC".to_owned(),
            model: None,
            serial: None,
            own_name: false,
            emoji: None,
        }))
        .subtitle
        .text(),
        "Desk 5C NFC · now to decrypt"
    );
    let pin = Screen::of(&State::Pin {
        key: identity(),
        request: request(),
        security_key: None,
        mistake: None,
    });
    assert_eq!(pin.title, "age identity");
    assert_eq!(pin.subtitle.text(), "Decrypt a file · agenix");
}

/// Another machine asking to decrypt is said with the touch as well: after
/// a cached PIN the touch screen is all the user sees before agreeing.
#[test]
fn a_forwarded_decryption_is_named_with_the_touch() {
    let identity = || Key {
        emoji: None,
        label: "age identity".to_owned(),
        fingerprint: "age1pq1x34nzs…fzv49zc0k".to_owned(),
    };
    let touch = |by, again| {
        Screen::of(&State::Touch {
            key: identity(),
            request: Request::Decrypt { by },
            security_key: Some(SecurityKey {
                name: "Desk 5C NFC".to_owned(),
                model: None,
                serial: None,
                own_name: false,
                emoji: None,
            }),
            timeout_ms: 15_000,
            again,
        })
    };
    let forwarded = || Requester::Forwarded {
        host: Host::Unverified,
        via: None,
    };
    for again in [false, true] {
        assert_eq!(
            touch(forwarded(), again).subtitle.text(),
            "Decrypt a file · for Unknown host"
        );
    }
    // A program on this machine: the touch screen names the key to touch.
    let local = Requester::Program {
        name: Some("agenix".to_owned()),
        file: None,
        directory: None,
    };
    assert_eq!(touch(local, false).subtitle.text(), "Desk 5C NFC");
}

/// A batch is what the user agrees to with the PIN and with the touch, so
/// both say it, whatever else the touch screen would show.
#[test]
fn a_batch_is_named_wherever_the_user_agrees_to_it() {
    let identity = || Key {
        emoji: None,
        label: "age identity".to_owned(),
        fingerprint: "age1pq1x34nzs…fzv49zc0k".to_owned(),
    };
    let request = || Request::Batch {
        command: "agenix rekey".to_owned(),
        seconds: 600,
        files: None,
        directory: None,
    };
    let said = "Decrypt files for 10 min · agenix rekey";
    assert_eq!(request_subtitle(&request()).text(), said);
    let pin = Screen::of(&State::Pin {
        key: identity(),
        request: request(),
        security_key: None,
        mistake: None,
    });
    assert_eq!(pin.subtitle.text(), said);
    let yubikey = || {
        Some(SecurityKey {
            name: "Desk 5C NFC".to_owned(),
            model: None,
            serial: None,
            own_name: false,
            emoji: None,
        })
    };
    for (again, security_key) in [
        (false, None),
        (false, yubikey()),
        (true, None),
        (true, yubikey()),
    ] {
        let touch = Screen::of(&State::Touch {
            key: identity(),
            request: request(),
            security_key,
            timeout_ms: 15_000,
            again,
        });
        assert_eq!(touch.subtitle.text(), said, "again: {again}");
        assert!(touch.announcement.contains(said), "{}", touch.announcement);
    }
    let done = Screen::of(&State::Signed {
        key: identity(),
        request: request(),
        security_key: None,
    });
    assert_eq!(done.title, "Batch started");
    assert_eq!(done.subtitle.text(), said);
}

/// A batch for a number of files says how many, the first one included:
/// the user agrees to that many with the touch.
#[test]
fn a_batch_for_a_number_of_files_says_how_many() {
    let request = |files| Request::Batch {
        command: "agenix rekey".to_owned(),
        seconds: 600,
        files,
        directory: None,
    };
    assert_eq!(
        request_subtitle(&request(Some(30))).text(),
        "Decrypt up to 30 files for 10 min · agenix rekey"
    );
    assert_eq!(
        request_subtitle(&request(Some(1))).text(),
        "Decrypt 1 file for 10 min · agenix rekey"
    );
}

#[test]
fn how_long_a_batch_lasts_is_never_understated() {
    for (seconds, expected) in [
        (1, "1 s"),
        (119, "119 s"),
        (120, "2 min"),
        (121, "3 min"),
        (600, "10 min"),
        (7199, "120 min"),
        (7200, "2 h"),
        (7201, "3 h"),
    ] {
        assert_eq!(about(seconds), expected);
    }
}

/// Creating an age identity: the PIN, then two touches.
#[test]
fn creating_an_identity_says_what_each_touch_is_for() {
    let key = || Key {
        emoji: None,
        label: "New age identity".to_owned(),
        fingerprint: String::new(),
    };
    assert_eq!(
        request_subtitle(&Request::Create).text(),
        "Create an age identity"
    );
    let touch = |again| {
        Screen::of(&State::Touch {
            key: key(),
            request: Request::Create,
            security_key: None,
            timeout_ms: 15_000,
            again,
        })
    };
    assert_eq!(touch(false).subtitle.text(), "Create an age identity");
    assert_eq!(touch(true).title, "Touch once more");
    assert_eq!(touch(true).subtitle.text(), "now to read its recipient");
    let done = Screen::of(&State::Signed {
        key: key(),
        request: Request::Create,
        security_key: None,
    });
    assert_eq!(done.title, "Created");
}

/// Keys that aren't YubiKeys report no serial, so no name.
#[test]
fn screens_without_a_yubikey_name_still_read() {
    let touch = Screen::of(&State::Touch {
        key: Key {
            emoji: None,
            label: "work".to_owned(),
            fingerprint: String::new(),
        },
        request: Request::Unknown,
        security_key: None,
        timeout_ms: 15_000,
        again: false,
    });
    assert_eq!(touch.title, "Touch your security key");
    assert_eq!(touch.subtitle.text(), "Unknown request");
    let locked = Screen::of(&State::Locked {
        key: None,
        security_key: None,
        request: None,
    });
    assert!(
        locked
            .subtitle
            .text()
            .starts_with("Your security key can only")
    );
}

fn work_key() -> Key {
    Key {
        emoji: None,
        label: "work".to_owned(),
        fingerprint: String::new(),
    }
}

/// The subtitle of a failed signature (`signing`) or loading.
fn failed(reason: Failure, signing: bool, name: Option<&str>) -> String {
    Screen::of(&State::Failed {
        key: signing.then(work_key),
        security_key: name.map(|name| SecurityKey {
            name: name.to_owned(),
            model: None,
            serial: None,
            own_name: false,
            emoji: None,
        }),
        reason,
        request: None,
    })
    .subtitle
    .text()
}

/// A decryption or a new identity that failed doesn't say "sign".
#[test]
fn failures_are_worded_for_what_was_asked() {
    let screen = |reason, request| {
        Screen::of(&State::Failed {
            key: Some(Key {
                emoji: None,
                label: "age identity".to_owned(),
                fingerprint: "age1pq1x34nzs…fzv49zc0k".to_owned(),
            }),
            security_key: Some(SecurityKey {
                name: "Desk 5C NFC".to_owned(),
                model: None,
                serial: None,
                own_name: false,
                emoji: None,
            }),
            reason,
            request: Some(request),
        })
    };
    let decrypt = || Request::Decrypt {
        by: Requester::Program {
            name: None,
            file: None,
            directory: None,
        },
    };
    let batch = || Request::Batch {
        command: "agenix rekey".to_owned(),
        seconds: 600,
        files: None,
        directory: None,
    };
    for (reason, request, title, subtitle) in [
        (
            Failure::Unplugged,
            decrypt(),
            "Couldn't decrypt",
            "Desk 5C NFC was unplugged while decrypting",
        ),
        (
            Failure::Refused,
            batch(),
            "Couldn't decrypt",
            "Desk 5C NFC refused to decrypt",
        ),
        (
            Failure::NotOnKey,
            decrypt(),
            "Couldn't decrypt",
            "Desk 5C NFC doesn't hold this age identity",
        ),
        (
            Failure::NotPluggedIn,
            decrypt(),
            "Couldn't decrypt",
            "Desk 5C NFC wasn't plugged in",
        ),
        // The key did its part, and still no file was opened.
        (
            Failure::NotForIdentity,
            decrypt(),
            "Couldn't decrypt",
            "The file isn't encrypted to this identity",
        ),
        (
            Failure::AnotherIdentity,
            decrypt(),
            "Couldn't decrypt",
            "Desk 5C NFC holds another age identity",
        ),
        (
            Failure::Unplugged,
            Request::Create,
            "Couldn't create it",
            "Desk 5C NFC was unplugged meanwhile",
        ),
        (
            Failure::Refused,
            Request::Create,
            "Couldn't create it",
            "Desk 5C NFC refused to create it",
        ),
        // A signature says so, with or without its request.
        (
            Failure::Refused,
            Request::Sign {
                namespace: "git".to_owned(),
                by: None,
            },
            "Couldn't sign",
            "Desk 5C NFC refused to sign",
        ),
    ] {
        let shown = screen(reason, request);
        assert_eq!(shown.title, title);
        assert_eq!(shown.subtitle.text(), subtitle);
        assert_eq!(shown.announcement, format!("{title}, {subtitle}"));
    }
}

/// The reason where the agent knows it, short; a pointer to the log
/// otherwise.
#[test]
fn failures_say_why_where_known() {
    let desk = Some("Desk 5C NFC");
    for (reason, signing, expected) in [
        (
            Failure::Unplugged,
            true,
            "Desk 5C NFC was unplugged mid-signature",
        ),
        (
            Failure::Unplugged,
            false,
            "Desk 5C NFC was unplugged while loading",
        ),
        (Failure::Refused, true, "Desk 5C NFC refused to sign"),
        (
            Failure::Refused,
            false,
            "Desk 5C NFC refused to list its keys",
        ),
        (Failure::NotOnKey, true, "Desk 5C NFC doesn't hold work"),
        (Failure::NotOnKey, false, "Desk 5C NFC holds no SSH keys"),
        (Failure::NoPin, true, "Desk 5C NFC has no PIN set"),
        (Failure::NotPluggedIn, true, "Desk 5C NFC wasn't plugged in"),
        (
            Failure::Duplicate,
            true,
            "Two security keys claim to be Desk 5C NFC",
        ),
        (
            Failure::Unrecognized,
            true,
            "This isn't the Desk 5C NFC skagent paired",
        ),
        (
            Failure::Other,
            true,
            "Something went wrong · see skagent's log",
        ),
    ] {
        assert_eq!(failed(reason, signing, desk), expected, "{reason:?}");
    }
    assert_eq!(
        failed(Failure::NotOnKey, true, None),
        "Your security key doesn't hold work"
    );
    assert_eq!(
        failed(Failure::NotPluggedIn, true, None),
        "No security key was plugged in"
    );
}

/// Without a name, a security key isn't called a YubiKey: keys that report
/// no serial aren't.
#[test]
fn the_wrong_key_without_names_says_security_key() {
    let screen = Screen::of(&State::WrongKey {
        key: work_key(),
        security_key: None,
        other: None,
        request: None,
    });
    assert_eq!(screen.title, "Plug in your security key");
    assert_eq!(
        screen.subtitle.text(),
        "This security key doesn't hold work"
    );
}

/// Right after the first signature on a key: one more touch, which the user
/// can skip.
#[test]
fn pairing_asks_for_one_more_touch() {
    let pair = |security_key: Option<SecurityKey>| {
        Screen::of(&State::Pair {
            security_key,
            timeout_ms: 15_000,
        })
    };
    let named = pair(Some(SecurityKey {
        name: "Desk 5C NFC".to_owned(),
        model: None,
        serial: None,
        own_name: false,
        emoji: None,
    }));
    assert_eq!(named.title, "Touch once more");
    assert_eq!(named.subtitle.text(), "to pair Desk 5C NFC with skagent");
    assert_eq!(named.badge, Some(Badge::Again));
    assert_eq!(named.close, Close::Cancel);
    assert_eq!(
        pair(None).subtitle.text(),
        "to pair your security key with skagent"
    );
}

/// The agent kills a popup that outstays `LONGEST_LINGER` by much.
#[test]
fn no_final_screen_stays_longer_than_the_agent_waits() -> Result<()> {
    for name in NAMES {
        if let Some(lingers) = screen(name)?.lingers {
            ensure!(lingers <= skagent_popup::LONGEST_LINGER, "{name}");
        }
    }
    ensure!(screen("failed")?.lingers == Some(skagent_popup::LONGEST_LINGER));
    Ok(())
}

/// A decryption on this machine names its file under the request, where
/// the process list tells: a hint, like who asks for a signature.
#[test]
fn a_decryption_names_its_file_on_the_line_under_it() {
    let decrypt = |file: Option<&str>| Request::Decrypt {
        by: Requester::Program {
            name: Some("agenix".to_owned()),
            file: file.map(str::to_owned),
            directory: Some("~/nixos-config".to_owned()),
        },
    };
    let pin = |request| {
        Screen::of(&State::Pin {
            key: work_key(),
            request,
            security_key: None,
            mistake: None,
        })
    };
    let named = pin(decrypt(Some("~/nixos-config/secrets/db.age")));
    assert_eq!(named.subtitle.text(), "Decrypt a file · agenix");
    assert_eq!(named.note.as_deref(), Some("~/nixos-config/secrets/db.age"));
    assert_eq!(pin(decrypt(None)).note, None);
    // A long path keeps its end, where the file's name is.
    let long = pin(decrypt(Some(
        "~/projects/customer/infrastructure-live/secrets/production/database.age",
    )));
    assert_eq!(
        long.note.as_deref(),
        Some("…/secrets/production/database.age")
    );
}

#[test]
fn a_short_path_keeps_its_last_parts() {
    assert_eq!(short_path("~/a/b.age", 20), "~/a/b.age");
    assert_eq!(short_path("/srv/one/two/three.age", 16), "…/two/three.age");
    // A name longer than the room is cut at its start.
    assert_eq!(short_path("~/a/abcdefghij.age", 8), "…hij.age");
    assert_eq!(short_path("abcdefghij.age", 8), "…hij.age");
}

/// A batch says where its command runs, on the line under the request.
#[test]
fn a_batch_says_where_its_command_runs() {
    let touch = |directory: Option<&str>| {
        Screen::of(&State::Touch {
            key: work_key(),
            security_key: None,
            request: Request::Batch {
                command: "agenix rekey".to_owned(),
                seconds: 600,
                files: None,
                directory: directory.map(str::to_owned),
            },
            timeout_ms: 15_000,
            again: false,
        })
    };
    assert_eq!(
        touch(Some("~/nixos-config")).note.as_deref(),
        Some("in ~/nixos-config")
    );
    assert_eq!(touch(None).note, None);
}

/// A host whose key the user's `known_hosts` holds for others too says so.
#[test]
fn a_host_sharing_its_key_says_how_many_others_do() {
    let login = |others| Request::Login {
        user: "git".to_owned(),
        host: Host::Named {
            name: "web1".to_owned(),
            others,
        },
        via: None,
        by: None,
    };
    assert_eq!(request_subtitle(&login(0)).text(), "web1");
    assert_eq!(request_subtitle(&login(1)).text(), "web1 or 1 other");
    assert_eq!(request_subtitle(&login(2)).text(), "web1 or 2 others");
}
