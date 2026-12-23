//! The popup protocol: messages to the popup and intents from it.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::time::Duration;

use anyhow::{Result, bail, ensure};
use skagent_popup::{
    Batched, Caller, CommandLine, Counted, Failure, Grant, Granted, Host, Intent, Key, KeyKind,
    Message, Mistake, Queued, ReplugStep, Request, Requester, Scope, SecurityKey, State,
    TouchPolicy, UsedUp, VERSION, Wait, Warning, cancel_line, decode_message, encode_message,
    leave_line, parse_intent, pin_line, ready_line, retry_line, shown_line,
};

fn key() -> Key {
    Key {
        emoji: Some("🦊".to_owned()),
        label: "github-work".to_owned(),
        fingerprint: "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ".to_owned(),
        kind: None,
    }
}

/// Strips the trailing newline of a line from `pin_line` and friends.
fn without_newline(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\n").unwrap_or(line)
}

#[test]
fn messages_are_single_json_lines_and_round_trip() -> Result<()> {
    let message = Message::Show {
        seq: 3,
        waiting: vec![Queued { key: Some(key()) }, Queued { key: None }],
        state: Box::new(State::Pin {
            key: key(),
            request: Request::Login {
                user: "git".to_owned(),
                host: Host::Named {
                    name: "github.com".to_owned(),
                    others: 0,
                },
                via: Some(Host::HostKey {
                    fingerprint: "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU".to_owned(),
                }),
                further: Vec::new(),
                by: Some(Caller {
                    program: "git".to_owned(),
                    started_by: Some("code".to_owned()),
                    destination: Some("git@github.com".to_owned()),
                    ..Caller::default()
                }),
            },
            security_key: Some(SecurityKey {
                name: "Desk 5C NFC".to_owned(),
                model: None,
                serial: None,
                own_name: false,
                emoji: None,
            }),
            mistake: Some(Mistake::wrong(6)),
            grant: None,
            warning: None,
        }),
    };
    let line = encode_message(&message)?;
    let text = String::from_utf8(line)?;
    ensure!(
        text.ends_with('\n') && text.matches('\n').count() == 1,
        "{text}"
    );
    ensure!(
        text.contains(r#""type":"show""#) && text.contains(r#""name":"pin""#),
        "{text}"
    );
    ensure!(decode_message(text.trim_end())? == message);
    Ok(())
}

#[test]
fn a_label_with_a_newline_stays_on_one_line() -> Result<()> {
    let mut key = key();
    key.label = "a\nb".to_owned();
    let line = encode_message(&Message::Show {
        seq: 1,
        waiting: Vec::new(),
        state: Box::new(State::Signed {
            key,
            request: Request::Unknown { from: None },
            security_key: None,
            grant: None,
        }),
    })?;
    ensure!(
        line.strip_suffix(b"\n")
            .is_some_and(|body| !body.contains(&b'\n'))
    );
    Ok(())
}

#[test]
fn pins_survive_escaping_and_land_in_locked_memory() -> Result<()> {
    for pin in [
        &b"123456"[..],
        b"100%",
        b"line\nbreak\r",
        b"spaces in pin",
        "äöü€".as_bytes(),
    ] {
        let line = pin_line(7, pin)?;
        let Intent::Pin { seq, pin: parsed } = parse_intent(without_newline(line.expose()))? else {
            bail!("not parsed as a PIN");
        };
        ensure!(seq == 7);
        ensure!(parsed.expose() == pin, "{pin:?} came back different");
    }
    Ok(())
}

#[test]
fn the_other_intents_parse() -> Result<()> {
    ensure!(matches!(
        parse_intent(without_newline(ready_line().as_bytes()))?,
        Intent::Ready { version } if version == VERSION
    ));
    ensure!(matches!(
        parse_intent(without_newline(shown_line(8).as_bytes()))?,
        Intent::Shown { seq: 8 }
    ));
    ensure!(matches!(
        parse_intent(without_newline(cancel_line(9).as_bytes()))?,
        Intent::Cancel { seq: 9 }
    ));
    ensure!(matches!(
        parse_intent(without_newline(retry_line(10).as_bytes()))?,
        Intent::Retry { seq: 10 }
    ));
    ensure!(leave_line(11) == "LEAVE 11\n");
    ensure!(matches!(
        parse_intent(without_newline(leave_line(11).as_bytes()))?,
        Intent::Leave { seq: 11 }
    ));
    ensure!(parse_intent(b"LEAVE").is_err());
    Ok(())
}

/// Error messages never repeat what the popup sent: a garbled line could be
/// the PIN.
#[test]
fn malformed_intents_are_refused_without_their_content() {
    let malformed: [&[u8]; 11] = [
        b"",
        b"hunter22",
        b"SHOWN",
        b"SHOWN hunter22",
        b"PIN",
        b"PIN 1",
        b"PIN x hunter22",
        b"PIN 1 hunter%2",
        b"PIN 1 hunter%zz",
        b"CANCEL",
        b"READY one",
    ];
    for line in malformed {
        let error = parse_intent(line).err();
        assert!(error.is_some(), "accepted {line:?}");
        let text = error.map(|error| format!("{error:#}")).unwrap_or_default();
        assert!(!text.contains("hunter"), "{text}");
    }
}

#[test]
fn pins_have_a_length_limit() {
    assert!(pin_line(1, b"").is_err());
    assert!(pin_line(1, &[b'1'; 257]).is_err());
    let mut line = b"PIN 1 ".to_vec();
    line.extend_from_slice(&[b'1'; 257]);
    assert!(parse_intent(&line).is_err());
}

fn desk() -> SecurityKey {
    SecurityKey::named("Desk 5C NFC")
}

fn request() -> Request {
    Request::Sign {
        namespace: "git".to_owned(),
        by: None,
        from: None,
    }
}

/// One state of every kind.
fn every_state() -> Vec<State> {
    let mut states = asking_states();
    states.extend(other_states());
    states
}

/// The states that ask the user for something.
fn asking_states() -> Vec<State> {
    vec![
        State::Finding {
            key: key(),
            request: request(),
            security_key: None,
        },
        State::AnyKey {
            keys: vec![key()],
            security_keys: vec![desk()],
            holders: Vec::new(),
            request: Some(request()),
            wait: Some(Wait {
                total_ms: 120_000,
                left_ms: 120_000,
            }),
        },
        State::Select {
            key: Some(key()),
            devices: 2,
            timeout_ms: 30_000,
            security_keys: Vec::new(),
            request: None,
        },
        State::Pin {
            key: key(),
            request: request(),
            security_key: Some(desk()),
            mistake: None,
            grant: None,
            warning: None,
        },
        State::LoadPin {
            security_key: Some(desk()),
            mistake: None,
        },
        State::Touch {
            key: key(),
            request: request(),
            security_key: Some(desk()),
            timeout_ms: 15_000,
            again: false,
            grant: None,
            warning: None,
        },
        State::Pair {
            security_key: Some(desk()),
            timeout_ms: 15_000,
        },
    ]
}

/// The states that only tell.
fn other_states() -> Vec<State> {
    vec![
        State::Signed {
            key: key(),
            request: request(),
            security_key: None,
            grant: None,
        },
        State::Loaded {
            derived_keys: 2,
            age_identities: 1,
            security_key: Some(desk()),
            keys: vec![key()],
        },
        State::WrongKey {
            key: key(),
            security_key: Some(desk()),
            other: None,
            request: None,
            wait: Some(Wait {
                total_ms: 120_000,
                left_ms: 74_000,
            }),
        },
        State::NoKey {
            key: Some(key()),
            security_key: None,
            request: None,
            wait: None,
        },
        State::Replug {
            key: Some(key()),
            security_key: Some(desk()),
            tries_left: Some(5),
            request: None,
            step: ReplugStep::PlugIn,
            wait: Some(Wait::of(Duration::from_secs(60), Duration::from_secs(41))),
        },
        State::Locked {
            key: None,
            security_key: Some(desk()),
            request: None,
        },
        State::NewPin {
            key: None,
            security_key: Some(desk()),
            request: None,
        },
        State::Timeout {
            key: Some(key()),
            security_key: Some(desk()),
            request: None,
        },
        State::Failed {
            key: Some(key()),
            security_key: Some(desk()),
            reason: Failure::Unplugged,
            request: None,
            named: None,
            used_up: None,
        },
    ]
}

#[test]
fn state_names_are_the_ones_on_the_wire() -> Result<()> {
    let states = every_state();
    ensure!(states.len() == 16, "a state is missing from the test");
    for state in states {
        let name = state.name();
        let text = String::from_utf8(encode_message(&Message::Show {
            seq: 1,
            waiting: Vec::new(),
            state: Box::new(state),
        })?)?;
        ensure!(
            text.contains(&format!(r#""name":"{name}""#)),
            "{name}: {text}"
        );
    }
    Ok(())
}

/// The last state of a request says how it ended; the others ask or wait.
/// A popup that held one of the others back shows nothing of it once the
/// agent closed it.
#[test]
fn the_states_that_end_a_request() -> Result<()> {
    let ending: Vec<&str> = every_state()
        .iter()
        .filter(|state| state.ends_request())
        .map(State::name)
        .collect();
    // The `replug` there is waited for: it goes on (see below).
    ensure!(
        ending == ["signed", "loaded", "locked", "new-pin", "failed"],
        "{ending:?}"
    );
    Ok(())
}

/// Esc ends the request on every state but `pair`, where it declines
/// pairing and the request goes on: a popup leaves at once only then.
#[test]
fn cancelling_ends_the_request_but_on_pair() -> Result<()> {
    let going_on: Vec<&str> = every_state()
        .iter()
        .filter(|state| !state.cancel_ends_request())
        .map(State::name)
        .collect();
    ensure!(going_on == ["pair"], "{going_on:?}");
    Ok(())
}

#[test]
fn any_key_says_what_for_unless_the_agent_doesnt() -> Result<()> {
    let line = |request: &str| {
        format!(
            r#"{{"type":"show","seq":1,"waiting":[],"state":{{"name":"any-key","keys":[],"security_keys":[]{request}}}}}"#
        )
    };
    let any_key = |request| Message::Show {
        seq: 1,
        waiting: Vec::new(),
        state: Box::new(State::AnyKey {
            keys: Vec::new(),
            security_keys: Vec::new(),
            holders: Vec::new(),
            request,
            wait: None,
        }),
    };
    let signature = Request::Sign {
        namespace: "git".to_owned(),
        by: None,
        from: None,
    };
    let said = line(r#","request":{"kind":"sign","namespace":"git"}"#);
    ensure!(decode_message(&said)? == any_key(Some(signature.clone())));
    ensure!(String::from_utf8(encode_message(&any_key(Some(signature)))?)?.trim_end() == said);
    // Without it, nothing is said and nothing is sent.
    ensure!(decode_message(&line(""))? == any_key(None));
    ensure!(String::from_utf8(encode_message(&any_key(None))?)?.trim_end() == line(""));
    Ok(())
}

#[test]
fn waiting_states_say_what_for_and_whose_name_a_key_has() -> Result<()> {
    let line = |security_key: &str, request: &str| {
        format!(
            r#"{{"type":"show","seq":3,"waiting":[],"state":{{"name":"timeout","key":null,"security_key":{{"name":"Desk 5C NFC","serial":12345678{security_key}}}{request}}}}}"#
        )
    };
    let timeout = |own_name, request| Message::Show {
        seq: 3,
        waiting: Vec::new(),
        state: Box::new(State::Timeout {
            key: None,
            security_key: Some(SecurityKey {
                serial: Some(12_345_678),
                own_name,
                ..SecurityKey::named("Desk 5C NFC")
            }),
            request,
        }),
    };
    let said = line(
        r#","own_name":true"#,
        r#","request":{"kind":"sign","namespace":"git"}"#,
    );
    let signature = Request::Sign {
        namespace: "git".to_owned(),
        by: None,
        from: None,
    };
    ensure!(decode_message(&said)? == timeout(true, Some(signature.clone())));
    ensure!(
        String::from_utf8(encode_message(&timeout(true, Some(signature)))?)?.trim_end() == said
    );
    // An older agent says neither: a name that isn't the user's, no request.
    ensure!(decode_message(&line("", ""))? == timeout(false, None));
    ensure!(String::from_utf8(encode_message(&timeout(false, None))?)?.trim_end() == line("", ""));
    Ok(())
}

#[test]
fn signed_names_the_security_key_unless_the_agent_doesnt() -> Result<()> {
    let line = |security_key: &str| {
        format!(
            r#"{{"type":"show","seq":4,"waiting":[],"state":{{"name":"signed","key":{{"emoji":"🦊","label":"github-work","fingerprint":"SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ"}},"request":{{"kind":"sign","namespace":"git"}}{security_key}}}}}"#
        )
    };
    let signed = |security_key| Message::Show {
        seq: 4,
        waiting: Vec::new(),
        state: Box::new(State::Signed {
            key: key(),
            request: Request::Sign {
                namespace: "git".to_owned(),
                by: None,
                from: None,
            },
            security_key,
            grant: None,
        }),
    };
    let said = line(r#","security_key":{"name":"Desk 5C NFC"}"#);
    ensure!(decode_message(&said)? == signed(Some(desk())));
    ensure!(String::from_utf8(encode_message(&signed(Some(desk())))?)?.trim_end() == said);
    ensure!(decode_message(&line(""))? == signed(None));
    Ok(())
}

/// A `failed` state with `reason`, as the agent would send it.
fn failed_line(reason: &str) -> String {
    format!(
        r#"{{"type":"show","seq":2,"waiting":[],"state":{{"name":"failed","key":null,"security_key":null,"reason":"{reason}"}}}}"#
    )
}

#[test]
fn failure_reasons_have_their_names_on_the_wire() -> Result<()> {
    for (reason, name) in [
        (Failure::Unplugged, "unplugged"),
        (Failure::Refused, "refused"),
        (Failure::NotOnKey, "not-on-key"),
        (Failure::NoPin, "no-pin"),
        (Failure::NotPluggedIn, "not-plugged-in"),
        (Failure::NotReplugged, "not-replugged"),
        (Failure::Duplicate, "duplicate"),
        (Failure::Unrecognized, "unrecognized"),
        (Failure::NotForIdentity, "not-for-identity"),
        (Failure::AnotherIdentity, "another-identity"),
        (Failure::NoCredential, "no-credential"),
        (Failure::OtherSecurityKey, "other-security-key"),
        (Failure::AnswerChanged, "answer-changed"),
        (Failure::TpmOtherKey, "tpm-other-key"),
        (Failure::BatchUsedUp, "batch-used-up"),
        (Failure::TpmUnavailable, "tpm-unavailable"),
        (Failure::BootStateChanged, "boot-state-changed"),
        (Failure::NoRoom, "no-room"),
        (Failure::Other, "other"),
    ] {
        let state = State::Failed {
            key: None,
            security_key: None,
            reason,
            request: None,
            named: None,
            used_up: None,
        };
        let message = Message::Show {
            seq: 2,
            waiting: Vec::new(),
            state: Box::new(state),
        };
        ensure!(
            String::from_utf8(encode_message(&message)?)?.trim_end() == failed_line(name),
            "{name}"
        );
        ensure!(decode_message(&failed_line(name))? == message, "{name}");
    }
    Ok(())
}

#[test]
fn an_unknown_failure_reason_is_shown_as_other() -> Result<()> {
    let Message::Show { state, .. } = decode_message(&failed_line("from-a-newer-agent"))? else {
        bail!("not a show message");
    };
    ensure!(
        matches!(
            *state,
            State::Failed {
                reason: Failure::Other,
                ..
            }
        ),
        "{state:?}"
    );
    Ok(())
}

#[test]
fn a_decryption_says_who_asks() -> Result<()> {
    let identity = Key {
        emoji: None,
        label: "age identity".to_owned(),
        fingerprint: "age1pq1x34nzs…fzv49zc0k".to_owned(),
        kind: None,
    };
    let requesters = [
        (
            Requester::Program {
                name: Some("agenix".to_owned()),
                file: None,
                directory: None,
                command: None,
            },
            r#""by":{"kind":"program","name":"agenix"}"#,
        ),
        (
            Requester::Program {
                name: None,
                file: None,
                directory: None,
                command: None,
            },
            r#""by":{"kind":"program","name":null}"#,
        ),
        (
            Requester::Forwarded {
                host: Host::Unverified,
                via: None,
                further: Vec::new(),
            },
            r#""by":{"kind":"forwarded","host":{"kind":"unverified"},"via":null}"#,
        ),
        (
            Requester::Forwarded {
                host: Host::HostKey {
                    fingerprint: "SHA256:target".to_owned(),
                },
                via: Some(Host::HostKey {
                    fingerprint: "SHA256:jump".to_owned(),
                }),
                further: Vec::new(),
            },
            r#""via":{"kind":"host-key","fingerprint":"SHA256:jump"}"#,
        ),
    ];
    for (by, expected) in requesters {
        let message = Message::Show {
            seq: 1,
            waiting: Vec::new(),
            state: Box::new(State::Touch {
                key: identity.clone(),
                request: Request::Decrypt { by },
                security_key: None,
                timeout_ms: 15_000,
                again: false,
                grant: None,
                warning: None,
            }),
        };
        let text = String::from_utf8(encode_message(&message)?)?;
        ensure!(text.contains(r#""kind":"decrypt""#), "{text}");
        ensure!(text.contains(expected), "{text}");
        ensure!(decode_message(text.trim_end())? == message);
    }
    Ok(())
}

#[test]
fn creating_an_identity_is_a_request_kind_of_its_own() -> Result<()> {
    let message = Message::Show {
        seq: 1,
        waiting: Vec::new(),
        state: Box::new(State::Signed {
            key: key(),
            request: Request::Create {
                finish: None,
                command: None,
            },
            security_key: None,
            grant: None,
        }),
    };
    let text = String::from_utf8(encode_message(&message)?)?;
    ensure!(text.contains(r#""request":{"kind":"create"}"#), "{text}");
    ensure!(decode_message(text.trim_end())? == message);
    Ok(())
}

/// Who asks for a signature is sent with what is signed, only what is
/// known of it, and not at all when nothing is.
#[test]
fn who_asks_goes_with_the_request_when_known() -> Result<()> {
    let sign = |by| Request::Sign {
        namespace: "git".to_owned(),
        by,
        from: None,
    };
    let text = serde_json::to_string(&sign(None))?;
    ensure!(text == r#"{"kind":"sign","namespace":"git"}"#, "{text}");
    let caller = Caller {
        program: "git".to_owned(),
        directory: Some("~/projects/skagent".to_owned()),
        ..Caller::default()
    };
    let text = serde_json::to_string(&sign(Some(caller.clone())))?;
    ensure!(
        text == r#"{"kind":"sign","namespace":"git","by":{"program":"git","directory":"~/projects/skagent"}}"#,
        "{text}"
    );
    ensure!(serde_json::from_str::<Request>(&text)? == sign(Some(caller)));
    Ok(())
}

#[test]
fn a_failure_says_what_was_asked_unless_it_was_loading() -> Result<()> {
    let failed = |request| Message::Show {
        seq: 2,
        waiting: Vec::new(),
        state: Box::new(State::Failed {
            key: None,
            security_key: None,
            reason: Failure::Refused,
            request,
            named: None,
            used_up: None,
        }),
    };
    // Nothing more on the wire without one: an older agent's failure reads
    // the same.
    ensure!(
        String::from_utf8(encode_message(&failed(None))?)?.trim_end() == failed_line("refused")
    );
    let decryption = failed(Some(Request::Decrypt {
        by: Requester::Program {
            name: None,
            file: None,
            directory: None,
            command: None,
        },
    }));
    let text = String::from_utf8(encode_message(&decryption)?)?;
    ensure!(
        text.contains(r#""request":{"kind":"decrypt","by":{"kind":"program","name":null}}"#),
        "{text}"
    );
    ensure!(decode_message(text.trim_end())? == decryption);
    Ok(())
}

#[test]
fn a_security_keys_model_is_optional() -> Result<()> {
    let named = |model: Option<&str>| SecurityKey {
        name: "Desk 5C NFC".to_owned(),
        model: model.map(str::to_owned),
        serial: None,
        own_name: false,
        emoji: None,
    };
    let with = serde_json::to_string(&named(Some("YubiKey 5C NFC")))?;
    ensure!(
        with == r#"{"name":"Desk 5C NFC","model":"YubiKey 5C NFC"}"#,
        "{with}"
    );
    ensure!(serde_json::from_str::<SecurityKey>(&with)? == named(Some("YubiKey 5C NFC")));
    // Not sent without one, and not needed from an agent that doesn't say.
    let without = serde_json::to_string(&named(None))?;
    ensure!(without == r#"{"name":"Desk 5C NFC"}"#, "{without}");
    ensure!(serde_json::from_str::<SecurityKey>(&without)? == named(None));
    Ok(())
}

#[test]
fn a_selection_names_the_security_keys_that_blink() -> Result<()> {
    let select = |security_keys| State::Select {
        key: None,
        devices: 2,
        timeout_ms: 30_000,
        security_keys,
        request: None,
    };
    let named = select(vec![
        Some(SecurityKey {
            name: "Desk 5C NFC".to_owned(),
            model: Some("YubiKey 5C NFC".to_owned()),
            serial: None,
            own_name: false,
            emoji: None,
        }),
        None,
    ]);
    let text = serde_json::to_string(&named)?;
    ensure!(
        text.contains(r#""security_keys":[{"name":"Desk 5C NFC","model":"YubiKey 5C NFC"},null]"#),
        "{text}"
    );
    ensure!(serde_json::from_str::<State>(&text)? == named);
    // From an agent that doesn't say, nothing.
    let unnamed = serde_json::to_string(&select(Vec::new()))?;
    ensure!(!unnamed.contains("security_keys"), "{unnamed}");
    ensure!(serde_json::from_str::<State>(&unnamed)? == select(Vec::new()));
    Ok(())
}

#[test]
fn what_v6_draws_is_optional_on_the_wire() -> Result<()> {
    // A YubiKey without a name of its own: its serial apart, its emoji.
    let unnamed = SecurityKey {
        name: "YubiKey 41 183 222".to_owned(),
        model: Some("YubiKey 5C NFC".to_owned()),
        serial: Some(41_183_222),
        own_name: false,
        emoji: Some("🦊".to_owned()),
    };
    let text = serde_json::to_string(&unnamed)?;
    ensure!(
        text == r#"{"name":"YubiKey 41 183 222","model":"YubiKey 5C NFC","serial":41183222,"emoji":"🦊"}"#,
        "{text}"
    );
    ensure!(serde_json::from_str::<SecurityKey>(&text)? == unnamed);
    // The security key at `finding`, the holders of `any-key`, a host's
    // others: absent from an agent that doesn't say.
    let finding = serde_json::from_str::<State>(
        r#"{"name":"finding","key":{"emoji":null,"label":"x","fingerprint":""},"request":{"kind":"create"}}"#,
    )?;
    ensure!(matches!(
        finding,
        State::Finding {
            security_key: None,
            ..
        }
    ));
    let any = serde_json::from_str::<State>(r#"{"name":"any-key","keys":[],"security_keys":[]}"#)?;
    ensure!(matches!(any, State::AnyKey { ref holders, wait: None, .. } if holders.is_empty()));
    let host = serde_json::from_str::<Host>(r#"{"kind":"named","name":"web1"}"#)?;
    ensure!(
        host == Host::Named {
            name: "web1".to_owned(),
            others: 0
        }
    );
    let shared = Host::Named {
        name: "web1".to_owned(),
        others: 2,
    };
    ensure!(serde_json::to_string(&shared)? == r#"{"kind":"named","name":"web1","others":2}"#);
    ensure!(serde_json::to_string(&host)? == r#"{"kind":"named","name":"web1"}"#);
    Ok(())
}

/// The command a request comes from travels as words, its wrappers apart,
/// and an agent that doesn't say leaves it out.
#[test]
fn the_command_line_travels_word_by_word() -> Result<()> {
    use skagent_popup::CommandLine;
    let caller = Caller {
        program: "ssh".to_owned(),
        command: Some(CommandLine {
            wrappers: vec!["timeout".to_owned(), "40".to_owned()],
            words: ["ssh", "build01", "sudo", "nixos-rebuild", "switch"]
                .map(str::to_owned)
                .to_vec(),
        }),
        ..Caller::default()
    };
    let text = serde_json::to_string(&caller)?;
    ensure!(
        text.contains(
            r#""command":{"wrappers":["timeout","40"],"words":["ssh","build01","sudo","nixos-rebuild","switch"]}"#
        ),
        "{text}"
    );
    ensure!(serde_json::from_str::<Caller>(&text)? == caller);
    let bare: Caller = serde_json::from_str(r#"{"program":"ssh"}"#)?;
    ensure!(bare.command.is_none());
    let plain: CommandLine = serde_json::from_str(r#"{"words":["git","push"]}"#)?;
    ensure!(plain.wrappers.is_empty() && plain.words == ["git", "push"]);
    Ok(())
}

/// Every host a request was forwarded through travels after the first, and
/// an agent that doesn't say leaves them out.
#[test]
fn the_hosts_after_the_first_travel_in_order() -> Result<()> {
    let named = |name: &str| Host::Named {
        name: name.to_owned(),
        others: 0,
    };
    let login = Request::Login {
        user: "root".to_owned(),
        host: named("target"),
        via: Some(named("jump")),
        further: vec![named("bastion"), Host::Unverified],
        by: None,
    };
    let text = serde_json::to_string(&login)?;
    ensure!(
        text.contains(r#""further":[{"kind":"named","name":"bastion"},{"kind":"unverified"}]"#),
        "{text}"
    );
    ensure!(serde_json::from_str::<Request>(&text)? == login);
    let older: Request = serde_json::from_str(
        r#"{"kind":"decrypt","by":{"kind":"forwarded","host":{"kind":"unverified"},"via":null}}"#,
    )?;
    ensure!(
        matches!(older, Request::Decrypt { by: Requester::Forwarded { further, .. } } if further.is_empty())
    );
    Ok(())
}

#[test]
fn a_wait_says_how_long_it_lasts_and_what_is_left() -> Result<()> {
    let line = r#"{"name":"no-key","key":null,"security_key":null,"wait":{"total_ms":120000,"left_ms":74000}}"#;
    let state = State::NoKey {
        key: None,
        security_key: None,
        request: None,
        wait: Some(Wait {
            total_ms: 120_000,
            left_ms: 74_000,
        }),
    };
    ensure!(serde_json::from_str::<State>(line)? == state);
    ensure!(serde_json::to_string(&state)? == line);
    // Absent from an agent that doesn't say.
    let without =
        serde_json::from_str::<State>(r#"{"name":"no-key","key":null,"security_key":null}"#)?;
    ensure!(matches!(without, State::NoKey { wait: None, .. }));
    // What is left never exceeds the whole, and neither overflows.
    let wait = Wait::of(Duration::from_secs(120), Duration::from_secs(200));
    ensure!(
        wait.left_ms == 120_000 && wait.total_ms == 120_000,
        "{wait:?}"
    );
    let longest = Wait::of(Duration::MAX, Duration::from_millis(1));
    ensure!(
        longest.total_ms == u64::MAX && longest.left_ms == 1,
        "{longest:?}"
    );
    Ok(())
}

/// The line of `message`, without its newline.
fn line_of(message: &Message) -> Result<String> {
    Ok(String::from_utf8(encode_message(message)?)?
        .trim_end()
        .to_owned())
}

fn show(state: State) -> Message {
    Message::Show {
        seq: 4,
        waiting: Vec::new(),
        state: Box::new(state),
    }
}

fn login() -> Request {
    Request::Login {
        user: "git".to_owned(),
        host: Host::Named {
            name: "github.com".to_owned(),
            others: 0,
        },
        via: None,
        further: Vec::new(),
        by: None,
    }
}

fn words(words: &[&str]) -> CommandLine {
    CommandLine {
        wrappers: Vec::new(),
        words: words.iter().map(|word| (*word).to_owned()).collect(),
    }
}

/// Version 5 is what a popup has to speak to be shown grants (4) and a
/// wait for a reinsertion, which an older one would take for the end.
#[test]
fn the_version_that_waits_for_a_reinsertion_is_5() -> Result<()> {
    ensure!(VERSION == 5, "{VERSION}");
    ensure!(ready_line() == "READY 5\n", "{}", ready_line());
    Ok(())
}

/// A reinsertion the agent waits for moves on by itself, step by step: it
/// doesn't end the request, and Esc does. One it doesn't wait for (no
/// `wait`) ends the request, as before; its step defaults to unplugging.
#[test]
fn a_reinsertion_waited_for_goes_on_and_one_not_waited_for_ends() -> Result<()> {
    let replug = |step, wait| State::Replug {
        key: None,
        security_key: None,
        tries_left: Some(5),
        request: None,
        step,
        wait,
    };
    let wait = Some(Wait::of(Duration::from_secs(60), Duration::from_secs(60)));
    for step in [ReplugStep::Unplug, ReplugStep::PlugIn] {
        let state = replug(step, wait);
        ensure!(!state.ends_request() && state.cancel_ends_request() && !state.stays());
    }
    ensure!(replug(ReplugStep::Unplug, None).ends_request());
    let line = r#"{"type":"show","seq":3,"waiting":[],"state":{"name":"replug","key":null,"security_key":null,"tries_left":5,"step":"plug-in","wait":{"total_ms":60000,"left_ms":60000}}}"#;
    let message = Message::Show {
        seq: 3,
        waiting: Vec::new(),
        state: Box::new(replug(ReplugStep::PlugIn, wait)),
    };
    ensure!(String::from_utf8(encode_message(&message)?)?.trim_end() == line);
    // An agent before version 5 sent neither.
    let old = r#"{"type":"show","seq":3,"waiting":[],"state":{"name":"replug","key":null,"security_key":null,"tries_left":5}}"#;
    let Message::Show { state, .. } = decode_message(old)? else {
        bail!("not a show message");
    };
    ensure!(*state == replug(ReplugStep::Unplug, None));
    Ok(())
}

/// The PIN asked again after a reinsertion says the tries left without a
/// wrong PIN; a wrong PIN's mistake says nothing of it on the wire.
#[test]
fn a_pin_after_a_reinsertion_is_no_wrong_pin() -> Result<()> {
    ensure!(serde_json::to_string(&Mistake::wrong(6))? == r#"{"tries_left":6}"#);
    let replugged = Mistake {
        tries_left: 5,
        replugged: true,
    };
    ensure!(serde_json::to_string(&replugged)? == r#"{"tries_left":5,"replugged":true}"#);
    ensure!(serde_json::from_str::<Mistake>(r#"{"tries_left":6}"#)? == Mistake::wrong(6));
    Ok(())
}

/// What agreeing also grants goes with the PIN, the touch and the result,
/// with its scope and how long it lasts; nothing of it when there is none.
#[test]
fn a_grant_goes_with_the_pin_the_touch_and_the_result() -> Result<()> {
    let grant = Grant {
        what: Granted::NoTouch {
            scope: Scope {
                logins: true,
                signatures: true,
                forwarded: false,
            },
        },
        lasts_ms: 3_600_000,
    };
    let wire = r#""grant":{"what":{"kind":"no-touch","scope":{"logins":true,"signatures":true}},"lasts_ms":3600000}"#;
    for state in [
        State::Pin {
            key: key(),
            request: login(),
            security_key: None,
            mistake: None,
            grant: Some(grant.clone()),
            warning: None,
        },
        State::Touch {
            key: key(),
            request: login(),
            security_key: None,
            timeout_ms: 28_000,
            again: false,
            grant: Some(grant.clone()),
            warning: None,
        },
        State::Signed {
            key: key(),
            request: login(),
            security_key: None,
            grant: Some(grant.clone()),
        },
    ] {
        let message = show(state);
        let line = line_of(&message)?;
        ensure!(line.contains(wire), "{line}");
        ensure!(!line.contains("warning"), "{line}");
        ensure!(decode_message(&line)? == message, "{line}");
    }
    let without = show(State::Signed {
        key: key(),
        request: login(),
        security_key: None,
        grant: None,
    });
    let line = line_of(&without)?;
    ensure!(!line.contains("grant"), "{line}");
    ensure!(decode_message(&line)? == without, "{line}");
    Ok(())
}

/// An unlock says what it covers and whether it lasts unplugged; forwarded
/// requests are named only where they are in it.
#[test]
fn an_unlock_says_whether_it_lasts_unplugged() -> Result<()> {
    for (detached, forwarded, wire) in [
        (
            false,
            false,
            r#"{"what":{"kind":"unlock","scope":{"logins":true}},"lasts_ms":60000}"#,
        ),
        (
            true,
            true,
            r#"{"what":{"kind":"unlock","scope":{"logins":true,"forwarded":true},"detached":true},"lasts_ms":60000}"#,
        ),
    ] {
        let grant = Grant {
            what: Granted::Unlock {
                scope: Scope {
                    logins: true,
                    signatures: false,
                    forwarded,
                },
                detached,
            },
            lasts_ms: 60_000,
        };
        let message = show(State::Touch {
            key: key(),
            request: Request::Unlock {
                command: Some(words(&["skagent", "ssh", "unlock", "work laptop"])),
            },
            security_key: None,
            timeout_ms: 28_000,
            again: false,
            grant: Some(grant),
            warning: None,
        });
        let line = line_of(&message)?;
        ensure!(line.contains(wire), "{line}");
        ensure!(
            line.contains(r#""request":{"kind":"unlock","command":{"words":["skagent","ssh","unlock","work laptop"]}}"#),
            "{line}"
        );
        ensure!(decode_message(&line)? == message, "{line}");
    }
    Ok(())
}

/// A batch's grant names what it does without a touch, how many at most,
/// and its command.
#[test]
fn a_batch_names_what_it_does_how_many_and_its_command() -> Result<()> {
    for (of, at_most, wire) in [
        (
            Batched::Signatures {
                scope: Scope {
                    logins: true,
                    ..Scope::default()
                },
            },
            Some(50),
            r#"{"what":{"kind":"batch","of":{"kind":"signatures","scope":{"logins":true}},"at_most":50,"command":{"words":["ansible-playbook","site.yml"]}},"lasts_ms":600000}"#,
        ),
        (
            Batched::Files,
            None,
            r#"{"what":{"kind":"batch","of":{"kind":"files"},"command":{"words":["ansible-playbook","site.yml"]}},"lasts_ms":600000}"#,
        ),
    ] {
        let message = show(State::Pin {
            key: key(),
            request: login(),
            security_key: None,
            mistake: None,
            grant: Some(Grant {
                what: Granted::Batch {
                    of,
                    at_most,
                    command: words(&["ansible-playbook", "site.yml"]),
                },
                lasts_ms: 600_000,
            }),
            warning: None,
        });
        let line = line_of(&message)?;
        ensure!(line.contains(wire), "{line}");
        ensure!(decode_message(&line)? == message, "{line}");
    }
    Ok(())
}

/// A remote host using an unlocked key is a warning on the PIN and the
/// touch, not a grant.
#[test]
fn a_warning_goes_with_the_pin_and_the_touch() -> Result<()> {
    let message = show(State::Pin {
        key: key(),
        request: login(),
        security_key: None,
        mistake: None,
        grant: None,
        warning: Some(Warning::RemoteUsesUnlocked),
    });
    let line = line_of(&message)?;
    ensure!(
        line.contains(r#""warning":"remote-uses-unlocked""#),
        "{line}"
    );
    ensure!(!line.contains("grant"), "{line}");
    ensure!(decode_message(&line)? == message, "{line}");
    Ok(())
}

/// A failure names the security key that was asked for where another one
/// came, and the batch whose number was reached.
#[test]
fn a_failure_names_the_key_asked_for_and_the_batch_used_up() -> Result<()> {
    let message = show(State::Failed {
        key: Some(key()),
        security_key: Some(desk()),
        reason: Failure::BatchUsedUp,
        request: Some(login()),
        named: Some(SecurityKey::named("test key two")),
        used_up: Some(UsedUp {
            of: Counted::Signatures,
            count: 3,
            command: words(&["ansible-playbook", "site.yml"]),
        }),
    });
    let line = line_of(&message)?;
    ensure!(
        line.contains(r#""named":{"name":"test key two"}"#),
        "{line}"
    );
    ensure!(
        line.contains(r#""used_up":{"of":"signatures","count":3,"command":{"words":["ansible-playbook","site.yml"]}}"#),
        "{line}"
    );
    ensure!(decode_message(&line)? == message, "{line}");
    Ok(())
}

/// A key's kind is optional; where it is sent, the marks are there only
/// when set.
#[test]
fn a_key_says_its_kind_where_the_agent_knows_it() -> Result<()> {
    let kind = KeyKind {
        algorithm: "ssh-mldsa44-ed25519".to_owned(),
        post_quantum: true,
        this_machine: true,
        any_boot: false,
        touch: Some(TouchPolicy::UnlockedDetached),
    };
    let message = Message::Queue {
        waiting: vec![Queued {
            key: Some(Key {
                kind: Some(kind),
                ..key()
            }),
        }],
    };
    let line = line_of(&message)?;
    ensure!(
        line.contains(r#""kind":{"algorithm":"ssh-mldsa44-ed25519","post_quantum":true,"this_machine":true,"touch":"unlocked-detached"}"#),
        "{line}"
    );
    ensure!(decode_message(&line)? == message, "{line}");
    let plain = Message::Queue {
        waiting: vec![Queued {
            key: Some(Key {
                kind: Some(KeyKind {
                    algorithm: "sk-ssh-ed25519@openssh.com".to_owned(),
                    post_quantum: false,
                    this_machine: false,
                    any_boot: false,
                    touch: None,
                }),
                ..key()
            }),
        }],
    };
    let line = line_of(&plain)?;
    ensure!(
        line.contains(r#""kind":{"algorithm":"sk-ssh-ed25519@openssh.com"}"#),
        "{line}"
    );
    ensure!(decode_message(&line)? == plain, "{line}");
    // Of this machine in any boot.
    let any_boot = Message::Queue {
        waiting: vec![Queued {
            key: Some(Key {
                kind: Some(KeyKind {
                    algorithm: "ssh-ed25519".to_owned(),
                    post_quantum: false,
                    this_machine: true,
                    any_boot: true,
                    touch: Some(TouchPolicy::EverySignature),
                }),
                ..key()
            }),
        }],
    };
    let line = line_of(&any_boot)?;
    ensure!(
        line.contains(r#""this_machine":true,"any_boot":true,"touch":"every-signature""#),
        "{line}"
    );
    ensure!(decode_message(&line)? == any_boot, "{line}");
    Ok(())
}

/// Finishing an identity a missed touch left is creating one that says so;
/// the requests that make keys carry the command the user ran.
#[test]
fn finishing_an_identity_is_creating_one_that_says_so() -> Result<()> {
    let message = show(State::Touch {
        key: key(),
        request: Request::Create {
            finish: Some(true),
            command: Some(words(&["skagent", "age", "new"])),
        },
        security_key: Some(desk()),
        timeout_ms: 28_000,
        again: false,
        grant: None,
        warning: None,
    });
    let line = line_of(&message)?;
    ensure!(
        line.contains(r#""request":{"kind":"create","finish":true,"command":{"words":["skagent","age","new"]}}"#),
        "{line}"
    );
    ensure!(decode_message(&line)? == message, "{line}");
    let Message::Show { state, .. } = decode_message(
        r#"{"type":"show","seq":1,"waiting":[],"state":{"name":"finding","key":{"emoji":null,"label":"x","fingerprint":""},"request":{"kind":"create-ssh-key"}}}"#,
    )?
    else {
        bail!("not a show message");
    };
    ensure!(
        matches!(
            *state,
            State::Finding {
                request: Request::CreateSshKey { command: None },
                ..
            }
        ),
        "{state:?}"
    );
    Ok(())
}

/// A failure the user has to act on stays until closed, and so do a locked
/// PIN and one to change; those a retry fixes, and results, close by
/// themselves.
#[test]
fn what_the_user_has_to_act_on_stays() -> Result<()> {
    let failed = |reason| State::Failed {
        key: None,
        security_key: None,
        reason,
        request: None,
        named: None,
        used_up: None,
    };
    for reason in [
        Failure::NoCredential,
        Failure::OtherSecurityKey,
        Failure::AnswerChanged,
        Failure::TpmOtherKey,
        Failure::BatchUsedUp,
        Failure::TpmUnavailable,
        Failure::BootStateChanged,
    ] {
        ensure!(reason.to_act_on() && failed(reason).stays(), "{reason:?}");
    }
    for reason in [
        Failure::Unplugged,
        Failure::Refused,
        Failure::NotOnKey,
        Failure::NoPin,
        Failure::NotPluggedIn,
        Failure::NotReplugged,
        Failure::Duplicate,
        Failure::Unrecognized,
        Failure::NotForIdentity,
        Failure::AnotherIdentity,
        Failure::NoRoom,
        Failure::Other,
    ] {
        ensure!(!reason.to_act_on() && !failed(reason).stays(), "{reason:?}");
    }
    ensure!(
        State::Locked {
            key: None,
            security_key: Some(desk()),
            request: None,
        }
        .stays()
    );
    ensure!(
        State::NewPin {
            key: None,
            security_key: Some(desk()),
            request: None,
        }
        .stays()
    );
    ensure!(
        !every_state()
            .iter()
            .any(|state| matches!(state, State::Signed { .. }) && state.stays())
    );
    Ok(())
}

/// A popup whose window couldn't grow for the card says so for the state,
/// which it never says it shows.
#[test]
fn no_room_is_an_answer_of_its_own() -> Result<()> {
    ensure!(skagent_popup::no_room_line(7) == "NOROOM 7\n");
    ensure!(matches!(
        parse_intent(b"NOROOM 7")?,
        Intent::NoRoom { seq: 7 }
    ));
    ensure!(parse_intent(b"NOROOM").is_err());
    Ok(())
}

/// Before the PIN, whether an age identity is created or finished isn't
/// known: absent then, said once it is.
#[test]
fn an_identity_is_set_up_before_it_is_known_which() -> Result<()> {
    for (finish, wire) in [
        (None, r#""request":{"kind":"create"}"#),
        (Some(false), r#""request":{"kind":"create","finish":false}"#),
        (Some(true), r#""request":{"kind":"create","finish":true}"#),
    ] {
        let message = show(State::Signed {
            key: key(),
            request: Request::Create {
                finish,
                command: None,
            },
            security_key: None,
            grant: None,
        });
        let line = line_of(&message)?;
        ensure!(line.contains(wire), "{line}");
        ensure!(decode_message(&line)? == message, "{line}");
    }
    Ok(())
}
