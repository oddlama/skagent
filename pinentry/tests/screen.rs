//! What each screen says, by design v7: the headline with its one bold
//! target, who asked under it, the slot, the footer, Details and the card.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use skagent_pinentry::fixtures::{NAMES, fixture};
use skagent_pinentry::screen::{
    Badge, Close, Command, Field, Frame, Fuse, Glyph, Line, Look, NoteIcon, Picture, Ring, Screen,
    Slot, Tone, Value, about, article, card_hint, grouped_digits, line_text, no_widow, shell_word,
    text_of, wrong_pin,
};
use skagent_popup::{
    Caller, Failure, Forwarded, Host, Mistake, ReplugStep, Request, Requester, State, Wait,
};
use support::{
    agenix, commit, desk, git_commit, github, host_key, identity, key, login_to, named, nano,
    nitrokey, octopus, own, pin, push, ran, touch, unnamed,
};

fn headline(screen: &Screen) -> String {
    text_of(&screen.headline)
}

/// The words in bold: the target, or the amber warning.
fn bold(screen: &Screen) -> Vec<(Look, String)> {
    screen
        .headline
        .iter()
        .filter(|words| words.look != Look::Plain)
        .map(|words| (words.look, words.text.clone()))
        .collect()
}

fn command(screen: &Screen) -> Result<&Command> {
    match &screen.line {
        Some(Line::Command(command)) => Ok(command),
        line => bail!("no command: {line:?}"),
    }
}

fn plain(screen: &Screen) -> Result<(String, Tone)> {
    match &screen.line {
        Some(Line::Plain(plain)) => Ok((text_of(&plain.words), plain.tone)),
        line => bail!("no plain line: {line:?}"),
    }
}

fn slot_text(screen: &Screen) -> Result<String> {
    match &screen.slot {
        Slot::Touch { text, .. } | Slot::Plug { text, .. } | Slot::Looking { text } => {
            Ok(text.clone())
        }
        Slot::Pin { placeholder, .. } => Ok(placeholder.clone()),
        slot => bail!("no words in the slot: {slot:?}"),
    }
}

/// Without the characters that keep words together.
fn read(text: &str) -> String {
    text.replace('\u{a0}', " ")
}

fn labels(screen: &Screen) -> Vec<&'static str> {
    screen.details.iter().map(|detail| detail.label).collect()
}

fn detail<'screen>(screen: &'screen Screen, label: &str) -> Result<&'screen Value> {
    screen
        .details
        .iter()
        .find(|detail| detail.label == label)
        .map(|detail| &detail.value)
        .with_context(|| format!("no {label} in {:?}", labels(screen)))
}

#[test]
fn a_login_says_what_is_asked_who_asked_and_what_to_do() -> Result<()> {
    let screen = Screen::of(&pin(github()));
    ensure!(headline(&screen) == "Log in as git to github.com");
    // The host is the only bold text.
    ensure!(bold(&screen) == [(Look::Target, "github.com".to_owned())]);
    // The command as the user ran it, the program with what it does.
    let line = command(&screen)?;
    ensure!(line.program == "git push" && line.arguments == ["origin", "main"]);
    // No prompt for a login: the host tells it apart.
    ensure!(line.directory.is_none());
    ensure!(
        screen.slot
            == Slot::Pin {
                tone: Field::Normal,
                placeholder: "Desk 5C NFC PIN".to_owned(),
            }
    );
    let identity = screen.identity.as_ref().context("no identity")?;
    ensure!(identity.label == "github-work");
    ensure!(screen.close == Close::Cancel && screen.message.is_none());
    ensure!(screen.card.is_empty() && screen.has_details());
    Ok(())
}

#[test]
fn details_have_everything_whole_in_the_designs_order() -> Result<()> {
    let request = Request::Login {
        user: "git".to_owned(),
        host: named("github.com"),
        via: Some(named("jump.example.com")),
        further: Vec::new(),
        by: Some(Caller {
            directory: Some("~/projects/skagent".to_owned()),
            started_by: Some("code".to_owned()),
            ..push()
        }),
    };
    let screen = Screen::of(&pin(request));
    ensure!(
        labels(&screen)
            == [
                "Host",
                "User",
                "Via",
                "Command",
                "Directory",
                "Repository",
                "Started by",
                "SSH key",
                "Security key"
            ],
        "{:?}",
        labels(&screen)
    );
    ensure!(matches!(
        detail(&screen, "Host")?,
        Value::Noted { text, note, good: true } if text == "github.com" && note == "(known host)"
    ));
    ensure!(
        matches!(detail(&screen, "Command")?, Value::Command(command) if command.text() == "git push origin main")
    );
    let Value::Glyphed(_, security_key) = detail(&screen, "Security key")? else {
        bail!("the security key without its emoji");
    };
    ensure!(read(security_key) == "Desk 5C NFC, serial 41 183 222");
    Ok(())
}

#[test]
fn a_host_nobody_named_is_amber_and_its_fingerprint_goes_on_the_card() -> Result<()> {
    let screen = Screen::of(&pin(login_to(host_key())));
    ensure!(headline(&screen) == "Log in as git to an unknown host");
    ensure!(bold(&screen) == [(Look::Warning, "an unknown host".to_owned())]);
    ensure!(matches!(
        screen.slot,
        Slot::Pin {
            tone: Field::Warning,
            ..
        }
    ));
    let [fingerprint] = screen.card.as_slice() else {
        bail!("{:?}", screen.card);
    };
    // Whole, without its algorithm, which the label says.
    ensure!(fingerprint.whose.is_none() && fingerprint.algorithm == "SHA256");
    ensure!(fingerprint.hash == "+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU");
    // The touch looks twice too, ring and all.
    let screen = Screen::of(&touch(login_to(host_key()), Some(desk())));
    ensure!(matches!(screen.slot, Slot::Touch { warning: true, .. }));
    let Picture::One(tile) = &screen.picture else {
        bail!("not one picture");
    };
    ensure!(matches!(
        tile.frame,
        Frame::Ring {
            ring: Ring::Warning,
            ..
        }
    ));
    // An unverified session has no key to show.
    let screen = Screen::of(&pin(login_to(Host::Unverified)));
    ensure!(headline(&screen) == "Log in as git to an unverified host");
    ensure!(screen.card.is_empty());
    ensure!(matches!(
        screen.slot,
        Slot::Pin {
            tone: Field::Warning,
            ..
        }
    ));
    Ok(())
}

#[test]
fn two_unknown_hosts_put_two_fingerprints_on_the_card() -> Result<()> {
    let request = Request::Login {
        user: "root".to_owned(),
        host: Host::HostKey {
            fingerprint: "SHA256:Zx6RsvKWz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA".to_owned(),
        },
        via: Some(host_key()),
        further: Vec::new(),
        by: None,
    };
    let screen = Screen::of(&pin(request));
    ensure!(headline(&screen) == "Log in as root to an unknown host");
    let via = screen.via.as_ref().context("no hop")?;
    ensure!(text_of(&via.words) == "via another unknown host");
    let whose: Vec<Option<&str>> = screen
        .card
        .iter()
        .map(|card| card.whose.as_deref())
        .collect();
    ensure!(whose == [Some("Host"), Some("Jump host")], "{whose:?}");
    // A known host through an unknown one: the hop is what to look at.
    let request = Request::Login {
        user: "root".to_owned(),
        host: named("build01.prod.example.com"),
        via: Some(host_key()),
        further: Vec::new(),
        by: None,
    };
    let screen = Screen::of(&pin(request));
    ensure!(matches!(
        screen.slot,
        Slot::Pin {
            tone: Field::Warning,
            ..
        }
    ));
    // Labelled: it isn't the host's.
    let whose: Vec<Option<&str>> = screen
        .card
        .iter()
        .map(|card| card.whose.as_deref())
        .collect();
    ensure!(whose == [Some("Jump host")], "{whose:?}");
    let via = screen.via.as_ref().context("no hop")?;
    ensure!(text_of(&via.words) == "via an unknown host");
    Ok(())
}

/// Forwarded on and on: the line names the first host and counts the
/// rest, Details names every one in order, and the card has the key of each
/// one nobody named, by its place on the way.
#[test]
fn every_host_on_the_way_is_named_first_on_the_line_and_all_in_details() -> Result<()> {
    let request = |further| Request::Login {
        user: "root".to_owned(),
        host: named("build01.prod.example.com"),
        via: Some(named("jump.example.com")),
        further,
        by: None,
    };
    let known = Screen::of(&pin(request(vec![
        named("bastion.example.com"),
        named("db.example.com"),
    ])));
    let via = known.via.as_ref().context("no hop")?;
    ensure!(read(&text_of(&via.words)) == "via jump.example.com and 2 more");
    ensure!(via.words.iter().all(|words| words.look == Look::Plain));
    ensure!(known.card.is_empty());
    ensure!(matches!(
        known.slot,
        Slot::Pin {
            tone: Field::Normal,
            ..
        }
    ));
    let hops: Vec<(&str, String)> = known
        .details
        .iter()
        .filter(|detail| matches!(detail.label, "Via" | ""))
        .filter_map(|detail| match &detail.value {
            Value::Noted { text, .. } => Some((detail.label, text.clone())),
            _ => None,
        })
        .collect();
    ensure!(
        hops == [
            ("Via", "jump.example.com".to_owned()),
            ("", "bastion.example.com".to_owned()),
            ("", "db.example.com".to_owned()),
        ],
        "{hops:?}"
    );
    // One of the further hosts nobody named: the count is amber, the
    // request deserves a second look, its key is on the card by its place.
    let doubtful = Screen::of(&pin(request(vec![
        named("bastion.example.com"),
        host_key(),
    ])));
    let via = doubtful.via.as_ref().context("no hop")?;
    let more = via.words.last().context("no count")?;
    ensure!(read(&more.text) == "2 more" && more.look == Look::Warning);
    ensure!(matches!(
        doubtful.slot,
        Slot::Pin {
            tone: Field::Warning,
            ..
        }
    ));
    let whose: Vec<Option<&str>> = doubtful
        .card
        .iter()
        .map(|card| card.whose.as_deref())
        .collect();
    ensure!(whose == [Some("Jump host 3")], "{whose:?}");
    ensure!(card_hint(1, 0) == "Compare it with the one the host’s owner publishes.");
    ensure!(card_hint(3, 2).ends_with("2 more are in Details."));
    // The same for a decryption another machine asks for.
    let forwarded = Screen::of(&touch(
        Request::Decrypt {
            by: Requester::Forwarded {
                host: named("build01.prod.example.com"),
                via: Some(named("jump.example.com")),
                further: vec![named("bastion.example.com")],
            },
        },
        Some(desk()),
    ));
    let via = forwarded.via.as_ref().context("no hop")?;
    ensure!(read(&text_of(&via.words)) == "via jump.example.com and 1 more");
    Ok(())
}

/// The card under the popup has the keys of hosts nobody named; Details has
/// those in short, and whole only a key the card has no room for.
#[test]
fn details_shorten_the_keys_on_the_card() -> Result<()> {
    let unknown = |hash: &str| Host::HostKey {
        fingerprint: format!("SHA256:{hash}"),
    };
    let many = Screen::of(&pin(Request::Login {
        user: "root".to_owned(),
        host: unknown("Zx6RsvKWz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA"),
        via: Some(unknown("aaaaaaaaz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA")),
        further: vec![
            unknown("bbbbbbbbz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA"),
            unknown("ccccccccz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA"),
        ],
        by: None,
    }));
    ensure!(many.card.len() == 3 && many.card_more == 1);
    let keys: Vec<String> = many
        .details
        .iter()
        .filter_map(|detail| match &detail.value {
            Value::Noted {
                text, good: false, ..
            } => Some(text.clone()),
            _ => None,
        })
        .collect();
    ensure!(
        keys == [
            "SHA256:Zx6RsvKW…",
            "SHA256:aaaaaaaa…",
            "SHA256:bbbbbbbb…",
            "SHA256:ccccccccz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA",
        ],
        "{keys:?}"
    );
    Ok(())
}

#[test]
fn hosts_that_share_a_key_say_how_many_others() -> Result<()> {
    let screen = Screen::of(&pin(login_to(Host::Named {
        name: "web1.example.com".to_owned(),
        others: 2,
    })));
    ensure!(read(&headline(&screen)) == "Log in as git to web1.example.com or 2 other hosts");
    ensure!(bold(&screen) == [(Look::Target, "web1.example.com".to_owned())]);
    Ok(())
}

#[test]
fn signatures_name_what_they_sign() -> Result<()> {
    let screen = Screen::of(&pin(git_commit()));
    ensure!(headline(&screen) == "Sign a git commit");
    // The directory tells a commit apart: in front, as a prompt.
    let line = command(&screen)?;
    ensure!(line.directory.as_deref() == Some("~/projects/skagent"));
    ensure!(line.text() == "~/projects/skagent $ git commit");
    let tag = Request::Sign {
        namespace: "git".to_owned(),
        by: Some(Caller {
            action: Some("tag".to_owned()),
            command: Some(ran("", "git tag -s v1")),
            ..commit()
        }),
        from: None,
    };
    ensure!(headline(&Screen::of(&pin(tag))) == "Sign a git tag");
    let signed_push = Request::Sign {
        namespace: "git".to_owned(),
        by: Some(Caller {
            action: Some("push".to_owned()),
            command: Some(ran("", "git push --signed")),
            ..commit()
        }),
        from: None,
    };
    ensure!(headline(&Screen::of(&pin(signed_push))) == "Sign a git push");
    for (namespace, said) in [("file", "Sign a file"), ("email", "Sign an email")] {
        let request = Request::Sign {
            namespace: namespace.to_owned(),
            by: None,
            from: None,
        };
        let screen = Screen::of(&pin(request));
        ensure!(headline(&screen) == said, "{}", headline(&screen));
        ensure!(screen.line.is_none());
    }
    let screen = Screen::of(&pin(Request::Unknown { from: None }));
    ensure!(bold(&screen) == [(Look::Warning, "an unknown request".to_owned())]);
    ensure!(plain(&screen)?.0.starts_with("skagent can’t tell"));
    ensure!(matches!(
        screen.slot,
        Slot::Pin {
            tone: Field::Warning,
            ..
        }
    ));
    Ok(())
}

#[test]
fn without_its_command_line_the_program_is_shown() -> Result<()> {
    let caller = Caller {
        command: None,
        ..push()
    };
    let screen = Screen::of(&pin(Request::Login {
        user: "git".to_owned(),
        host: named("github.com"),
        via: None,
        further: Vec::new(),
        by: Some(caller),
    }));
    ensure!(command(&screen)?.text() == "git push");
    // A shared connection's command line is ssh's own, not who asked.
    let shared = Caller {
        program: "ssh".to_owned(),
        shared: Some("cm-github".to_owned()),
        ..Caller::default()
    };
    let screen = Screen::of(&pin(Request::Login {
        user: "git".to_owned(),
        host: named("github.com"),
        via: None,
        further: Vec::new(),
        by: Some(shared),
    }));
    ensure!(plain(&screen)?.0 == "over a shared SSH\u{a0}connection");
    Ok(())
}

#[test]
fn wrappers_stand_in_front_and_the_program_takes_its_subcommand() -> Result<()> {
    let words =
        |text: &str| -> Vec<String> { text.split_whitespace().map(str::to_owned).collect() };
    let shown = Command::of(
        None,
        &words("timeout 40"),
        &words("ssh build01 sudo nixos-rebuild switch"),
    )
    .context("no command")?;
    ensure!(shown.wrappers == ["timeout", "40"] && shown.program == "ssh");
    ensure!(shown.arguments == ["build01", "sudo", "nixos-rebuild", "switch"]);
    for (typed, program) in [
        ("git push origin main", "git push"),
        ("git -C ~/x commit -S", "git"),
        ("nix run .#agenix-rekey", "nix run"),
        ("cargo build --release", "cargo build"),
        ("agenix -e secrets/wifi.age", "agenix"),
        ("agenix rekey", "agenix rekey"),
        ("ssh-keygen -Y sign", "ssh-keygen"),
    ] {
        let shown = Command::of(None, &[], &words(typed)).context("no command")?;
        ensure!(shown.program == program, "{typed}: {}", shown.program);
        ensure!(shown.text() == typed, "{typed}: {}", shown.text());
    }
    ensure!(Command::of(None, &[], &[]).is_none());
    Ok(())
}

#[test]
fn words_are_quoted_only_where_a_shell_would_need_it() {
    for (word, shown) in [
        ("main", "main"),
        (
            ".#agenix-rekey.x86_64-linux.rekey",
            ".#agenix-rekey.x86_64-linux.rekey",
        ),
        ("~/nixos-config", "~/nixos-config"),
        ("fix the build", "'fix the build'"),
        ("", "''"),
        ("#comment", "'#comment'"),
        ("it's", "'it'\\''s'"),
        ("&&", "'&&'"),
        ("$HOME", "'$HOME'"),
    ] {
        assert_eq!(shell_word(word), shown, "{word:?}");
    }
}

#[test]
fn a_decryption_names_its_file_and_who_runs_it() -> Result<()> {
    let state = State::Pin {
        key: identity(),
        request: agenix(),
        security_key: Some(desk()),
        mistake: None,
        grant: None,
        warning: None,
    };
    let screen = Screen::of(&state);
    ensure!(headline(&screen) == "Decrypt wifi.age");
    ensure!(bold(&screen) == [(Look::Target, "wifi.age".to_owned())]);
    ensure!(command(&screen)?.text() == "~/nixos-config $ agenix -e secrets/wifi.age");
    // An age identity has no name of its own: no identity in the footer.
    ensure!(screen.identity.is_none());
    ensure!(
        matches!(detail(&screen, "File")?, Value::Text(file) if file == "~/nixos-config/secrets/wifi.age")
    );
    ensure!(
        matches!(detail(&screen, "Identity")?, Value::Text(recipient) if recipient.starts_with("age1pq1"))
    );
    // Nothing known about who asks.
    let unknown = State::Pin {
        key: identity(),
        request: Request::Decrypt {
            by: Requester::Program {
                name: None,
                file: None,
                directory: None,
                command: None,
            },
        },
        security_key: Some(desk()),
        mistake: None,
        grant: None,
        warning: None,
    };
    let screen = Screen::of(&unknown);
    ensure!(headline(&screen) == "Decrypt a file");
    ensure!(read(&plain(&screen)?.0) == "for a program skagent can’t name");
    // Only the file: where it is.
    let file_only = State::Pin {
        key: identity(),
        request: Request::Decrypt {
            by: Requester::Program {
                name: None,
                file: Some("~/nixos-config/hosts/build01/secrets/db.age".to_owned()),
                directory: None,
                command: None,
            },
        },
        security_key: Some(desk()),
        mistake: None,
        grant: None,
        warning: None,
    };
    let screen = Screen::of(&file_only);
    ensure!(headline(&screen) == "Decrypt db.age");
    ensure!(plain(&screen)?.0 == "in ~/nixos-config/hosts/build01/secrets");
    Ok(())
}

#[test]
fn a_forwarded_decryption_names_the_host_and_its_hop() -> Result<()> {
    let state = touch(
        Request::Decrypt {
            by: Requester::Forwarded {
                host: named("build01.prod.example.com"),
                via: Some(named("bastion.example.com")),
                further: Vec::new(),
            },
        },
        Some(desk()),
    );
    let screen = Screen::of(&state);
    ensure!(headline(&screen) == "Decrypt a file for build01.prod.example.com");
    // Nobody here can say who asked over there.
    ensure!(screen.line.is_none());
    let via = screen.via.as_ref().context("no hop")?;
    ensure!(text_of(&via.words) == "via bastion.example.com");
    ensure!(matches!(screen.slot, Slot::Touch { warning: false, .. }));
    Ok(())
}

#[test]
fn creating_an_identity_and_loading_keys_say_so() -> Result<()> {
    let state = State::Pin {
        key: key(None, "New age identity"),
        request: Request::Create {
            finish: None,
            command: None,
        },
        security_key: Some(desk()),
        mistake: None,
        grant: None,
        warning: None,
    };
    let screen = Screen::of(&state);
    // Before the PIN skagent doesn't know whether it creates or finishes.
    ensure!(headline(&screen) == "Set up an age identity");
    ensure!(command(&screen)?.text() == "skagent age new");
    // A key being made has its name in the footer, as the agent sends it.
    let ssh = Screen::of(&State::Touch {
        key: key(None, "New SSH key"),
        request: Request::CreateSshKey { command: None },
        security_key: Some(desk()),
        timeout_ms: 28_000,
        again: false,
        grant: None,
        warning: None,
    });
    ensure!(headline(&ssh) == "Create a new SSH key");
    ensure!(command(&ssh)?.text() == "skagent ssh new");
    ensure!(
        ssh.identity
            .as_ref()
            .map(|identity| identity.label.as_str())
            == Some("New SSH key")
    );
    // However often the key blinks, the same words hold.
    ensure!(
        ssh.message
            .as_ref()
            .map(|message| (message.text.as_str(), message.tone))
            == Some(("Touch the key each time it blinks", Tone::Neutral))
    );
    let recover = Screen::of(&State::Pin {
        key: key(None, "SSH key"),
        request: Request::RecoverSshKey { command: None },
        security_key: Some(desk()),
        mistake: None,
        grant: None,
        warning: None,
    });
    ensure!(headline(&recover) == "Recover an SSH key");
    ensure!(command(&recover)?.text() == "skagent ssh recover");
    ensure!(recover.identity.is_some() && recover.message.is_none());
    let load = Screen::of(&State::LoadPin {
        security_key: Some(desk()),
        mistake: None,
    });
    ensure!(headline(&load) == "Load keys from Desk 5C NFC");
    ensure!(plain(&load)?.0 == "into skagent");
    // A YubiKey nobody named: by its model and serial, which never wraps.
    let load = Screen::of(&State::LoadPin {
        security_key: Some(unnamed("YubiKey 5C NFC", 41_183_222)),
        mistake: None,
    });
    ensure!(headline(&load) == "Load keys from YubiKey 5C NFC\u{a0}41\u{a0}183\u{a0}222");
    // The field names it by its model.
    ensure!(slot_text(&load)? == "YubiKey 5C NFC PIN");
    Ok(())
}

#[test]
fn the_slot_names_the_security_key() -> Result<()> {
    let named_by = |security_key| slot_text(&Screen::of(&touch(github(), security_key)));
    ensure!(named_by(Some(desk()))? == "Touch Desk 5C NFC");
    ensure!(
        read(&named_by(Some(unnamed("YubiKey 5C NFC", 41_183_222)))?)
            == "Touch YubiKey 5C NFC 41 183 222"
    );
    ensure!(named_by(Some(nitrokey()))? == "Touch Nitrokey 3");
    ensure!(named_by(None)? == "Touch your security key");
    let again = State::Touch {
        key: octopus(),
        request: github(),
        security_key: Some(desk()),
        timeout_ms: 15_000,
        again: true,
        grant: None,
        warning: None,
    };
    let screen = Screen::of(&again);
    ensure!(slot_text(&screen)? == "Touch Desk 5C NFC once more");
    let Picture::One(tile) = &screen.picture else {
        bail!("not one picture");
    };
    ensure!(tile.badge == Some(Badge::Again));
    // Without a security key known, the PIN is just that.
    let pin = Screen::of(&State::Pin {
        key: octopus(),
        request: github(),
        security_key: None,
        mistake: None,
        grant: None,
        warning: None,
    });
    ensure!(slot_text(&pin)? == "PIN");
    Ok(())
}

#[test]
fn a_wrong_pin_is_red_above_the_field() -> Result<()> {
    let wrong = |tries_left| {
        Screen::of(&State::Pin {
            key: octopus(),
            request: github(),
            security_key: Some(desk()),
            mistake: Some(Mistake::wrong(tries_left)),
            grant: None,
            warning: None,
        })
    };
    let screen = wrong(6);
    let message = screen.message.as_ref().context("no message")?;
    ensure!(message.text == "Wrong PIN, 6 tries left" && message.tone == Tone::Error);
    ensure!(matches!(
        screen.slot,
        Slot::Pin {
            tone: Field::Error,
            ..
        }
    ));
    // The request stays as it was.
    ensure!(headline(&screen) == "Log in as git to github.com");
    let last = wrong(1).message.map(|message| message.text);
    ensure!(last.as_deref() == Some("Wrong PIN, last try before it locks"));
    Ok(())
}

#[test]
fn every_state_keeps_the_request_on_screen() -> Result<()> {
    let request = Some(github());
    let states = [
        State::Finding {
            key: octopus(),
            request: github(),
            security_key: Some(desk()),
        },
        State::WrongKey {
            key: octopus(),
            security_key: Some(desk()),
            other: Some(nano()),
            request: request.clone(),
            wait: None,
        },
        State::NoKey {
            key: Some(octopus()),
            security_key: Some(desk()),
            request: request.clone(),
            wait: None,
        },
        replug(ReplugStep::Unplug, None, request.clone()),
        State::Timeout {
            key: Some(octopus()),
            security_key: Some(desk()),
            request,
        },
    ];
    for state in &states {
        let screen = Screen::of(state);
        ensure!(
            headline(&screen) == "Log in as git to github.com",
            "{}",
            state.name()
        );
        ensure!(
            command(&screen)?.text() == "git push origin main",
            "{}",
            state.name()
        );
        ensure!(
            screen.identity.is_some() && screen.has_details(),
            "{}",
            state.name()
        );
        ensure!(screen.close == Close::Cancel, "{}", state.name());
    }
    Ok(())
}

/// `replug` for github-work on Desk 5C NFC with five tries left.
fn replug(step: ReplugStep, wait: Option<Wait>, request: Option<Request>) -> State {
    State::Replug {
        key: Some(octopus()),
        security_key: Some(desk()),
        tries_left: Some(5),
        request,
        step,
        wait,
    }
}

#[test]
fn the_security_key_needing_something_changes_the_slot_and_one_line() -> Result<()> {
    let finding = Screen::of(&State::Finding {
        key: octopus(),
        request: github(),
        security_key: Some(desk()),
    });
    ensure!(
        finding.slot
            == Slot::Looking {
                text: "Looking for Desk 5C NFC…".to_owned()
            }
    );
    let Picture::One(tile) = &finding.picture else {
        bail!("not one picture");
    };
    ensure!(tile.frame == Frame::Looking { known: true });
    let wrong_key = Screen::of(&State::WrongKey {
        key: octopus(),
        security_key: Some(desk()),
        other: Some(nano()),
        request: Some(github()),
        wait: Some(Wait {
            total_ms: 120_000,
            left_ms: 74_000,
        }),
    });
    ensure!(slot_text(&wrong_key)? == "Plug in Desk 5C NFC");
    ensure!(matches!(
        wrong_key.slot,
        Slot::Plug {
            fuse: Some(Fuse { total, left }),
            ..
        } if total == Duration::from_secs(120) && left == Duration::from_secs(74)
    ));
    let message = wrong_key.message.as_ref().context("no message")?;
    ensure!(message.text == "🐢 Keychain 5 Nano doesn’t have github-work");
    // Nothing about the request is in doubt: no amber.
    ensure!(message.tone == Tone::Neutral);
    let Picture::One(tile) = &wrong_key.picture else {
        bail!("not one picture");
    };
    ensure!(tile.frame == Frame::Dashed);
    let unknown_other = Screen::of(&State::WrongKey {
        key: octopus(),
        security_key: Some(desk()),
        other: None,
        request: Some(github()),
        wait: None,
    });
    ensure!(
        unknown_other.message.map(|message| message.text)
            == Some("This security key doesn’t have github-work".to_owned())
    );
    // One nobody named, by its serial alone: the line has room for one line.
    let nameless_other = Screen::of(&State::WrongKey {
        key: octopus(),
        security_key: Some(desk()),
        other: Some(unnamed("YubiKey 5 Nano", 12_345_678)),
        request: Some(github()),
        wait: None,
    });
    let said = nameless_other.message.map(|message| read(&message.text));
    ensure!(
        said.as_deref() == Some("YubiKey 12 345 678 doesn’t have github-work"),
        "{said:?}"
    );
    let replug = Screen::of(&replug(ReplugStep::Unplug, None, Some(github())));
    ensure!(slot_text(&replug)? == "Reinsert Desk 5C NFC");
    // A re-plug has no time limit: still dashes.
    ensure!(matches!(replug.slot, Slot::Plug { fuse: None, .. }));
    ensure!(
        replug.message.map(|message| message.text)
            == Some("3 wrong PINs in a row, 5 tries left".to_owned())
    );
    let timeout = Screen::of(&State::Timeout {
        key: Some(octopus()),
        security_key: Some(desk()),
        request: Some(github()),
    });
    ensure!(timeout.slot == Slot::TryAgain);
    ensure!(
        timeout.message.map(|message| message.text)
            == Some("Not touched in time. Your PIN is kept.".to_owned())
    );
    let no_key = Screen::of(&State::NoKey {
        key: Some(octopus()),
        security_key: None,
        request: Some(github()),
        wait: None,
    });
    ensure!(slot_text(&no_key)? == "Plug in your github-work key");
    let loading = Screen::of(&State::NoKey {
        key: None,
        security_key: None,
        request: None,
        wait: None,
    });
    ensure!(headline(&loading) == "Load keys" && slot_text(&loading)? == "Plug in a security key");
    Ok(())
}

#[test]
fn any_of_several_keys_names_them_above_the_slot() -> Result<()> {
    let any = |security_keys: Vec<_>| {
        let keys = vec![octopus(); security_keys.len().max(1)];
        let holders = security_keys.iter().cloned().map(Some).collect();
        Screen::of(&State::AnyKey {
            keys,
            security_keys,
            holders,
            request: Some(git_commit()),
            wait: None,
        })
    };
    let said = |screen: &Screen| {
        screen
            .message
            .as_ref()
            .map(|message| (read(&message.text), message.tone))
    };
    // The slot stays short enough to sit beside the time.
    let screen = any(vec![desk(), nano()]);
    ensure!(slot_text(&screen)? == "Plug in one of these keys");
    ensure!(said(&screen) == Some(("Desk 5C NFC or Keychain 5 Nano".to_owned(), Tone::Neutral)));
    ensure!(
        matches!(&screen.picture, Picture::Several { faces, more: 0, dashed: true } if faces.len() == 2)
    );
    ensure!(headline(&screen) == "Sign a git commit");
    let serials = any(vec![
        unnamed("YubiKey 5 Nano", 12_345_678),
        unnamed("YubiKey 5C", 28_461_937),
    ]);
    let named = said(&serials).map(|(text, _)| text);
    ensure!(
        named.as_deref() == Some("YubiKey 12 345 678 or 28 461 937"),
        "{named:?}"
    );
    let three = any(vec![desk(), nano(), own("Travel key", "🐸", 1)]);
    let named = said(&three).map(|(text, _)| text);
    ensure!(
        named.as_deref() == Some("Desk 5C NFC, Keychain 5 Nano or Travel key"),
        "{named:?}"
    );
    let four = any(vec![
        desk(),
        nano(),
        own("Office backup", "🦉", 1),
        unnamed("YubiKey 5", 2),
    ]);
    ensure!(slot_text(&four)? == "Plug in one of these keys");
    let named = said(&four).map(|(text, _)| text);
    ensure!(
        named.as_deref() == Some("Desk 5C NFC, Keychain 5 Nano or 2 others"),
        "{named:?}"
    );
    ensure!(matches!(&four.picture, Picture::Several { faces, more: 2, .. } if faces.len() == 2));
    // Two SSH keys would do: both in the footer, Details says which is where.
    let two_keys = Screen::of(&State::AnyKey {
        keys: vec![octopus(), key(Some("🖊️"), "github-sign")],
        security_keys: vec![desk(), nano()],
        holders: vec![Some(desk()), Some(nano())],
        request: Some(git_commit()),
        wait: None,
    });
    let footer = two_keys
        .identity
        .as_ref()
        .context("no identity in the footer")?;
    ensure!(footer.label == "github-work, github-sign", "{footer:?}");
    ensure!(
        footer.glyphs == vec![Glyph::Emoji("🐙".to_owned()), Glyph::Emoji("🖊️".to_owned())],
        "{footer:?}"
    );
    ensure!(labels(&two_keys).contains(&"Holds"));
    // Age identities have no labels: none in the footer.
    let identities = Screen::of(&State::AnyKey {
        keys: vec![identity(), identity()],
        security_keys: vec![desk(), nano()],
        holders: vec![Some(desk()), Some(nano())],
        request: Some(agenix()),
        wait: None,
    });
    ensure!(identities.identity.is_none());
    // One known: named in the slot. None: any will do.
    let one = any(vec![desk()]);
    ensure!(slot_text(&one)? == "Plug in Desk 5C NFC" && one.message.is_none());
    let none = any(Vec::new());
    ensure!(slot_text(&none)? == "Plug in a security key" && none.message.is_none());
    Ok(())
}

#[test]
fn one_wait_burns_on_through_another_key_coming_and_going() -> Result<()> {
    let wait = |left_ms| {
        Some(Wait {
            total_ms: 120_000,
            left_ms,
        })
    };
    let nothing = Screen::of(&State::NoKey {
        key: Some(octopus()),
        security_key: Some(desk()),
        request: Some(github()),
        wait: wait(118_000),
    });
    let another = Screen::of(&State::WrongKey {
        key: octopus(),
        security_key: Some(desk()),
        other: Some(nano()),
        request: Some(github()),
        wait: wait(74_000),
    });
    // The same slot but for the time: it doesn't fade in again.
    ensure!(nothing.slot != another.slot);
    ensure!(nothing.slot.looks_like(&another.slot));
    ensure!(nothing.headline == another.headline && nothing.picture == another.picture);
    // Another wait, or another key to plug in, is another slot.
    let longer = Screen::of(&State::WrongKey {
        key: octopus(),
        security_key: Some(desk()),
        other: Some(nano()),
        request: Some(github()),
        wait: Some(Wait {
            total_ms: 300_000,
            left_ms: 74_000,
        }),
    });
    ensure!(!another.slot.looks_like(&longer.slot));
    let elsewhere = Screen::of(&State::NoKey {
        key: Some(octopus()),
        security_key: Some(nano()),
        request: Some(github()),
        wait: wait(74_000),
    });
    ensure!(!another.slot.looks_like(&elsewhere.slot));
    // A screen reader hears the time left.
    ensure!(
        read(&another.announcement).contains("Plug in Desk 5C NFC, 1 minute 14 seconds left"),
        "{}",
        another.announcement
    );
    // What is left never exceeds the whole.
    let over = Screen::of(&State::NoKey {
        key: None,
        security_key: None,
        request: None,
        wait: Some(Wait {
            total_ms: 1000,
            left_ms: 5000,
        }),
    });
    ensure!(matches!(
        over.slot,
        Slot::Plug { fuse: Some(Fuse { total, left }), .. } if left == total
    ));
    Ok(())
}

#[test]
fn select_shows_every_key_that_blinks() -> Result<()> {
    let screen = Screen::of(&State::Select {
        key: Some(octopus()),
        devices: 3,
        timeout_ms: 30_000,
        security_keys: vec![Some(desk()), Some(nano()), None],
        request: Some(github()),
    });
    ensure!(slot_text(&screen)? == "Touch the key with github-work");
    ensure!(
        matches!(&screen.picture, Picture::Several { faces, dashed: false, .. } if faces.len() == 3)
    );
    let load = Screen::of(&State::Select {
        key: None,
        devices: 2,
        timeout_ms: 30_000,
        security_keys: Vec::new(),
        request: None,
    });
    ensure!(headline(&load) == "Load keys" && slot_text(&load)? == "Touch the key to load from");
    Ok(())
}

#[test]
fn outcomes_keep_the_target_and_close_by_themselves() -> Result<()> {
    let signed = Screen::of(&State::Signed {
        key: octopus(),
        request: github(),
        security_key: Some(desk()),
        grant: None,
    });
    ensure!(headline(&signed) == "Logged in as git to github.com");
    ensure!(signed.slot == Slot::None && signed.close == Close::Close);
    ensure!(signed.lingers == Some(Duration::from_millis(900)));
    // Nothing is asked any more: no Details, no card, the identity stays.
    ensure!(!signed.has_details() && signed.identity.is_some());
    let Picture::One(tile) = &signed.picture else {
        bail!("not one picture");
    };
    ensure!(tile.badge == Some(Badge::Done));
    ensure!(
        matches!(tile.frame, Frame::Ring { ring: Ring::Closing, duration } if duration == Duration::from_millis(900))
    );
    for (request, done) in [
        (git_commit(), "Signed the git commit"),
        (agenix(), "Decrypted wifi.age"),
        (
            Request::Create {
                finish: Some(false),
                command: None,
            },
            "Created a new age identity",
        ),
        (
            Request::CreateSshKey { command: None },
            "Created a new SSH key",
        ),
        (
            Request::RecoverSshKey { command: None },
            "Recovered an SSH key",
        ),
    ] {
        let screen = Screen::of(&State::Signed {
            key: octopus(),
            request,
            security_key: Some(desk()),
            grant: None,
        });
        ensure!(headline(&screen) == done, "{}", headline(&screen));
    }
    for (resident, derived_keys, age_identities, title) in [
        (0, 0, 1, "Found 1 age identity"),
        (0, 2, 0, "Loaded 2 SSH keys"),
        (1, 2, 3, "Loaded 3 SSH keys"),
    ] {
        let receipt = Screen::of(&State::Loaded {
            security_key: Some(desk()),
            keys: vec![octopus(); resident],
            derived_keys,
            age_identities,
        });
        ensure!(headline(&receipt) == title);
        if resident > 0 {
            ensure!(plain(&receipt)?.0 == "1 resident · 2 derived · 3 age identities");
        }
    }
    let loaded = Screen::of(&State::Loaded {
        derived_keys: 0,
        age_identities: 0,
        security_key: Some(desk()),
        keys: vec![octopus(); 7],
    });
    ensure!(headline(&loaded) == "Loaded 7 SSH keys");
    ensure!(plain(&loaded)?.0 == "from Desk 5C NFC");
    let tiles = loaded.loaded.as_ref().context("no keys")?;
    ensure!(tiles.glyphs.len() == 5 && tiles.more == 2);
    Ok(())
}

#[test]
fn failures_say_what_couldnt_be_done_and_why_in_red() -> Result<()> {
    let failed = |reason, request: Option<Request>, security_key| {
        Screen::of(&State::Failed {
            key: Some(octopus()),
            security_key,
            reason,
            request,
            named: None,
            used_up: None,
        })
    };
    let screen = failed(Failure::Unplugged, Some(github()), Some(desk()));
    ensure!(headline(&screen) == "Couldn’t log in to github.com");
    ensure!(
        plain(&screen)?
            == (
                "Desk 5C NFC was unplugged too\u{a0}early".to_owned(),
                Tone::Error
            )
    );
    ensure!(screen.lingers == Some(skagent_popup::LONGEST_LINGER) && screen.slot == Slot::None);
    let Picture::One(tile) = &screen.picture else {
        bail!("not one picture");
    };
    ensure!(tile.badge == Some(Badge::Failed));
    for (reason, request, said) in [
        (Failure::Refused, Some(github()), "Desk 5C NFC refused"),
        (
            Failure::NotOnKey,
            Some(github()),
            "Desk 5C NFC doesn’t have github-work",
        ),
        (
            Failure::NotOnKey,
            Some(agenix()),
            "Desk 5C NFC doesn’t have this identity",
        ),
        (Failure::NotOnKey, None, "Desk 5C NFC holds no SSH keys"),
        (Failure::NoPin, Some(github()), "Desk 5C NFC has no PIN set"),
        (
            Failure::NotPluggedIn,
            Some(github()),
            "Desk 5C NFC wasn’t plugged in",
        ),
        (
            Failure::Duplicate,
            Some(github()),
            "Two security keys claim to be Desk 5C NFC",
        ),
        (
            Failure::Unrecognized,
            Some(github()),
            "It isn’t the security key skagent paired",
        ),
        (
            Failure::NotForIdentity,
            Some(agenix()),
            "The file isn’t encrypted to this identity",
        ),
        (
            Failure::AnotherIdentity,
            Some(agenix()),
            "Desk 5C NFC holds a different identity",
        ),
        (
            Failure::Other,
            Some(github()),
            "Something went wrong. See skagent’s log.",
        ),
    ] {
        let screen = failed(reason, request, Some(desk()));
        ensure!(
            read(&plain(&screen)?.0) == said,
            "{reason:?}: {}",
            plain(&screen)?.0
        );
    }
    ensure!(headline(&failed(Failure::Unplugged, None, Some(desk()))) == "Couldn’t load keys");
    // Any of several would have done.
    let any = Screen::of(&State::Failed {
        key: None,
        security_key: None,
        reason: Failure::NotPluggedIn,
        request: Some(git_commit()),
        named: None,
        used_up: None,
    });
    ensure!(read(&plain(&any)?.0) == "No security key was plugged in in time");
    Ok(())
}

#[test]
fn failures_say_what_couldnt_be_done() -> Result<()> {
    let failed = |request| {
        Screen::of(&State::Failed {
            key: Some(octopus()),
            security_key: Some(desk()),
            reason: Failure::Other,
            request: Some(request),
            named: None,
            used_up: None,
        })
    };
    for (request, said) in [
        (git_commit(), "Couldn’t sign the git commit"),
        (agenix(), "Couldn’t decrypt wifi.age"),
        (
            Request::Create {
                finish: Some(false),
                command: None,
            },
            "Couldn’t create the identity",
        ),
        (
            Request::CreateSshKey { command: None },
            "Couldn’t make a new SSH key",
        ),
        (
            Request::RecoverSshKey { command: None },
            "Couldn’t recover the key",
        ),
    ] {
        ensure!(headline(&failed(request)) == said);
    }
    Ok(())
}

#[test]
fn dead_ends_say_what_helps_and_offer_only_closing() -> Result<()> {
    let locked = Screen::of(&State::Locked {
        key: Some(octopus()),
        security_key: Some(desk()),
        request: Some(github()),
    });
    ensure!(headline(&locked) == "The PIN of Desk 5C NFC is locked");
    ensure!(bold(&locked) == [(Look::Target, "Desk 5C NFC".to_owned())]);
    ensure!(locked.slot == Slot::Close && locked.close == Close::Close);
    ensure!(!locked.has_details() && locked.lingers.is_none());
    let (reason, tone) = plain(&locked)?;
    ensure!(read(&reason) == "Too many wrong PINs in a row" && tone == Tone::Error);
    // The way out, which erases the key: amber, the command for a YubiKey.
    let note = locked.note.as_ref().context("no card")?;
    ensure!(note.warning && note.icon == NoteIcon::Shield && !note.agreed);
    ensure!(text_of(&note.title) == "A reset is the only way out, and it erases every key on it.");
    ensure!(note.copy.as_deref() == Some("ykman fido reset"));
    ensure!(note.foot == ["Only for a YubiKey; other makes have their own tool."]);
    let new_pin = Screen::of(&State::NewPin {
        key: Some(octopus()),
        security_key: Some(desk()),
        request: Some(github()),
    });
    ensure!(headline(&new_pin) == "Set a new PIN on Desk 5C NFC first");
    ensure!(new_pin.slot == Slot::Close && new_pin.lingers.is_none());
    let note = new_pin.note.as_ref().context("no card")?;
    ensure!(text_of(&note.title) == "Set it in a terminal, then try again.");
    ensure!(note.copy.as_deref() == Some("ykman fido access change-pin"));
    // Another make has a tool of its own: no command.
    for state in [
        State::NewPin {
            key: Some(octopus()),
            security_key: Some(nitrokey()),
            request: Some(github()),
        },
        State::Locked {
            key: Some(octopus()),
            security_key: Some(nitrokey()),
            request: Some(github()),
        },
    ] {
        let other = Screen::of(&state);
        let note = other.note.as_ref().context("no card")?;
        ensure!(other.slot == Slot::Close && note.copy.is_none() && note.foot.is_empty());
        ensure!(
            note.lines
                .iter()
                .any(|line| line_text(line).contains("the tool for Nitrokey 3")
                    || line_text(line).contains("can’t set a PIN")),
            "{note:?}"
        );
    }
    Ok(())
}

#[test]
fn pairing_touches_once_more() -> Result<()> {
    let screen = Screen::of(&State::Pair {
        security_key: Some(desk()),
        timeout_ms: 15_000,
    });
    ensure!(headline(&screen) == "Pair Desk 5C NFC");
    ensure!(read(&plain(&screen)?.0) == "A security key skagent hasn’t paired yet");
    ensure!(slot_text(&screen)? == "Touch Desk 5C NFC once more");
    // Trusting it is a decision that lasts: the touch agrees to it.
    let note = screen.note.as_ref().context("no card")?;
    ensure!(note.icon == NoteIcon::Link && note.agreed);
    ensure!(text_of(&note.title) == "From now on, skagent trusts Desk 5C NFC");
    ensure!(note.foot == ["Your touch agrees to this."]);
    let nameless = Screen::of(&State::Pair {
        security_key: Some(unnamed("YubiKey 5C NFC", 41_183_222)),
        timeout_ms: 15_000,
    });
    ensure!(slot_text(&nameless)? == "Touch it once more");
    Ok(())
}

#[test]
fn there_are_no_middle_dots_anywhere() -> Result<()> {
    for name in NAMES {
        let fixture = fixture(name).context("a fixture without data")?;
        let screen = Screen::of(&fixture.state);
        ensure!(
            !screen.announcement.contains('·'),
            "{name}: {}",
            screen.announcement
        );
        ensure!(!screen.announcement.is_empty(), "{name}");
    }
    Ok(())
}

#[test]
fn the_announcement_says_the_request_who_asked_and_what_to_do() {
    let screen = Screen::of(&pin(github()));
    assert_eq!(
        screen.announcement,
        "Log in as git to github.com. git push origin main. Enter the Desk 5C NFC PIN. github-work"
    );
}

#[test]
fn small_words_read_right() {
    assert_eq!(article("file"), "a");
    assert_eq!(article("email"), "an");
    assert_eq!(about(45), "45 s");
    assert_eq!(about(600), "10 min");
    assert_eq!(about(7200), "2 h");
    assert_eq!(grouped_digits(41_183_222), "41\u{a0}183\u{a0}222");
    assert_eq!(grouped_digits(1234), "1\u{a0}234");
    assert_eq!(no_widow("Only a reset helps"), "Only a reset\u{a0}helps");
    assert_eq!(no_widow("into skagent"), "into skagent");
    assert_eq!(wrong_pin(6), "Wrong PIN, 6 tries left");
}

/// A signature through a forwarded agent says where it comes from: its
/// headline names no host, so the line under the command names the way,
/// the asking host last, and Details names every host.
#[test]
fn a_signature_for_another_machine_says_where_it_comes_from() -> Result<()> {
    let from = |host, via, further| Request::Sign {
        namespace: "git".to_owned(),
        by: Some(commit()),
        from: Some(Forwarded { host, via, further }),
    };
    let direct = Screen::of(&pin(from(named("build01.example.com"), None, Vec::new())));
    ensure!(headline(&direct) == "Sign a git commit");
    let via = direct.via.as_ref().context("no host")?;
    ensure!(read(&text_of(&via.words)) == "via build01.example.com");
    ensure!(matches!(
        direct.slot,
        Slot::Pin {
            tone: Field::Normal,
            ..
        }
    ));
    let hosts: Vec<(&str, String)> = direct
        .details
        .iter()
        .filter_map(|detail| match &detail.value {
            Value::Noted { text, .. } => Some((detail.label, text.clone())),
            _ => None,
        })
        .collect();
    ensure!(
        hosts == [("Host", "build01.example.com".to_owned())],
        "{hosts:?}"
    );

    // On and on: the first host, and how many more.
    let chain = Screen::of(&pin(from(
        named("build01.example.com"),
        Some(named("jump.example.com")),
        vec![named("bastion.example.com")],
    )));
    let via = chain.via.as_ref().context("no host")?;
    ensure!(read(&text_of(&via.words)) == "via jump.example.com and 2 more");

    // From a host nobody vouches for: amber, a second look, its key on the
    // card.
    let unverified = Screen::of(&pin(from(Host::Unverified, None, Vec::new())));
    let via = unverified.via.as_ref().context("no host")?;
    ensure!(read(&text_of(&via.words)) == "via an unverified host");
    ensure!(matches!(
        unverified.slot,
        Slot::Pin {
            tone: Field::Warning,
            ..
        }
    ));
    let unknown = Screen::of(&pin(from(host_key(), None, Vec::new())));
    ensure!(unknown.card.len() == 1);

    // Data of no known kind, the same.
    let unknown = Screen::of(&pin(Request::Unknown {
        from: Some(Forwarded {
            host: named("build01.example.com"),
            via: None,
            further: Vec::new(),
        }),
    }));
    let via = unknown.via.as_ref().context("no host")?;
    ensure!(read(&text_of(&via.words)) == "via build01.example.com");
    // This machine's: no line.
    ensure!(Screen::of(&pin(git_commit())).via.is_none());
    Ok(())
}

/// Every screen that closes, a final one, shows a state that ends its
/// request: what a popup still shows after the agent closed it.
#[test]
fn final_screens_end_their_request() -> Result<()> {
    let mut finals = 0;
    for name in NAMES {
        let fixture = fixture(name).context("a fixture without data")?;
        if Screen::of(&fixture.state).close == Close::Close {
            finals += 1;
            ensure!(fixture.state.ends_request(), "{name}");
        }
    }
    ensure!(finals > 5, "{finals} final screens");
    Ok(())
}

/// Reinserting waited for: unplug first, the key's tile there, then plug it
/// back in, the tile dashed; one fuse across both, the tries left above.
/// Nobody waiting: one step, as before.
#[test]
fn a_reinsertion_waited_for_takes_two_steps_on_one_fuse() -> Result<()> {
    let wait = |left| Wait {
        total_ms: 120_000,
        left_ms: left,
    };
    let unplug = Screen::of(&replug(
        ReplugStep::Unplug,
        Some(wait(120_000)),
        Some(github()),
    ));
    ensure!(slot_text(&unplug)? == "Unplug Desk 5C NFC");
    ensure!(matches!(
        unplug.slot,
        Slot::Plug { fuse: Some(Fuse { total, .. }), unplug: true, .. }
            if total == Duration::from_secs(120)
    ));
    let plug_in = Screen::of(&replug(
        ReplugStep::PlugIn,
        Some(wait(90_000)),
        Some(github()),
    ));
    ensure!(slot_text(&plug_in)? == "Plug Desk 5C NFC back in");
    ensure!(matches!(
        plug_in.slot,
        Slot::Plug { fuse: Some(Fuse { left, .. }), unplug: false, .. }
            if left == Duration::from_secs(90)
    ));
    for (screen, frame) in [(&unplug, Frame::Tile), (&plug_in, Frame::Dashed)] {
        let Picture::One(tile) = &screen.picture else {
            bail!("not one picture");
        };
        ensure!(tile.frame == frame && tile.badge == Some(Badge::Replug));
        let message = screen.message.as_ref().context("no message")?;
        ensure!(message.text == "3 wrong PINs in a row, 5 tries left");
        ensure!(message.tone == Tone::Warning && screen.close == Close::Cancel);
    }
    let reinsert = Screen::of(&replug(ReplugStep::Unplug, None, Some(github())));
    ensure!(matches!(
        reinsert.slot,
        Slot::Plug {
            fuse: None,
            unplug: false,
            ..
        }
    ));
    Ok(())
}

/// The PIN after a reinsertion: the tries left in amber, a field as before,
/// no wrong PIN. One that ran out says the key wasn't plugged back in, and
/// closes by itself.
#[test]
fn the_pin_after_a_reinsertion_says_the_tries_left() -> Result<()> {
    let mut state = pin(github());
    if let State::Pin { mistake, .. } = &mut state {
        *mistake = Some(Mistake {
            tries_left: 5,
            replugged: true,
        });
    }
    let screen = Screen::of(&state);
    let message = screen.message.as_ref().context("no message")?;
    ensure!(message.text == "5 tries left" && message.tone == Tone::Warning);
    ensure!(matches!(
        screen.slot,
        Slot::Pin {
            tone: Field::Normal,
            ..
        }
    ));
    let failed = Screen::of(&State::Failed {
        key: Some(octopus()),
        security_key: Some(desk()),
        reason: Failure::NotReplugged,
        request: Some(github()),
        named: None,
        used_up: None,
    });
    let (said, tone) = plain(&failed)?;
    ensure!(read(&said) == "Desk 5C NFC wasn’t plugged back in" && tone == Tone::Error);
    ensure!(failed.lingers.is_some() && failed.note.is_none());
    Ok(())
}

/// Without the keyboard a screen asking for the PIN says how to type there,
/// after its own message if it has one; with the keyboard, and on other
/// screens, the message is as it is.
#[test]
fn without_the_keyboard_the_pin_says_to_click_the_field() -> Result<()> {
    let empty = Screen::of(&pin(github()));
    let said = |screen: &Screen, keyboard| -> Vec<(String, Tone)> {
        screen
            .messages(keyboard)
            .into_iter()
            .map(|message| (message.text, message.tone))
            .collect()
    };
    ensure!(said(&empty, true).is_empty());
    ensure!(said(&empty, false) == [("Click the field to type here".to_owned(), Tone::Neutral)]);
    let mut state = pin(github());
    if let State::Pin { mistake, .. } = &mut state {
        *mistake = Some(Mistake::wrong(6));
    }
    let wrong = Screen::of(&state);
    ensure!(said(&wrong, true) == [("Wrong PIN, 6 tries left".to_owned(), Tone::Error)]);
    ensure!(
        said(&wrong, false)
            == [
                ("Wrong PIN, 6 tries left.".to_owned(), Tone::Error),
                ("Click the field to type again.".to_owned(), Tone::Neutral),
            ]
    );
    // A touch takes no keyboard.
    let touch = Screen::of(&touch(github(), Some(desk())));
    ensure!(said(&touch, false) == said(&touch, true));
    Ok(())
}
