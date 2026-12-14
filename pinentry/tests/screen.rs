//! The content of every screen, against design v6 (`SCREENS.md` of the
//! design): the title, the picture, the facts and how each may give way.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use skagent_pinentry::fixtures::{NAMES, fixture};
use skagent_pinentry::screen::{
    Badge, Body, Close, Cut, Extra, Face, Fact, FactKind, Frame, Glyph, Icon, Look, Picture,
    RowMode, Screen, Tile, Tone, about, glyph, grouped_digits, request_facts, short_fingerprint,
    tries_left,
};
use skagent_popup::{Caller, Failure, Host, Key, Mistake, Request, Requester, SecurityKey, State};

fn screen(name: &str) -> Result<Screen> {
    let (state, _) = fixture(name).with_context(|| format!("no fixture {name}"))?;
    Ok(Screen::of(&state))
}

fn key(emoji: Option<&str>, label: &str) -> Key {
    Key {
        emoji: emoji.map(ToOwned::to_owned),
        label: label.to_owned(),
        fingerprint: "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ".to_owned(),
    }
}

fn octopus() -> Key {
    key(Some("🐙"), "github-work")
}

fn identity() -> Key {
    Key {
        emoji: None,
        label: "age identity".to_owned(),
        fingerprint: "age1pq1x34nzs…fzv49zc0k".to_owned(),
    }
}

fn desk() -> SecurityKey {
    SecurityKey {
        serial: Some(41_183_222),
        own_name: true,
        emoji: Some("🦊".to_owned()),
        ..SecurityKey::named("Desk 5C NFC")
    }
}

fn unnamed(serial: u32) -> SecurityKey {
    SecurityKey {
        model: Some("YubiKey 5 Nano".to_owned()),
        serial: Some(serial),
        // As the agent names it, with ordinary spaces.
        ..SecurityKey::named(format!(
            "YubiKey {}",
            grouped_digits(serial).replace('\u{a0}', " ")
        ))
    }
}

fn nitrokey() -> SecurityKey {
    SecurityKey::named("Nitrokey 3")
}

fn named(name: &str) -> Host {
    Host::Named {
        name: name.to_owned(),
        others: 0,
    }
}

fn login(host: Host) -> Request {
    Request::Login {
        user: "git".to_owned(),
        host,
        via: None,
        by: None,
    }
}

fn git() -> Request {
    Request::Sign {
        namespace: "git".to_owned(),
        by: None,
    }
}

fn touch(security_key: Option<SecurityKey>, request: Request) -> Screen {
    Screen::of(&State::Touch {
        key: octopus(),
        request,
        security_key,
        timeout_ms: 15_000,
        again: false,
    })
}

fn one(screen: &Screen) -> Result<&Tile> {
    match &screen.picture {
        Picture::One(tile) => Ok(tile),
        other => bail!("not one tile: {other:?}"),
    }
}

fn texts(facts: &[Fact]) -> Vec<String> {
    facts.iter().map(Fact::text).collect()
}

/// The titles of the preview's screens, word for word.
#[test]
fn every_screen_has_the_designs_title() -> Result<()> {
    let expected = [
        ("finding", "Log in"),
        ("finding-unknown", "Log in"),
        ("pin", "Enter PIN to log in"),
        ("wrong-pin", "Enter the PIN again"),
        ("touch", "Touch to log in"),
        ("touch-again", "Touch once more to log in"),
        ("touch-unnamed-yubikey", "Touch to log in"),
        ("signed", "Signed"),
        ("decrypt-touch", "Touch to decrypt"),
        ("batch-touch", "Touch once to decrypt files"),
        ("batch-started", "Batch started"),
        ("select", "Touch the security key with github-work"),
        ("select-load", "Touch a security key to load its keys"),
        ("load-pin", "Enter PIN to load keys"),
        ("loaded", "Loaded 3 keys"),
        ("pair", "Touch once more to pair it"),
        ("wrong-key", "Plug in Desk 5C NFC"),
        ("any-key", "Plug in a security key to sign"),
        ("no-key-known", "Plug in Desk 5C NFC"),
        (
            "no-key-unknown",
            "Plug in the security key with github-work",
        ),
        ("replug", "Reinsert the security key"),
        ("locked", "PIN locked"),
        ("new-pin", "Set a new PIN first"),
        ("timeout", "Try again to log in"),
        ("failed", "Couldn't log in"),
        ("queue", "Enter PIN to log in"),
    ];
    ensure!(expected.len() == NAMES.len());
    for ((name, title), listed) in expected.iter().zip(NAMES) {
        ensure!(
            name == &listed,
            "{name} isn't listed in its place ({listed})"
        );
        let screen = screen(name)?;
        ensure!(screen.title == *title, "{name}: {:?}", screen.title);
    }
    Ok(())
}

/// What a login shows: the target tinted, the SSH key, who asks dashed.
#[test]
fn a_login_shows_its_target_its_key_and_who_asks() -> Result<()> {
    let pin = screen("pin")?;
    ensure!(
        texts(&pin.facts)
            == [
                "git@github.com",
                "github-work",
                "git push · oddlama/skagent.git · started by code",
            ],
        "{:?}",
        texts(&pin.facts)
    );
    let kinds: Vec<FactKind> = pin.facts.iter().map(|fact| fact.kind).collect();
    ensure!(kinds == [FactKind::Target, FactKind::Neutral, FactKind::Claim]);
    let icons: Vec<&Icon> = pin.facts.iter().map(|fact| &fact.icon).collect();
    ensure!(
        icons
            == [
                &Icon::Globe,
                &Icon::Key(Some("🐙".to_owned())),
                &Icon::Window
            ],
        "{icons:?}"
    );
    // The user is soft, the host strong and cut by its labels.
    let target = pin.facts.first().context("no target")?;
    let looks: Vec<(Look, Cut)> = target
        .parts
        .iter()
        .map(|part| (part.look, part.cut))
        .collect();
    ensure!(looks == [(Look::Soft, Cut::Keep), (Look::Strong, Cut::Host)]);
    // "started by" goes first when the requester has to give way.
    let requester = pin.facts.last().context("no requester")?;
    ensure!(
        requester.parts.last().map(|part| part.cut) == Some(Cut::Drop(1)),
        "{requester:?}"
    );
    ensure!(
        pin.body
            == Body::Pin {
                error: false,
                submit: "Unlock",
            }
    );
    ensure!(pin.close == Close::Cancel);
    Ok(())
}

#[test]
fn hosts_without_a_name_are_warnings() -> Result<()> {
    let fingerprint = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU".to_owned();
    let facts = request_facts(&login(Host::HostKey { fingerprint }), None);
    let target = facts.first().context("no target")?;
    ensure!(target.kind == FactKind::Warning && target.icon == Icon::Alert);
    ensure!(
        target.text() == "git@SHA256:+DiY3wvv… ·\u{a0}unknown\u{a0}host",
        "{}",
        target.text()
    );
    let facts = request_facts(&login(Host::Unverified), None);
    ensure!(
        texts(&facts) == ["git@an unverified host"],
        "{:?}",
        texts(&facts)
    );
    ensure!(facts.first().map(|fact| fact.kind) == Some(FactKind::Warning));
    Ok(())
}

#[test]
fn a_shared_host_key_names_its_others_and_lets_them_go() -> Result<()> {
    let host = Host::Named {
        name: "web1.example.com".to_owned(),
        others: 2,
    };
    let facts = request_facts(&login(host), None);
    let target = facts.first().context("no target")?;
    ensure!(target.text() == "git@web1.example.com or 2 others");
    ensure!(target.parts.last().map(|part| part.cut) == Some(Cut::Drop(1)));
    Ok(())
}

#[test]
fn the_hop_is_neutral_and_comes_before_the_key() -> Result<()> {
    let request = Request::Login {
        user: "root".to_owned(),
        host: named("build01.prod.example.com"),
        via: Some(named("bastion.example.com")),
        by: None,
    };
    let facts = request_facts(&request, Some(&octopus()));
    ensure!(
        texts(&facts)
            == [
                "root@build01.prod.example.com",
                "via bastion.example.com",
                "github-work",
            ],
        "{:?}",
        texts(&facts)
    );
    ensure!(
        facts.get(1).map(|fact| (fact.kind, &fact.icon)) == Some((FactKind::Neutral, &Icon::Route))
    );
    Ok(())
}

#[test]
fn signatures_say_what_is_signed() -> Result<()> {
    let facts = request_facts(&git(), None);
    ensure!(texts(&facts) == ["Git signature"]);
    ensure!(facts.first().map(|fact| &fact.icon) == Some(&Icon::Git));
    let file = Request::Sign {
        namespace: "file".to_owned(),
        by: None,
    };
    ensure!(texts(&request_facts(&file, None)) == ["“file” signature"]);
    let unknown = request_facts(&Request::Unknown, None);
    ensure!(texts(&unknown) == ["Unknown request"]);
    ensure!(unknown.first().map(|fact| fact.kind) == Some(FactKind::Warning));
    Ok(())
}

/// Who asks for a signature, as the process list says it.
#[test]
fn who_asks_is_one_dashed_line_in_the_order_it_gives_way() -> Result<()> {
    let caller = |caller: Caller| {
        let request = Request::Sign {
            namespace: "git".to_owned(),
            by: Some(caller),
        };
        request_facts(&request, None)
            .last()
            .map(|fact| (fact.kind, fact.text()))
    };
    ensure!(
        caller(Caller {
            program: "git".to_owned(),
            action: Some("commit".to_owned()),
            directory: Some("~/projects/skagent".to_owned()),
            started_by: Some("lazygit".to_owned()),
            ..Caller::default()
        }) == Some((
            FactKind::Claim,
            "git commit · ~/projects/skagent · started by lazygit".to_owned()
        ))
    );
    ensure!(
        caller(Caller {
            program: "ssh".to_owned(),
            remote_command: Some("uptime".to_owned()),
            ..Caller::default()
        }) == Some((FactKind::Claim, "ssh · uptime".to_owned()))
    );
    ensure!(
        caller(Caller {
            program: "ssh".to_owned(),
            shared: Some("~/.ssh/cm/git@github.com:22".to_owned()),
            ..Caller::default()
        }) == Some((
            FactKind::Claim,
            "ssh · shared connection ~/.ssh/cm/git@github.com:22".to_owned()
        ))
    );
    // ControlPath's %C names nobody.
    ensure!(
        caller(Caller {
            program: "ssh".to_owned(),
            shared: Some("~/.ssh/cm-3f2a9c41d07be6a85512c0de9a44b7310c5e2f18".to_owned()),
            ..Caller::default()
        }) == Some((FactKind::Claim, "ssh · a shared connection".to_owned()))
    );
    // Without a caller, nothing claims anything.
    ensure!(request_facts(&git(), None).len() == 1);
    Ok(())
}

#[test]
fn a_decryption_shows_the_file_apart() -> Result<()> {
    let touch = screen("decrypt-touch")?;
    ensure!(
        texts(&touch.facts)
            == [
                "1 file · for this computer",
                "~/nixos-config/secrets/wifi.age",
                "agenix · ~/nixos-config",
            ],
        "{:?}",
        texts(&touch.facts)
    );
    let kinds: Vec<FactKind> = touch.facts.iter().map(|fact| fact.kind).collect();
    ensure!(kinds == [FactKind::Target, FactKind::File, FactKind::Claim]);
    // The file keeps its last part when it is cut.
    ensure!(
        touch
            .facts
            .get(1)
            .and_then(|fact| fact.parts.first())
            .map(|part| part.cut)
            == Some(Cut::Path)
    );
    // An identity is named after its security key: no key chip.
    ensure!(
        !touch
            .facts
            .iter()
            .any(|fact| matches!(fact.icon, Icon::Key(_)))
    );
    let unknown = Request::Decrypt {
        by: Requester::Program {
            name: None,
            file: None,
            directory: None,
            command: None,
        },
    };
    ensure!(
        texts(&request_facts(&unknown, Some(&identity())))
            == ["1 file · for this computer", "a program skagent can't name"]
    );
    Ok(())
}

#[test]
fn a_forwarded_decryption_names_the_host_and_nobody_there() -> Result<()> {
    let forwarded = Request::Decrypt {
        by: Requester::Forwarded {
            host: named("build01.prod.example.com"),
            via: Some(named("bastion.example.com")),
        },
    };
    let facts = request_facts(&forwarded, Some(&identity()));
    ensure!(
        texts(&facts)
            == [
                "1 file · for build01.prod.example.com",
                "via bastion.example.com",
            ],
        "{:?}",
        texts(&facts)
    );
    let unverified = Request::Decrypt {
        by: Requester::Forwarded {
            host: Host::Unverified,
            via: None,
        },
    };
    let facts = request_facts(&unverified, Some(&identity()));
    ensure!(texts(&facts) == ["1 file · for an unverified host"]);
    ensure!(facts.first().map(|fact| fact.kind) == Some(FactKind::Warning));
    Ok(())
}

#[test]
fn a_batch_shows_its_command_its_limits_and_where_it_was_started() -> Result<()> {
    let touch = screen("batch-touch")?;
    ensure!(
        texts(&touch.facts) == ["agenix rekey", "10 min", "agenix · ~/nixos-config"],
        "{:?}",
        texts(&touch.facts)
    );
    let command = touch.facts.first().context("no command")?;
    ensure!(command.icon == Icon::Terminal);
    ensure!(
        command.parts.first().map(|part| (part.look, part.cut)) == Some((Look::Mono, Cut::Command))
    );
    let files = Request::Batch {
        command: "agenix rekey".to_owned(),
        seconds: 600,
        files: Some(30),
        directory: None,
    };
    let facts = request_facts(&files, Some(&identity()));
    ensure!(texts(&facts) == ["agenix rekey", "10 min · up to 30 files", "agenix"]);
    Ok(())
}

#[test]
fn creating_an_identity_is_the_security_keys_own_fact() -> Result<()> {
    let facts = request_facts(&Request::Create, None);
    ensure!(texts(&facts) == ["New age identity on this security key", "skagent"]);
    ensure!(facts.first().map(|fact| &fact.icon) == Some(&Icon::Card));
    Ok(())
}

/// A security key's picture and name, wherever it is drawn.
#[test]
fn a_security_key_is_its_name_or_its_model_over_its_serial() -> Result<()> {
    let named = touch(Some(desk()), git());
    let tile = one(&named)?;
    ensure!(tile.face == Face::Emoji("🦊".to_owned()));
    ensure!(tile.name.as_deref() == Some("Desk 5C NFC") && tile.serial.is_none());
    ensure!(matches!(tile.frame, Frame::Ring { duration } if duration == Duration::from_secs(15)));

    let plain = touch(Some(unnamed(12_345_678)), git());
    let tile = one(&plain)?;
    ensure!(tile.face == Face::Device { yubikey: true });
    ensure!(tile.name.as_deref() == Some("YubiKey 5 Nano"));
    ensure!(
        tile.serial.as_deref() == Some("12\u{a0}345\u{a0}678"),
        "{:?}",
        tile.serial
    );

    // Another make: its name from USB, its drawing without the gold.
    let other = touch(Some(nitrokey()), git());
    let tile = one(&other)?;
    ensure!(tile.face == Face::Device { yubikey: false });
    ensure!(tile.name.as_deref() == Some("Nitrokey 3") && tile.serial.is_none());

    // Nobody knows which: the drawing, no name.
    let nobody = touch(None, git());
    ensure!(one(&nobody)?.name.is_none());
    Ok(())
}

#[test]
fn finding_looks_for_the_known_key_or_any() -> Result<()> {
    let known = screen("finding")?;
    ensure!(one(&known)?.frame == Frame::Looking { known: true });
    ensure!(one(&known)?.name.as_deref() == Some("Desk 5C NFC"));
    let unknown = screen("finding-unknown")?;
    ensure!(one(&unknown)?.frame == Frame::Looking { known: false });
    ensure!(one(&unknown)?.name.as_deref() == Some("Looking for your security key…"));
    Ok(())
}

#[test]
fn final_and_dead_end_screens_have_their_badges() -> Result<()> {
    for (name, badge, close) in [
        ("touch-again", Some(Badge::Again), Close::Cancel),
        ("signed", Some(Badge::Done), Close::None),
        ("batch-started", Some(Badge::Done), Close::None),
        ("loaded", Some(Badge::Done), Close::None),
        ("pair", Some(Badge::Again), Close::Cancel),
        ("no-key-known", Some(Badge::Plug), Close::Cancel),
        ("replug", Some(Badge::Replug), Close::Cancel),
        ("locked", Some(Badge::Lock), Close::Close),
        ("new-pin", Some(Badge::Pencil), Close::Close),
        ("timeout", Some(Badge::Clock), Close::Cancel),
        ("failed", Some(Badge::Failed), Close::Close),
        ("pin", None, Close::Cancel),
    ] {
        let screen = screen(name)?;
        ensure!(
            one(&screen)?.badge == badge,
            "{name}: {:?}",
            one(&screen)?.badge
        );
        ensure!(screen.close == close, "{name}: {:?}", screen.close);
    }
    Ok(())
}

/// The screens that wait for the user keep saying what for.
#[test]
fn waiting_screens_keep_the_requests_facts() -> Result<()> {
    for name in [
        "no-key-known",
        "replug",
        "locked",
        "new-pin",
        "timeout",
        "failed",
        "wrong-key",
    ] {
        let screen = screen(name)?;
        ensure!(
            screen.facts.first().map(Fact::text).as_deref() == Some("git@github.com"),
            "{name}: {:?}",
            texts(&screen.facts)
        );
    }
    // From an agent that doesn't say, the SSH key alone.
    let older = Screen::of(&State::Locked {
        key: Some(octopus()),
        security_key: Some(desk()),
        request: None,
    });
    ensure!(texts(&older.facts) == ["github-work"]);
    Ok(())
}

#[test]
fn the_status_line_says_what_went_wrong() -> Result<()> {
    let status = |name: &str| -> Result<(String, Tone, Extra)> {
        let screen = screen(name)?;
        let status = screen
            .status
            .with_context(|| format!("{name}: no status"))?;
        Ok((status.text, status.tone, status.extra))
    };
    ensure!(
        status("wrong-pin")?
            == (
                "Wrong PIN · 6 tries left".to_owned(),
                Tone::Error,
                Extra::None
            )
    );
    ensure!(
        status("replug")?
            == (
                "3 wrong PINs in a row".to_owned(),
                Tone::Warning,
                Extra::Tries(5)
            )
    );
    ensure!(
        status("timeout")?
            == (
                "Not touched in time · the PIN is kept".to_owned(),
                Tone::Warning,
                Extra::None
            )
    );
    let (text, tone, extra) = status("failed")?;
    ensure!(text == "Unplugged too early" && tone == Tone::Error);
    ensure!(matches!(extra, Extra::Closing(_)));
    let last_try = Screen::of(&State::Pin {
        key: octopus(),
        request: git(),
        security_key: Some(desk()),
        mistake: Some(Mistake { tries_left: 1 }),
    });
    ensure!(
        last_try.status.map(|status| status.text).as_deref()
            == Some("Wrong PIN · last try before the PIN locks")
    );
    Ok(())
}

#[test]
fn bottoms_are_the_field_the_button_or_the_command() -> Result<()> {
    ensure!(screen("timeout")?.body == Body::TryAgain);
    ensure!(screen("new-pin")?.body == Body::Command("ykman fido access change-pin"));
    // ykman is for YubiKeys: another make has its own tool.
    let other = Screen::of(&State::NewPin {
        key: Some(octopus()),
        security_key: Some(nitrokey()),
        request: None,
    });
    ensure!(other.body == Body::Empty);
    ensure!(matches!(
        screen("load-pin")?.body,
        Body::Pin { submit: "Load", .. }
    ));
    ensure!(matches!(
        screen("wrong-pin")?.body,
        Body::Pin { error: true, .. }
    ));
    Ok(())
}

#[test]
fn failures_say_why_in_the_words_of_what_was_asked() -> Result<()> {
    let failed = |reason, key: Option<Key>, security_key: Option<SecurityKey>, request| {
        let screen = Screen::of(&State::Failed {
            key,
            security_key,
            reason,
            request,
        });
        (
            screen.title,
            screen.status.map_or_default(|status| status.text),
        )
    };
    let decrypt = Request::Decrypt {
        by: Requester::Program {
            name: Some("age".to_owned()),
            file: None,
            directory: None,
            command: None,
        },
    };
    let cases = [
        (
            failed(
                Failure::NotOnKey,
                Some(octopus()),
                Some(desk()),
                Some(login(named("github.com"))),
            ),
            ("Couldn't log in", "It doesn't have github-work"),
        ),
        (
            failed(
                Failure::NotOnKey,
                Some(identity()),
                Some(desk()),
                Some(decrypt.clone()),
            ),
            ("Couldn't decrypt", "It doesn't have this identity"),
        ),
        (
            failed(
                Failure::NotForIdentity,
                Some(identity()),
                Some(desk()),
                Some(decrypt),
            ),
            (
                "Couldn't decrypt",
                "The file isn't encrypted to this identity",
            ),
        ),
        (
            failed(Failure::Unplugged, None, Some(desk()), None),
            ("Couldn't load keys", "Unplugged too early"),
        ),
        (
            failed(
                Failure::NotPluggedIn,
                Some(octopus()),
                Some(desk()),
                Some(git()),
            ),
            ("Couldn't sign", "It wasn't plugged in"),
        ),
        (
            failed(Failure::NotPluggedIn, None, None, Some(git())),
            ("Couldn't sign", "No security key was plugged in in time"),
        ),
        (
            failed(
                Failure::Duplicate,
                Some(octopus()),
                Some(desk()),
                Some(git()),
            ),
            ("Couldn't sign", "Two security keys claim to be this one"),
        ),
    ];
    for ((title, text), (expected_title, expected_text)) in cases {
        ensure!(
            title == expected_title && text == expected_text,
            "{title} / {text}"
        );
    }
    Ok(())
}

#[test]
fn a_wrong_key_shows_both_and_names_the_one_plugged_in() -> Result<()> {
    let wrong = screen("wrong-key")?;
    let Picture::Swap { from, to } = &wrong.picture else {
        bail!("not a swap: {:?}", wrong.picture);
    };
    ensure!(from.frame == Frame::Faded && to.frame == Frame::Missing);
    ensure!(from.face == Face::Emoji("🐢".to_owned()));
    ensure!(
        wrong.status.map(|status| status.text).as_deref()
            == Some("🐢 Keychain 5 Nano doesn't have github-work")
    );
    // In a row, an unnamed YubiKey is its serial alone.
    let unnamed_other = Screen::of(&State::WrongKey {
        key: octopus(),
        security_key: Some(desk()),
        other: Some(unnamed(12_345_678)),
        request: None,
    });
    let Picture::Swap { from, .. } = &unnamed_other.picture else {
        bail!("not a swap");
    };
    ensure!(from.name.is_none() && from.serial.as_deref() == Some("12\u{a0}345\u{a0}678"));
    ensure!(
        unnamed_other.status.map(|status| status.text).as_deref()
            == Some("YubiKey\u{a0}12\u{a0}345\u{a0}678 doesn't have github-work")
    );
    Ok(())
}

#[test]
fn select_blinks_every_security_key_that_could_be_it() -> Result<()> {
    let select = screen("select")?;
    let Picture::Row { tiles, more, mode } = &select.picture else {
        bail!("not a row: {:?}", select.picture);
    };
    ensure!(*mode == RowMode::Select && more.is_none() && tiles.len() == 3);
    let names: Vec<Option<&str>> = tiles.iter().map(|tile| tile.name.as_deref()).collect();
    ensure!(
        names == [Some("Desk 5C NFC"), Some("Keychain 5 Nano"), None],
        "{names:?}"
    );
    ensure!(tiles.iter().all(|tile| tile.frame == Frame::Blink));
    ensure!(select.facts.first().map(Fact::text).as_deref() == Some("git@github.com"));
    Ok(())
}

#[test]
fn any_key_shows_whose_keys_differ_under_them() -> Result<()> {
    let same = screen("any-key")?;
    let Picture::Row { tiles, mode, .. } = &same.picture else {
        bail!("not a row");
    };
    ensure!(*mode == RowMode::Plug && tiles.iter().all(|tile| tile.keys.is_empty()));
    // One key on both: its chip says it once.
    ensure!(texts(&same.facts).contains(&"github-work".to_owned()));

    let pen = key(Some("🖋️"), "github-sign");
    let different = Screen::of(&State::AnyKey {
        keys: vec![octopus(), pen.clone()],
        security_keys: vec![desk(), unnamed(12_345_678)],
        holders: vec![Some(desk()), Some(unnamed(12_345_678))],
        request: Some(git()),
    });
    let Picture::Row { tiles, .. } = &different.picture else {
        bail!("not a row");
    };
    let keys: Vec<&Vec<(Glyph, String)>> = tiles.iter().map(|tile| &tile.keys).collect();
    ensure!(
        keys == [
            &vec![(Glyph::Emoji("🐙".to_owned()), "github-work".to_owned())],
            &vec![(Glyph::Emoji("🖋️".to_owned()), "github-sign".to_owned())],
        ],
        "{keys:?}"
    );
    ensure!(
        texts(&different.facts) == ["Git signature"],
        "{:?}",
        texts(&different.facts)
    );
    Ok(())
}

#[test]
fn more_than_three_security_keys_are_two_and_the_rest() -> Result<()> {
    let keys: Vec<SecurityKey> = [11_111_111, 22_222_222, 33_333_333, 44_444_444]
        .into_iter()
        .map(unnamed)
        .collect();
    let screen = Screen::of(&State::AnyKey {
        keys: vec![octopus(); 4],
        security_keys: keys,
        holders: Vec::new(),
        request: Some(git()),
    });
    let Picture::Row { tiles, more, .. } = &screen.picture else {
        bail!("not a row");
    };
    ensure!(tiles.len() == 2);
    let more = more.as_ref().context("no +N")?;
    ensure!(more.count == 2 && more.faces.len() == 2);
    // None known at all: one dashed drawing with a plug.
    let none = Screen::of(&State::AnyKey {
        keys: vec![octopus()],
        security_keys: Vec::new(),
        holders: Vec::new(),
        request: None,
    });
    ensure!(one(&none)?.badge == Some(Badge::Plug));
    ensure!(none.title == "Plug in a security key");
    Ok(())
}

#[test]
fn loaded_keys_are_tiles_five_at_most() -> Result<()> {
    let keys: Vec<Key> = ["a", "b", "c", "d", "e", "f", "g"]
        .iter()
        .map(|label| key(None, label))
        .collect();
    let screen = Screen::of(&State::Loaded {
        security_key: Some(desk()),
        keys,
    });
    let Body::Tiles { glyphs, more } = &screen.body else {
        bail!("no tiles: {:?}", screen.body);
    };
    ensure!(glyphs.len() == 5 && *more == 2);
    ensure!(glyphs.first() == Some(&Glyph::Initial("A".to_owned())));
    ensure!(screen.title == "Loaded 7 keys");
    Ok(())
}

#[test]
fn the_announcement_says_everything_uncut() -> Result<()> {
    let touch = screen("touch-unnamed-yubikey")?;
    ensure!(
        touch.announcement
            == "Touch to log in, YubiKey 5C NFC 41\u{a0}183\u{a0}222, git@github.com, github-work, \
                git push · oddlama/skagent.git · started by code",
        "{}",
        touch.announcement
    );
    let replug = screen("replug")?;
    ensure!(
        replug
            .announcement
            .ends_with("3 wrong PINs in a row, 5 tries left")
    );
    Ok(())
}

#[test]
fn small_words_read_right() {
    assert_eq!(grouped_digits(12_345_678), "12\u{a0}345\u{a0}678");
    assert_eq!(grouped_digits(1_234), "1\u{a0}234");
    assert_eq!(grouped_digits(999), "999");
    assert_eq!(
        short_fingerprint("SHA256:+DiY3wvvV6TuJJ"),
        "SHA256:+DiY3wvv…"
    );
    assert_eq!(short_fingerprint("SHA256:short"), "SHA256:short");
    assert_eq!(about(90), "90 s");
    assert_eq!(about(600), "10 min");
    assert_eq!(about(601), "11 min");
    assert_eq!(about(7200), "2 h");
    assert_eq!(tries_left(1), "1 try left");
    assert_eq!(tries_left(6), "6 tries left");
    assert_eq!(glyph(&key(None, "-deploy")), Glyph::Initial("D".to_owned()));
    assert_eq!(glyph(&key(None, "")), Glyph::Initial("?".to_owned()));
}
