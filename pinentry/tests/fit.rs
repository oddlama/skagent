//! Where everything sits and what fits, by design v7's rules: the headline
//! at 21 px for two lines or 18 px for three, a host whole on its line if
//! it fits there, the command word by word with its program never cut, and
//! the slot never moving.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use anyhow::{Context as _, Result, bail, ensure};
use skagent_pinentry::fit::{
    COMMAND_WIDTH, FOOTER_TOP, Fitted, HEIGHT, Kind, Laid, MESSAGE_GAP, MESSAGE_LINE, PIN_DOT,
    PIN_DOTS_ROOM, Row, SLOT_TOP, WORD_JOINER, ZERO_WIDTH_SPACE, bottom, breakable, card_height,
    command_rows, fit, middle_of_host, pin_dots, shortened_path, window_height,
};
use skagent_pinentry::fixtures::{NAMES, fixture};
use skagent_pinentry::screen::{Breaks, Command, Line, Look, Screen, Slot, Words, text_of};
use skagent_popup::{Caller, Host, Request, Requester, State};
use support::{
    Fixed, commit, desk, git_commit, github, host_key, identity, named, octopus, own, pin, push,
    ran, touch,
};

fn fitted(state: &State) -> Fitted {
    fit(&Screen::of(state), &Fixed)
}

/// How far a fitted screen's text may reach: above the most message lines
/// it shows, which it does while the popup hasn't the keyboard.
fn room(fitted: &Fitted) -> f32 {
    let screen = &fitted.screen;
    let lines = screen.messages(false).len();
    if lines > 0 {
        SLOT_TOP - MESSAGE_GAP - MESSAGE_LINE * f32::from(u8::try_from(lines).unwrap_or(u8::MAX))
    } else if screen.slot == Slot::None {
        FOOTER_TOP
    } else {
        SLOT_TOP
    }
}

fn rows(fitted: &Fitted) -> Result<Vec<String>> {
    match &fitted.line {
        Some(Laid::Command { rows, .. }) => Ok(rows.iter().map(Row::text).collect()),
        line => bail!("no command: {line:?}"),
    }
}

/// Text as read: without what says where lines break.
fn read(text: &str) -> String {
    text.replace([ZERO_WIDTH_SPACE, WORD_JOINER], "")
        .replace('\u{a0}', " ")
}

fn login(user: &str, host: &str, via: Option<&str>, caller: Option<Caller>) -> State {
    pin(Request::Login {
        user: user.to_owned(),
        host: named(host),
        via: via.map(named),
        further: Vec::new(),
        by: caller,
    })
}

#[test]
fn every_screen_of_the_design_fits_above_its_slot() -> Result<()> {
    for name in NAMES {
        let fixture = fixture(name).context("a fixture without data")?;
        let fitted = fitted(&fixture.state);
        ensure!(
            bottom(&fitted) <= room(&fitted),
            "{name}: {} > {}",
            bottom(&fitted),
            room(&fitted)
        );
    }
    Ok(())
}

#[test]
fn a_short_headline_takes_one_line_at_21_px() {
    let fitted = fitted(&pin(github()));
    assert!(!fitted.small);
    assert_eq!(fitted.headline_lines, 1);
    assert_eq!(fitted.window_height(), HEIGHT);
}

#[test]
fn a_host_that_fits_on_a_line_moves_there_whole() -> Result<()> {
    // "Log in as root to" and the host on the next line, not
    // "build01.prod." and "example.com".
    let fitted = fitted(&login("root", "build01.prod.example.com", None, None));
    ensure!(!fitted.small && fitted.headline_lines == 2);
    let host = fitted
        .screen
        .headline
        .iter()
        .find(|words| words.look == Look::Target)
        .context("no host")?;
    ensure!(!host.text.contains(ZERO_WIDTH_SPACE), "{:?}", host.text);
    ensure!(read(&host.text) == "build01.prod.example.com");
    Ok(())
}

#[test]
fn a_long_host_breaks_after_its_dots_at_18_px() -> Result<()> {
    let fitted = fitted(&login(
        "ec2-user",
        "ec2-203-0-113-25.eu-central-1.compute.amazonaws.com",
        None,
        None,
    ));
    ensure!(fitted.small && fitted.headline_lines == 3, "{fitted:?}");
    let host = fitted
        .screen
        .headline
        .iter()
        .find(|words| words.look == Look::Target)
        .context("no host")?;
    // After each dot but the last, never at a hyphen.
    ensure!(
        host.text
            == "ec2\u{2060}-\u{2060}203\u{2060}-\u{2060}0\u{2060}-\u{2060}113\u{2060}-\u{2060}25.\u{200b}eu\u{2060}-\u{2060}central\u{2060}-\u{2060}1.\u{200b}compute.\u{200b}amazonaws.com"
            .replace("\u{2060}-\u{2060}", "-\u{2060}"),
        "{:?}",
        host.text
    );
    Ok(())
}

#[test]
fn a_host_too_long_for_three_lines_is_shortened_in_the_middle() -> Result<()> {
    let long = "a-very-long-label.with-another-long-label.and-yet-another-label.and-more.and-even-more-labels.ec2.eu-central-1.compute.amazonaws.com";
    let fitted = fitted(&login("ec2-user", long, None, None));
    ensure!(fitted.small && fitted.headline_lines == 3);
    let headline = read(&text_of(&fitted.screen.headline));
    // Its start and whose it is stay.
    ensure!(headline.contains("a-very-long-label"), "{headline}");
    ensure!(
        headline.contains('…') && headline.ends_with("amazonaws.com"),
        "{headline}"
    );
    ensure!(
        middle_of_host("ec2-203-0-113-25.eu-central-1.compute.amazonaws.com", 30)
            == "ec2-203-0-113-25…amazonaws.com"
    );
    ensure!(middle_of_host("short.example.com", 30) == "short.example.com");
    Ok(())
}

#[test]
fn breaks_go_where_the_value_allows() {
    let words = |text: &str, breaks| Words {
        text: text.to_owned(),
        look: Look::Target,
        breaks,
    };
    // A host: after its dots but between its last two labels.
    assert_eq!(
        breakable(&words("bastion.eu-central-1.example.com", Breaks::Host)),
        "bastion.\u{200b}eu-\u{2060}central-\u{2060}1.\u{200b}example.com"
    );
    // A path: after its slashes.
    assert_eq!(
        breakable(&words("~/a/b-c", Breaks::Path)),
        "~/\u{200b}a/\u{200b}b-\u{2060}c"
    );
    // A name: nowhere.
    assert_eq!(
        breakable(&words("Desk 5C NFC", Breaks::Never)),
        "Desk\u{a0}5C\u{a0}NFC"
    );
    assert_eq!(
        breakable(&words("replication-password.age", Breaks::Never)),
        "replication-\u{2060}password.\u{2060}age"
    );
}

#[test]
fn the_command_is_laid_out_word_by_word_and_its_program_is_never_cut() -> Result<()> {
    let fitted = fitted(&login(
        "root",
        "build01.prod.example.com",
        None,
        Some(Caller {
            program: "ssh".to_owned(),
            command: Some(ran("timeout 40", "ssh build01 sudo nixos-rebuild switch")),
            ..Caller::default()
        }),
    ));
    ensure!(
        rows(&fitted)? == ["timeout 40 ssh build01 sudo", "nixos-rebuild switch"],
        "{:?}",
        rows(&fitted)?
    );
    let Some(Laid::Command { rows, .. }) = &fitted.line else {
        bail!("no command");
    };
    let kinds: Vec<Kind> = rows
        .iter()
        .flat_map(|row| row.pieces.iter().map(|piece| piece.kind))
        .collect();
    ensure!(kinds == [Kind::Faint, Kind::Program, Kind::Argument, Kind::Argument]);
    Ok(())
}

#[test]
fn a_command_too_long_for_two_rows_ends_in_an_ellipsis() -> Result<()> {
    let words: Vec<String> = "ssh build01 sudo systemctl restart postgresql-replication.service && journalctl -fu postgresql && echo all done here and there"
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let command = Command::of(None, &[], &words).context("no command")?;
    let rows = command_rows(&command, &Fixed, COMMAND_WIDTH, 2);
    ensure!(rows.len() == 2);
    let last = rows.last().context("no rows")?.text();
    ensure!(last.ends_with('…'), "{last}");
    // As many as it takes, for Details.
    ensure!(command_rows(&command, &Fixed, 200., 0).len() > 2);
    Ok(())
}

#[test]
fn a_long_directory_is_shortened_in_the_middle_beside_its_program() -> Result<()> {
    let caller = Caller {
        directory: Some("~/projects/customer-portal-frontend/skagent-integration".to_owned()),
        ..commit()
    };
    let fitted = fitted(&touch(
        Request::Sign {
            namespace: "git".to_owned(),
            by: Some(caller),
            from: None,
        },
        Some(desk()),
    ));
    let rows = rows(&fitted)?;
    let [first] = rows.as_slice() else {
        bail!("{rows:?}");
    };
    ensure!(
        first.starts_with("~/") && first.contains("…/skagent-integration $ git commit"),
        "{first}"
    );
    ensure!(shortened_path("~/projects/x", |_| true) == "~/projects/x");
    ensure!(
        shortened_path("~/projects/customer/skagent", |text| text.chars().count()
            <= 16)
            == "~/proje…/skagent"
    );
    ensure!(
        shortened_path("~/projects/customer/skagent", |text| text.chars().count()
            <= 6)
            == "…agent"
    );
    Ok(())
}

#[test]
fn a_word_wider_than_a_row_is_broken_in_it() -> Result<()> {
    let words = vec![
        "nix".to_owned(),
        "run".to_owned(),
        ".#a-flake-output-whose-name-is-far-too-long-for-any-single-row-of-the-popup".to_owned(),
    ];
    let command = Command::of(None, &[], &words).context("no command")?;
    let rows = command_rows(&command, &Fixed, COMMAND_WIDTH, 0);
    ensure!(rows.len() >= 3, "{rows:?}");
    ensure!(rows.first().map(Row::text).as_deref() == Some("nix run"));
    let whole: String = rows.iter().skip(1).map(Row::text).collect();
    ensure!(whole == words.get(2).cloned().unwrap_or_default());
    Ok(())
}

#[test]
fn the_command_gives_way_before_the_hop_that_was_verified() -> Result<()> {
    let caller = Caller {
        command: Some(ran(
            "",
            "git commit --amend --no-edit --reset-author --date now",
        )),
        directory: Some("~/projects/customer-portal-frontend/skagent-integration".to_owned()),
        ..commit()
    };
    let state = State::Touch {
        key: octopus(),
        request: Request::Login {
            user: "ec2-user".to_owned(),
            host: named("ec2-203-0-113-25.eu-central-1.compute.amazonaws.com"),
            via: Some(named("bastion.eu-central-1.corp.example.com")),
            further: Vec::new(),
            by: Some(caller),
        },
        security_key: Some(own(
            "Office YubiKey 5C NFC, the backup in the top drawer, left side",
            "🗄️",
            31_415_926,
        )),
        timeout_ms: 15_000,
        again: false,
        grant: None,
        warning: None,
    };
    let fitted = fitted(&state);
    ensure!(bottom(&fitted) <= room(&fitted));
    ensure!(fitted.via_lines >= 1, "the hop gave way: {fitted:?}");
    let shortened = match &fitted.line {
        Some(Laid::Command { rows, .. }) => rows.len() < 2,
        _ => true,
    };
    ensure!(shortened, "{:?}", fitted.line);
    Ok(())
}

#[test]
fn the_slots_words_get_smaller_before_they_are_cut() -> Result<()> {
    let state = State::NoKey {
        key: Some(octopus()),
        security_key: Some(own("Keychain 5 Nano in the desk drawer", "🐢", 1)),
        request: Some(git_commit()),
        wait: None,
    };
    ensure!(fitted(&state).slot_small);
    ensure!(!fitted(&touch(github(), Some(desk()))).slot_small);
    Ok(())
}

#[test]
fn the_card_grows_the_window_as_much_above_as_below() -> Result<()> {
    let one = fitted(&pin(Request::Login {
        user: "git".to_owned(),
        host: host_key(),
        via: None,
        further: Vec::new(),
        by: Some(push()),
    }));
    // A label, the fingerprint on one line, the hint.
    ensure!((one.card - 87.).abs() < 0.01, "{}", one.card);
    ensure!((one.window_height() - (HEIGHT + 2. * (8. + 87.))).abs() < 0.01);
    let two = fitted(&pin(Request::Login {
        user: "root".to_owned(),
        host: Host::HostKey {
            fingerprint: "SHA256:Zx6RsvKWz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA".to_owned(),
        },
        via: Some(host_key()),
        further: Vec::new(),
        by: None,
    }));
    ensure!(two.card > one.card);
    ensure!(card_height(&Screen::of(&pin(github())), &Fixed).abs() < f32::EPSILON);
    // Many hosts nobody named: three on the card, the hint says where the
    // rest are, and the window grows no further.
    let unknown = |hash: &str| Host::HostKey {
        fingerprint: format!("SHA256:{hash}"),
    };
    let chain = fitted(&pin(Request::Login {
        user: "root".to_owned(),
        host: unknown("Zx6RsvKWz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA"),
        via: Some(host_key()),
        further: vec![
            unknown("aaaaKWz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA"),
            unknown("bbbbKWz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA"),
            unknown("ccccKWz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA"),
        ],
        by: None,
    }));
    ensure!(chain.screen.card.len() == 3 && chain.screen.card_more == 2);
    // Three labels and values, and a hint of two lines.
    ensure!(
        (chain.card - (12. + 3. * (18. + 4. + 18. + 4.) + 2. * 17. + 14.)).abs() < 0.01,
        "{}",
        chain.card
    );
    ensure!((window_height(0.) - HEIGHT).abs() < f32::EPSILON);
    Ok(())
}

#[test]
fn plain_lines_keep_a_host_whole_when_it_fits() -> Result<()> {
    let state = pin(Request::Decrypt {
        by: Requester::Forwarded {
            host: named("build01.prod.example.com"),
            via: Some(named("bastion.example.com")),
            further: Vec::new(),
        },
    });
    let hop = fitted(&state);
    ensure!(hop.via_lines == 1);
    let via = hop.screen.via.as_ref().context("no hop")?;
    ensure!(!text_of(&via.words).contains(ZERO_WIDTH_SPACE));
    // The file of a decryption with nothing else known: its directory,
    // broken after slashes.
    let file = State::Touch {
        key: identity(),
        request: Request::Decrypt {
            by: Requester::Program {
                name: None,
                file: Some(
                    "~/nixos-config/hosts/build01/secrets/services/postgresql/replication-password.age"
                        .to_owned(),
                ),
                directory: None,
                command: None,
            },
        },
        security_key: Some(desk()),
        timeout_ms: 15_000,
        again: false, grant: None, warning: None, };
    let place = fitted(&file);
    ensure!(place.line == Some(Laid::Plain(2)), "{:?}", place.line);
    let Some(Line::Plain(plain)) = &place.screen.line else {
        bail!("no plain line");
    };
    ensure!(text_of(&plain.words).contains("/\u{200b}"));
    Ok(())
}

/// A typed PIN's dots are drawn whole: as many as fit, never one cut in
/// half by the submit button; a short PIN's all.
#[test]
fn a_pins_dots_are_drawn_whole() -> Result<()> {
    let (diameter, apart) = PIN_DOT;
    let width = |dots: usize| -> Result<f32> {
        let count = u16::try_from(dots).context("dots")?;
        Ok(f32::from(count) * (diameter + apart) - apart)
    };
    ensure!(pin_dots(0) == 0 && pin_dots(8) == 8);
    let most = pin_dots(usize::MAX);
    ensure!(most >= 16, "only {most} dots fit");
    ensure!(width(most)? <= PIN_DOTS_ROOM, "{most} dots overflow");
    ensure!(
        width(most.saturating_add(1))? > PIN_DOTS_ROOM,
        "one more would fit"
    );
    ensure!(pin_dots(63) == most);
    Ok(())
}

/// What a PIN screen says leaves room for the two message lines it shows
/// while the popup hasn't the keyboard, also when it says a lot: nothing
/// moves when the keyboard comes or goes, and nothing runs into them.
#[test]
fn a_full_pin_screen_leaves_room_for_two_message_lines() -> Result<()> {
    let host = "build-runner-07.eu-central-1.compute.internal.example.com";
    let via = "bastion-north-02.eu-central-1.compute.internal.example.com";
    let caller = Caller {
        command: Some(support::ran(
            "",
            "ansible-playbook -i inventories/production/hosts.yml site.yml --limit webservers",
        )),
        ..support::push()
    };
    let mut state = login("deploy", host, Some(via), Some(caller));
    if let State::Pin { mistake, .. } = &mut state {
        *mistake = Some(skagent_popup::Mistake::wrong(6));
    }
    let fitted = fitted(&state);
    ensure!(fitted.screen.messages(false).len() == 2);
    let two_lines = SLOT_TOP - MESSAGE_GAP - 2. * MESSAGE_LINE;
    ensure!(
        bottom(&fitted) <= two_lines,
        "{} > {two_lines}",
        bottom(&fitted)
    );
    Ok(())
}
