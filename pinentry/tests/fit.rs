//! What fits of a screen, by design v6's rules: values take a second line,
//! then give way by their kind, then whole parts give way in order.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Context as _, Result, ensure};
use skagent_pinentry::fit::{
    HEIGHT, Measure, Run, Style, TILE, TILE_SMALLER, cut_value, fit, fit_fact, height,
};
use skagent_pinentry::fixtures::{NAMES, fixture};
use skagent_pinentry::screen::{Cut, Fact, FactKind, Icon, Look, Screen};
use skagent_popup::{Caller, Host, Key, Request, SecurityKey, State};

/// Every character as wide as its style's average: wraps anywhere.
struct Fixed;

impl Fixed {
    fn width(style: Style) -> f32 {
        match style {
            Style::Title => 10.,
            Style::Name => 6.5,
            Style::RowName => 6.,
            Style::Chip {
                look: Look::Mono, ..
            } => 8.5,
            Style::Chip { target: true, .. } => 8.,
            Style::Status | Style::Chip { target: false, .. } => 7.,
        }
    }
}

impl Measure for Fixed {
    fn lines(&self, runs: &[Run<'_>], width: f32) -> usize {
        let total: f32 = runs
            .iter()
            .map(|run| Self::width(run.style) * count(run.text))
            .sum();
        if total <= 0. {
            return 0;
        }
        // Whole lines, rounded up.
        let lines = (total / width).ceil();
        (1..=u8::MAX)
            .find(|candidate| f32::from(*candidate) >= lines)
            .map_or(usize::MAX, usize::from)
    }
}

/// Characters that take room: a word joiner and a zero-width space don't.
fn count(text: &str) -> f32 {
    let visible = text
        .chars()
        .filter(|character| !matches!(character, '\u{200b}' | '\u{2060}'))
        .count();
    u16::try_from(visible).map_or(f32::MAX, f32::from)
}

fn octopus() -> Key {
    Key {
        emoji: Some("🐙".to_owned()),
        label: "github-work".to_owned(),
        fingerprint: "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ".to_owned(),
    }
}

fn named(name: &str) -> Host {
    Host::Named {
        name: name.to_owned(),
        others: 0,
    }
}

/// Every value at its longest, as on a busy desk: the touch, or with
/// `pin` the PIN with its field.
fn everything_long(pin: bool) -> Screen {
    let key = Key {
        label: "infrastructure-deploy-production-eu-west-1-bastion-access-key-01".to_owned(),
        ..octopus()
    };
    let request = Request::Login {
        user: "ec2-user".to_owned(),
        host: named("ec2-203-0-113-25.eu-central-1.compute.amazonaws.com"),
        via: Some(named("bastion.eu-central-1.corp.example.com")),
        by: Some(Caller {
            program: "git".to_owned(),
            action: Some("commit".to_owned()),
            directory: Some("~/projects/customer-portal-frontend/skagent-integration".to_owned()),
            started_by: Some("lazygit".to_owned()),
            ..Caller::default()
        }),
    };
    let security_key = Some(SecurityKey {
        emoji: Some("🗄️".to_owned()),
        own_name: true,
        ..SecurityKey::named("Office YubiKey 5C NFC, the backup in the top drawer, left side")
    });
    Screen::of(&if pin {
        State::Pin {
            key,
            request,
            security_key,
            mistake: None,
        }
    } else {
        State::Touch {
            key,
            request,
            security_key,
            timeout_ms: 15_000,
            again: false,
        }
    })
}

#[test]
fn the_designs_screens_fit_as_they_are() -> Result<()> {
    for name in NAMES {
        let (state, waiting) = fixture(name).with_context(|| format!("no fixture {name}"))?;
        let screen = Screen::of(&state);
        let fitted = fit(&screen, &Fixed, !waiting.is_empty());
        ensure!(
            fitted.screen.facts.len() == screen.facts.len() && fitted.tile == TILE,
            "{name} gave way: {fitted:?}"
        );
        ensure!(
            height(&fitted, &Fixed, !waiting.is_empty()) <= HEIGHT,
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn a_host_keeps_its_last_two_labels() {
    let host = "ec2-203-0-113-25.eu-central-1.compute.amazonaws.com";
    assert_eq!(
        cut_value(host, Cut::Host, 30),
        "ec2-203-0-113-25…amazonaws.com"
    );
    // Nothing that would read like another domain: whole labels or the
    // start of the first.
    assert_eq!(cut_value(host, Cut::Host, 20), "ec2-20…amazonaws.com");
    assert_eq!(cut_value("github.com", Cut::Host, 5), "githu…");
    assert_eq!(cut_value(host, Cut::Host, 100), host);
}

#[test]
fn a_path_keeps_its_last_part_and_a_command_its_start() {
    let path = "~/projects/customer-portal-frontend/skagent-integration";
    assert_eq!(
        cut_value(path, Cut::Path, 30),
        "~/projects…/skagent-integration"
    );
    // Too short for the last part: its end.
    assert_eq!(cut_value(path, Cut::Path, 12), "…-integration");
    assert_eq!(
        cut_value(
            "nix run .#agenix-rekey.x86_64-linux.rekey",
            Cut::Command,
            20
        ),
        "nix run .#agenix-rek…"
    );
    assert_eq!(cut_value("fixed words", Cut::Keep, 3), "fixed words");
}

#[test]
fn a_value_takes_a_second_line_before_it_is_cut() -> Result<()> {
    let fact = Fact {
        kind: FactKind::Target,
        icon: Icon::Globe,
        parts: vec![
            skagent_pinentry::screen::Part {
                text: "root@".to_owned(),
                look: Look::Soft,
                cut: Cut::Keep,
            },
            skagent_pinentry::screen::Part {
                text: "build01.prod.example.com.internal".to_owned(),
                look: Look::Strong,
                cut: Cut::Host,
            },
        ],
    };
    let (two, lines) = fit_fact(&fact, &Fixed, 2);
    // Whole, as drawn: broken at its dots.
    ensure!(lines == 2 && visible(&two) == visible(&fact), "{two:?}");
    let (one, lines) = fit_fact(&fact, &Fixed, 1);
    ensure!(lines == 1);
    let host = one.parts.get(1).context("no host")?;
    ensure!(
        visible_text(&host.text).ends_with("…example.com.internal")
            || visible_text(&host.text).ends_with("…com.internal"),
        "{}",
        host.text
    );
    Ok(())
}

#[test]
fn who_asks_lets_started_by_go_before_its_directory_is_cut() -> Result<()> {
    let screen = everything_long(false);
    let requester = screen
        .facts
        .iter()
        .find(|fact| fact.kind == FactKind::Claim)
        .context("no requester")?;
    let (cut, lines) = fit_fact(requester, &Fixed, 1);
    ensure!(lines == 1);
    ensure!(!cut.text().contains("started by"), "{}", cut.text());
    ensure!(cut.text().starts_with("git commit · "), "{}", cut.text());
    ensure!(
        cut.text().ends_with("/skagent-integration"),
        "{}",
        cut.text()
    );
    Ok(())
}

#[test]
fn a_tall_screen_gives_way_in_order() -> Result<()> {
    let screen = everything_long(false);
    let fitted = fit(&screen, &Fixed, false);
    ensure!(height(&fitted, &Fixed, false) <= HEIGHT, "{fitted:?}");
    // Who asks goes first; the SSH key and the hop stay.
    ensure!(fitted.dropped_requester);
    ensure!(
        !fitted
            .screen
            .facts
            .iter()
            .any(|fact| fact.kind == FactKind::Claim)
    );
    ensure!(
        fitted
            .screen
            .facts
            .iter()
            .filter(|fact| fact.kind == FactKind::Neutral)
            .count()
            == 2
    );
    // The security key's name is never dropped.
    ensure!(fitted.screen.picture == screen.picture);
    Ok(())
}

#[test]
fn with_more_still_the_title_takes_one_line_and_the_picture_shrinks() -> Result<()> {
    // The PIN field below, a title of three lines' worth, every fact at two
    // lines.
    let mut screen = everything_long(true);
    screen.title = "Enter the PIN to log in with a security key whose title runs long".to_owned();
    let fitted = fit(&screen, &Fixed, false);
    ensure!(fitted.dropped_requester);
    ensure!(fitted.title_lines == 1, "{fitted:?}");
    ensure!(fitted.tile <= TILE_SMALLER, "{}", fitted.tile);
    ensure!(height(&fitted, &Fixed, false) <= HEIGHT);
    // What it says stays: the target, the hop, the key.
    ensure!(fitted.screen.facts.len() == 3 && !fitted.dropped_neutral);
    Ok(())
}

/// `text` without what marks where its lines may break.
fn visible_text(text: &str) -> String {
    text.replace(['\u{200b}', '\u{2060}'], "")
}

/// `fact`'s text without what marks where its lines may break.
fn visible(fact: &Fact) -> String {
    visible_text(&fact.text())
}
