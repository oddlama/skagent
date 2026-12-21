//! Design v7.2's card under the popup: what agreeing also grants, said
//! with the PIN or the touch that agrees to it; what to do after a failure
//! that stays; the marks of a key's kind; making keys.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use jiff::Zoned;
use jiff::civil::date;
use jiff::tz::TimeZone;
use skagent_pinentry::fit::{HEIGHT, fit, note_height, window_height};
use skagent_pinentry::screen::{
    Badge, Close, Face, Field, Frame, Hours, Line, Mark, Note, NoteIcon, Picture, Ring, RowIcon,
    Screen, Slot, Tone, Value, clock, line_text, scope_words, text_of, until,
};
use skagent_popup::{
    Batched, CommandLine, Counted, Failure, Grant, Granted, Key, KeyKind, Request, Scope,
    SecurityKey, State, TouchPolicy, UsedUp, Warning,
};
use support::{Fixed, agenix, desk, github, identity, key, named, nitrokey, octopus};

/// 22:04 on a December evening, in UTC: what the agent's lifetimes count
/// from in these tests.
fn evening() -> Result<Zoned> {
    Ok(date(2026, 12, 18).at(22, 4, 0, 0).to_zoned(TimeZone::UTC)?)
}

const HOUR_MS: u64 = 3_600_000;

fn scope(signatures: bool, forwarded: bool) -> Scope {
    Scope {
        logins: true,
        signatures,
        forwarded,
    }
}

fn no_touch(signatures: bool, forwarded: bool) -> Grant {
    Grant {
        what: Granted::NoTouch {
            scope: scope(signatures, forwarded),
        },
        lasts_ms: HOUR_MS,
    }
}

fn pin_granting(request: Request, grant: Grant) -> State {
    State::Pin {
        key: octopus(),
        request,
        security_key: Some(desk()),
        mistake: None,
        grant: Some(grant),
        warning: None,
    }
}

fn touch_granting(key: Key, request: Request, grant: Option<Grant>) -> State {
    State::Touch {
        key,
        request,
        security_key: Some(desk()),
        timeout_ms: 15_000,
        again: false,
        grant,
        warning: None,
    }
}

fn note(screen: &Screen) -> Result<&Note> {
    screen.note.as_ref().context("no card")
}

/// The lines of `note`, as text.
fn lines(note: &Note) -> Vec<String> {
    note.lines.iter().map(|line| line_text(line)).collect()
}

fn words(words: &[&str]) -> CommandLine {
    CommandLine {
        wrappers: Vec::new(),
        words: words.iter().map(|word| (*word).to_owned()).collect(),
    }
}

/// Without nbsp and the like: as a screen reader reads it.
fn read(text: &str) -> String {
    text.replace(['\u{a0}', '\u{200b}', '\u{2060}'], " ")
}

#[test]
fn a_grant_says_its_scope_until_when_and_that_the_pin_agrees() -> Result<()> {
    let now = evening()?;
    for (signatures, said) in [(false, "logins"), (true, "logins and signatures")] {
        let screen = Screen::at(&pin_granting(github(), no_touch(signatures, false)), &now);
        let card = note(&screen)?;
        ensure!(text_of(&card.title) == format!("Then no touch for {said}"));
        // The scope is the one bold part.
        ensure!(
            card.title
                .iter()
                .filter(|words| words.look != skagent_pinentry::screen::Look::Plain)
                .map(|words| words.text.as_str())
                .eq([said])
        );
        ensure!(
            lines(card) == ["Until you lock the screen or unplug the key, 23:04 at the latest."],
            "{:?}",
            lines(card)
        );
        ensure!(card.foot == ["Typing your PIN agrees to this."]);
        ensure!(card.agreed && !card.warning && card.rows.is_empty());
        ensure!(card.icon == NoteIcon::Unlocked);
        // The request stays the request: a plain PIN field.
        ensure!(matches!(
            screen.slot,
            Slot::Pin {
                tone: Field::Normal,
                ..
            }
        ));
        ensure!(text_of(&screen.headline) == "Log in as git to github.com");
    }
    let touch = Screen::at(
        &touch_granting(octopus(), github(), Some(no_touch(false, false))),
        &now,
    );
    ensure!(note(&touch)?.foot == ["Your touch agrees to this."] && note(&touch)?.agreed);
    Ok(())
}

#[test]
fn forwarded_requests_in_a_grant_are_amber_on_the_card_the_slot_and_the_ring() -> Result<()> {
    let now = evening()?;
    let pin = Screen::at(&pin_granting(github(), no_touch(true, true)), &now);
    let card = note(&pin)?;
    ensure!(card.warning);
    let [row] = card.rows.as_slice() else {
        bail!("{:?}", card.rows);
    };
    ensure!(row.warning && row.icon == RowIcon::Warning);
    ensure!(line_text(&row.spans) == "Also when a remote host asks through a forwarded agent");
    ensure!(matches!(
        pin.slot,
        Slot::Pin {
            tone: Field::Warning,
            ..
        }
    ));
    let touch = Screen::at(
        &touch_granting(octopus(), github(), Some(no_touch(true, true))),
        &now,
    );
    ensure!(matches!(touch.slot, Slot::Touch { warning: true, .. }));
    let Picture::One(tile) = &touch.picture else {
        bail!("not one picture");
    };
    ensure!(matches!(
        tile.frame,
        Frame::Ring {
            ring: Ring::Warning,
            ..
        }
    ));
    Ok(())
}

#[test]
fn the_receipt_says_the_grant_is_in_place_and_how_to_end_it() -> Result<()> {
    let now = evening()?;
    let screen = Screen::at(
        &State::Signed {
            key: octopus(),
            request: github(),
            security_key: Some(desk()),
            grant: Some(no_touch(false, false)),
        },
        &now,
    );
    let card = note(&screen)?;
    ensure!(text_of(&card.title) == "Now no touch for logins" && !card.agreed);
    ensure!(card.foot == ["To end it sooner, unplug Desk 5C NFC or lock the screen."]);
    // There is a card to read: longer than a plain result.
    ensure!(
        screen
            .lingers
            .is_some_and(|lingers| lingers >= Duration::from_secs(4))
    );
    ensure!(screen.slot == Slot::None && screen.close == Close::Close);
    let plain = Screen::at(
        &State::Signed {
            key: octopus(),
            request: github(),
            security_key: Some(desk()),
            grant: None,
        },
        &now,
    );
    ensure!(plain.note.is_none() && plain.lingers < screen.lingers);
    Ok(())
}

#[test]
fn when_it_ends_is_a_clock_time_and_under_an_hour_also_how_soon() -> Result<()> {
    let now = evening()?;
    ensure!(clock(Duration::from_hours(1), &now, Hours::TwentyFour) == "23:04");
    ensure!(clock(Duration::from_mins(40), &now, Hours::TwentyFour) == "22:44");
    // Past midnight, still within a day: the time alone.
    ensure!(clock(Duration::from_hours(8), &now, Hours::TwentyFour) == "06:04");
    // More than a day away: the day too.
    ensure!(clock(Duration::from_hours(30), &now, Hours::TwentyFour) == "Sun 04:04");
    ensure!(until(Duration::from_hours(1), "23:04") == "23:04 at the latest");
    ensure!(until(Duration::from_mins(40), "22:44") == "in 40 min, at 22:44 at the latest");
    // The popup's own time zone.
    let berlin = date(2026, 12, 18)
        .at(22, 4, 0, 0)
        .to_zoned(TimeZone::get("Europe/Berlin").unwrap_or(TimeZone::fixed(jiff::tz::offset(1))))?;
    ensure!(clock(Duration::from_hours(1), &berlin, Hours::TwentyFour) == "23:04");
    let soon = Screen::at(
        &pin_granting(
            github(),
            Grant {
                lasts_ms: 40 * 60_000,
                ..no_touch(false, false)
            },
        ),
        &now,
    );
    ensure!(
        lines(note(&soon)?)
            == ["Until you lock the screen or unplug the key, in 40 min, at 22:44 at the latest."]
    );
    Ok(())
}

#[test]
fn details_say_everything_that_ends_a_grant() -> Result<()> {
    let screen = Screen::at(&pin_granting(github(), no_touch(true, false)), &evening()?);
    let ends = screen
        .details
        .iter()
        .find(|detail| detail.label == "Ends")
        .context("no Ends")?;
    ensure!(
        ends.value
            == Value::Text(
                "Locking the screen, unplugging the key, sleep or skagent forget; 23:04 at the \
                 latest"
                    .to_owned()
            )
    );
    Ok(())
}

/// Details say what a grant covers as the agent knows it: logins, and
/// signatures of any namespace, from where; a batch's for its command.
#[test]
fn details_say_what_a_grant_covers() -> Result<()> {
    let covers = |state: &State| -> Result<Value> {
        Ok(Screen::of(state)
            .details
            .into_iter()
            .find(|detail| detail.label == "Covers")
            .context("no Covers")?
            .value)
    };
    let text = |text: &str| Value::Text(text.to_owned());
    for (grant, said) in [
        (no_touch(false, false), "Logins, from this machine"),
        (
            no_touch(true, false),
            "Logins and all SSH signatures (git commits, tags, files), from this machine",
        ),
        (
            no_touch(true, true),
            "Logins and all SSH signatures (git commits, tags, files), from this machine and \
             through forwarded agents",
        ),
        (unlock(false, false), "Logins, from this machine"),
        (
            Grant {
                what: Granted::Batch {
                    of: Batched::Files,
                    at_most: None,
                    command: words(&["make"]),
                },
                lasts_ms: 600_000,
            },
            "The files this command decrypts",
        ),
    ] {
        ensure!(
            covers(&pin_granting(github(), grant))? == text(said),
            "{said}"
        );
    }
    // Nothing without a grant; a receipt has no Details, as no final
    // screen does: its card says what is in place.
    ensure!(covers(&support::pin(github())).is_err());
    let signed = State::Signed {
        key: octopus(),
        request: github(),
        security_key: Some(desk()),
        grant: Some(no_touch(false, false)),
    };
    ensure!(Screen::of(&signed).details.is_empty());
    Ok(())
}

/// One card per screen: a grant takes the place of a host key's
/// fingerprint, which Details then has whole.
#[test]
fn a_grant_takes_the_fingerprints_place_and_details_have_it_whole() -> Result<()> {
    let unknown = support::login_to(support::host_key());
    let screen = Screen::at(&pin_granting(unknown, no_touch(false, false)), &evening()?);
    ensure!(screen.card.is_empty() && screen.note.is_some());
    let host = screen
        .details
        .iter()
        .find(|detail| detail.label == "Host")
        .context("no Host")?;
    let Value::Noted { text, .. } = &host.value else {
        bail!("{:?}", host.value);
    };
    ensure!(
        !text.ends_with('…') && text.starts_with("SHA256:"),
        "{text}"
    );
    Ok(())
}

fn laptop(detached: bool) -> Key {
    Key {
        kind: Some(KeyKind {
            algorithm: "ssh-ed25519".to_owned(),
            post_quantum: false,
            this_machine: false,
            any_boot: false,
            touch: Some(if detached {
                TouchPolicy::UnlockedDetached
            } else {
                TouchPolicy::Unlocked
            }),
        }),
        ..key(Some("💼"), "work laptop")
    }
}

fn unlock(detached: bool, forwarded: bool) -> Grant {
    Grant {
        what: Granted::Unlock {
            scope: scope(false, forwarded),
            detached,
        },
        lasts_ms: HOUR_MS,
    }
}

#[test]
fn an_unlock_says_it_stays_in_memory_and_whether_unplugging_ends_it() -> Result<()> {
    let now = evening()?;
    let unlocking = Request::Unlock {
        command: Some(words(&["skagent", "ssh", "unlock", "work laptop"])),
    };
    let screen = Screen::at(
        &touch_granting(laptop(false), unlocking.clone(), Some(unlock(false, false))),
        &now,
    );
    ensure!(text_of(&screen.headline) == "Unlock work laptop");
    let Some(Line::Command(command)) = &screen.line else {
        bail!("{:?}", screen.line);
    };
    ensure!(command.program == "skagent ssh unlock" && command.arguments == ["'work laptop'"]);
    let card = note(&screen)?;
    ensure!(text_of(&card.title) == "Then no touch for logins from this machine");
    ensure!(
        lines(card)
            == [
                "The key stays unlocked in memory until you lock the screen or unplug the key, \
                 23:04 at the latest."
            ]
    );
    ensure!(
        card.foot
            == [
                "skagent’s notification counts what it signs and has a Stop button.",
                "Your touch agrees to this."
            ]
    );
    ensure!(card.rows.is_empty() && !card.warning);
    // Detached: unplugging doesn't end it, and a row says so.
    let detached = Screen::at(
        &touch_granting(laptop(true), unlocking.clone(), Some(unlock(true, false))),
        &now,
    );
    let card = note(&detached)?;
    ensure!(
        lines(card)
            == ["The key stays unlocked in memory until you lock the screen, 23:04 at the latest."]
    );
    let [row] = card.rows.as_slice() else {
        bail!("{:?}", card.rows);
    };
    ensure!(row.icon == RowIcon::Unplugged && !row.warning);
    ensure!(line_text(&row.spans) == "Also while Desk 5C NFC is unplugged");
    // Forwarded requests too: amber.
    let forwarded = Screen::at(
        &touch_granting(laptop(false), unlocking, Some(unlock(false, true))),
        &now,
    );
    ensure!(note(&forwarded)?.warning && note(&forwarded)?.rows.len() == 1);
    Ok(())
}

#[test]
fn a_batch_is_the_card_and_the_first_request_the_headline() -> Result<()> {
    let now = evening()?;
    let batch = |of, at_most| Grant {
        what: Granted::Batch {
            of,
            at_most,
            command: words(&["ansible-playbook", "site.yml"]),
        },
        lasts_ms: 600_000,
    };
    let signatures = Screen::at(
        &pin_granting(
            github(),
            batch(
                Batched::Signatures {
                    scope: Scope {
                        logins: true,
                        ..Scope::default()
                    },
                },
                Some(50),
            ),
        ),
        &now,
    );
    ensure!(text_of(&signatures.headline) == "Log in as git to github.com");
    let card = note(&signatures)?;
    ensure!(text_of(&card.title) == "Then no touch for the logins this command asks for");
    ensure!(lines(card) == ["For 10 min, up to 50 of them."]);
    ensure!(
        card.foot
            .first()
            .is_some_and(|line| line.contains("counts what it signs"))
    );
    let files = Screen::at(
        &touch_granting(identity(), agenix(), Some(batch(Batched::Files, None))),
        &now,
    );
    ensure!(text_of(&files.headline) == "Decrypt wifi.age");
    let card = note(&files)?;
    ensure!(text_of(&card.title) == "Then no touch for the files this command decrypts");
    ensure!(lines(card) == ["For 10 min."]);
    ensure!(
        card.foot
            .first()
            .is_some_and(|line| line.contains("counts what it decrypts"))
    );
    let started = Screen::at(
        &State::Signed {
            key: identity(),
            request: agenix(),
            security_key: Some(desk()),
            grant: Some(batch(Batched::Files, Some(30))),
        },
        &now,
    );
    let card = note(&started)?;
    ensure!(text_of(&card.title) == "Now no touch for the files this command decrypts");
    ensure!(lines(card) == ["For 10 min, 22:14 at the latest, up to 30 of them."]);
    ensure!(card.foot == ["To end it sooner, press Stop in skagent’s notification."]);
    Ok(())
}

fn remote() -> Request {
    Request::Login {
        user: "git".to_owned(),
        host: named("github.com"),
        via: Some(named("build01.prod.example.com")),
        further: Vec::new(),
        by: None,
    }
}

#[test]
fn a_remote_host_using_an_unlocked_key_is_a_warning_not_a_card() -> Result<()> {
    let now = evening()?;
    for state in [
        State::Pin {
            key: laptop(false),
            request: remote(),
            security_key: Some(desk()),
            mistake: None,
            grant: None,
            warning: Some(Warning::RemoteUsesUnlocked),
        },
        State::Touch {
            key: laptop(false),
            request: remote(),
            security_key: Some(desk()),
            timeout_ms: 15_000,
            again: false,
            grant: None,
            warning: Some(Warning::RemoteUsesUnlocked),
        },
    ] {
        let screen = Screen::at(&state, &now);
        ensure!(screen.note.is_none() && screen.card.is_empty());
        let Some(Line::Plain(line)) = &screen.line else {
            bail!("{:?}", screen.line);
        };
        ensure!(
            read(&text_of(&line.words))
                == "from build01.prod.example.com, through a forwarded agent"
        );
        // The hop is on the line already.
        ensure!(screen.via.is_none());
        let message = screen.message.as_ref().context("no message")?;
        ensure!(message.text == "A remote host is using your unlocked key");
        ensure!(message.tone == Tone::Warning);
        ensure!(match &screen.slot {
            Slot::Pin { tone, .. } => *tone == Field::Warning,
            Slot::Touch { warning, .. } => *warning,
            _ => false,
        });
    }
    Ok(())
}

/// The line's tail gives way to a headline of three lines.
#[test]
fn how_a_remote_host_asks_gives_way_to_a_long_headline() -> Result<()> {
    let long = Request::Login {
        user: "ec2-user".to_owned(),
        host: named("ec2-203-0-113-25.eu-central-1.compute.amazonaws.com"),
        via: Some(named("build01.prod.example.com")),
        further: Vec::new(),
        by: None,
    };
    let state = State::Touch {
        key: laptop(false),
        request: long,
        security_key: Some(desk()),
        timeout_ms: 15_000,
        again: false,
        grant: None,
        warning: Some(Warning::RemoteUsesUnlocked),
    };
    let fitted = fit(&Screen::at(&state, &evening()?), &Fixed);
    ensure!(fitted.headline_lines == 3, "{}", fitted.headline_lines);
    let Some(Line::Plain(line)) = &fitted.screen.line else {
        bail!("{:?}", fitted.screen.line);
    };
    let said = read(&text_of(&line.words));
    ensure!(!said.contains("forwarded agent"), "{said}");
    ensure!(said.contains("build01"), "{said}");
    Ok(())
}

fn failed(key: Option<Key>, request: Request, reason: Failure) -> State {
    State::Failed {
        key,
        security_key: Some(desk()),
        reason,
        request: Some(request),
        named: Some(SecurityKey::named("test key two")),
        used_up: Some(UsedUp {
            of: Counted::Signatures,
            count: 3,
            command: words(&["ansible-playbook", "site.yml"]),
        }),
    }
}

/// A changed Secure Boot state is amber: what the user can undo, what
/// they can't, and what nobody chose, under the machine's picture, which is
/// the cause, not the security key.
#[test]
fn a_changed_boot_state_says_its_causes_on_an_amber_card() -> Result<()> {
    let here = Key {
        kind: Some(KeyKind {
            algorithm: "ssh-ed25519".to_owned(),
            post_quantum: false,
            this_machine: true,
            any_boot: false,
            touch: Some(TouchPolicy::EverySignature),
        }),
        ..key(Some("💼"), "work laptop")
    };
    let screen = Screen::of(&failed(Some(here), github(), Failure::BootStateChanged));
    let Picture::One(tile) = &screen.picture else {
        bail!("not one picture");
    };
    ensure!(tile.face == Face::Machine && tile.badge == Some(Badge::Failed));
    let card = note(&screen)?;
    ensure!(card.warning && card.icon == NoteIcon::Shield);
    ensure!(
        read(&text_of(&card.title))
            == "work laptop works only in the Secure Boot state it was made in."
    );
    ensure!(
        card.rows.len() == 2
            && card
                .rows
                .iter()
                .all(|row| row.icon == RowIcon::Info && !row.warning)
    );
    // Each starts with its cause in bold.
    let causes: Vec<&str> = card
        .rows
        .iter()
        .filter_map(|row| row.spans.first().filter(|span| span.strong))
        .map(|span| span.text.as_str())
        .collect();
    ensure!(
        causes
            == [
                "Turned Secure Boot off, or booted from something else?",
                "A Secure Boot update?",
            ],
        "{causes:?}"
    );
    let [undo, update] = card.rows.as_slice() else {
        bail!("{:?}", card.rows);
    };
    ensure!(read(&line_text(&undo.spans)).contains("with a dock in or out as then"));
    let commands: Vec<String> = update
        .spans
        .iter()
        .filter(|span| span.code)
        .map(|span| span.text.replace('\u{2060}', ""))
        .collect();
    ensure!(
        commands == ["skagent ssh new", "--host-secure-boot"],
        "{commands:?}"
    );
    ensure!(
        card.foot == ["Neither? Someone may have booted this machine another way. Look twice."]
    );
    Ok(())
}

/// A key of this machine the TPM gives another key for is made again in
/// its own mode: the card names that mode's flag.
#[test]
fn a_key_of_this_machine_is_made_again_in_its_own_mode() -> Result<()> {
    for (any_boot, option) in [(false, "--host-secure-boot"), (true, "--host-any-boot")] {
        let mine = Key {
            kind: Some(KeyKind {
                algorithm: "ssh-ed25519".to_owned(),
                post_quantum: false,
                this_machine: true,
                any_boot,
                touch: Some(TouchPolicy::EverySignature),
            }),
            ..key(Some("💼"), "work laptop")
        };
        let other = Screen::of(&failed(Some(mine), github(), Failure::TpmOtherKey));
        let named: Vec<String> = note(&other)?
            .lines
            .iter()
            .flatten()
            .filter(|span| span.code)
            .map(|span| span.text.replace('\u{2060}', ""))
            .collect();
        ensure!(named == ["skagent ssh new", option], "{named:?}");
    }
    Ok(())
}

/// Replacing the whole original command with a default would make a
/// portable key instead of the per-host one the user asked for.
#[test]
fn a_missing_credential_adds_one_flag_to_the_original_command() -> Result<()> {
    let screen = Screen::of(&failed(
        Some(laptop(false)),
        Request::CreateSshKey { command: None },
        Failure::NoCredential,
    ));
    let spans = note(&screen)?
        .lines
        .first()
        .context("missing retry instructions")?;
    let text = line_text(spans).replace('\u{2060}', "");
    ensure!(
        text.contains("repeat the same command with --create-credential"),
        "{text}"
    );
    Ok(())
}

/// A failure the user has to act on stays, with a card that says what to
/// do; one a retry fixes closes by itself, as before.
#[test]
fn failures_to_act_on_stay_with_what_to_do() -> Result<()> {
    let creating = Request::CreateSshKey {
        command: Some(words(&["skagent", "ssh", "new"])),
    };
    let here = Key {
        kind: Some(KeyKind {
            algorithm: "ssh-ed25519".to_owned(),
            post_quantum: false,
            this_machine: true,
            any_boot: false,
            touch: Some(TouchPolicy::EverySignature),
        }),
        ..key(Some("💼"), "work laptop")
    };
    for (state, headline, reason, title) in [
        (
            failed(Some(laptop(false)), creating.clone(), Failure::NoCredential),
            "Couldn’t make a new SSH key",
            "Desk 5C NFC holds no credential for SSH keys",
            "Nothing was put on the key.",
        ),
        (
            failed(None, creating, Failure::OtherSecurityKey),
            "Couldn’t create the credential",
            "Another security key than test key two was touched",
            "Nothing was asked of it.",
        ),
        (
            failed(Some(octopus()), github(), Failure::AnswerChanged),
            "Couldn’t log in to github.com",
            "Desk 5C NFC’s answer was changed on its way",
            "Look at what sits between the key and this machine",
        ),
        (
            failed(Some(here.clone()), github(), Failure::TpmOtherKey),
            "Couldn’t log in to github.com",
            "This machine’s TPM gives another key than work laptop",
            "The TPM was cleared, or the key was made on another machine.",
        ),
        (
            failed(Some(octopus()), github(), Failure::BatchUsedUp),
            "Couldn’t log in to github.com",
            "The batch made the 3 signatures it was started for",
            "Start another batch to go on.",
        ),
        (
            failed(Some(here.clone()), github(), Failure::TpmUnavailable),
            "Couldn’t log in to github.com",
            "This machine’s TPM can’t be opened",
            "work laptop works on this machine only, with its TPM.",
        ),
        (
            failed(Some(here), github(), Failure::BootStateChanged),
            "Couldn’t log in to github.com",
            "This machine’s Secure Boot state changed since work laptop was made",
            "work laptop works only in the Secure Boot state it was made in.",
        ),
    ] {
        let screen = Screen::of(&state);
        ensure!(read(&text_of(&screen.headline)) == headline, "{headline}");
        let Some(Line::Plain(line)) = &screen.line else {
            bail!("{:?}", screen.line);
        };
        ensure!(read(&text_of(&line.words)) == reason && line.tone == Tone::Error);
        let card = note(&screen)?;
        ensure!(
            read(&text_of(&card.title)) == title,
            "{}",
            text_of(&card.title)
        );
        ensure!(!card.agreed);
        // It stays until closed: Close in the slot, no closing ring.
        ensure!(screen.lingers.is_none() && screen.slot == Slot::Close);
        ensure!(screen.close == Close::Close && screen.details.is_empty());
        let Picture::One(tile) = &screen.picture else {
            bail!("not one picture");
        };
        ensure!(tile.frame == Frame::Tile && tile.badge == Some(Badge::Failed));
    }
    // A changed answer is amber: look twice.
    let changed = Screen::of(&failed(Some(octopus()), github(), Failure::AnswerChanged));
    ensure!(note(&changed)?.warning && note(&changed)?.icon == NoteIcon::Shield);
    // The batch's command, to start another.
    let used_up = Screen::of(&failed(Some(octopus()), github(), Failure::BatchUsedUp));
    ensure!(note(&used_up)?.lines.iter().flatten().any(|span| span.code
                && span.text.replace('\u{2060}', "") == "skagent batch -- ansible-playbook site.yml"
                // Never broken at a hyphen.
                && span.text.contains("-\u{2060}-\u{2060}")));
    // One a retry fixes closes by itself.
    let unplugged = Screen::of(&failed(Some(octopus()), github(), Failure::Unplugged));
    ensure!(unplugged.note.is_none() && unplugged.lingers.is_some());
    Ok(())
}

#[test]
fn a_batch_of_one_says_so() -> Result<()> {
    let state = State::Failed {
        key: Some(identity()),
        security_key: Some(desk()),
        reason: Failure::BatchUsedUp,
        request: Some(agenix()),
        named: None,
        used_up: Some(UsedUp {
            of: Counted::Files,
            count: 1,
            command: words(&["agenix", "rekey"]),
        }),
    };
    let Some(Line::Plain(line)) = Screen::of(&state).line else {
        bail!("no line");
    };
    ensure!(read(&text_of(&line.words)) == "The batch decrypted the file it was started for");
    Ok(())
}

#[test]
fn making_keys_say_touch_each_time_it_blinks_and_finishing_says_nothing_new() -> Result<()> {
    let now = evening()?;
    let creating = Screen::at(
        &State::Pin {
            key: laptop(false),
            request: Request::CreateSshKey {
                command: Some(words(&["skagent", "ssh", "new", "--comment=work laptop"])),
            },
            security_key: Some(desk()),
            mistake: None,
            grant: None,
            warning: None,
        },
        &now,
    );
    let Some(Line::Command(command)) = &creating.line else {
        bail!("{:?}", creating.line);
    };
    ensure!(command.program == "skagent ssh new");
    ensure!(command.arguments == ["'--comment=work laptop'"]);
    ensure!(creating.message.as_ref().is_some_and(|message| message.text
        == "Touch the key each time it blinks"
        && message.tone == Tone::Neutral));
    ensure!(
        creating
            .identity
            .as_ref()
            .is_some_and(|identity| identity.label == "work laptop")
    );
    let finishing = Request::Create {
        finish: Some(true),
        command: None,
    };
    let touch = Screen::at(&touch_granting(identity(), finishing.clone(), None), &now);
    ensure!(read(&text_of(&touch.headline)) == "Finish the age identity Desk 5C NFC holds");
    let Some(Line::Plain(line)) = &touch.line else {
        bail!("{:?}", touch.line);
    };
    ensure!(read(&text_of(&line.words)) == "It was made before. This touch reads its recipient.");
    // One touch: nothing to say about how many.
    ensure!(touch.message.is_none());
    let done = Screen::at(
        &State::Signed {
            key: identity(),
            request: finishing,
            security_key: Some(desk()),
            grant: None,
        },
        &now,
    );
    ensure!(text_of(&done.headline) == "Finished the age identity");
    let Some(Line::Plain(line)) = &done.line else {
        bail!("{:?}", done.line);
    };
    ensure!(read(&text_of(&line.words)) == "Desk 5C NFC already held it. Nothing new was created.");
    Ok(())
}

#[test]
fn both_composites_are_marked_after_the_label_and_named_in_details() -> Result<()> {
    for algorithm in ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384"] {
        composite_details(algorithm)?;
    }
    Ok(())
}

fn composite_details(algorithm: &str) -> Result<()> {
    let both = Key {
        kind: Some(KeyKind {
            algorithm: algorithm.to_owned(),
            post_quantum: true,
            this_machine: true,
            any_boot: false,
            touch: Some(TouchPolicy::Unlocked),
        }),
        ..key(Some("💼"), "work laptop")
    };
    let screen = Screen::of(&State::Pin {
        key: both,
        request: github(),
        security_key: Some(desk()),
        mistake: None,
        grant: None,
        warning: None,
    });
    let identity = screen.identity.as_ref().context("no identity")?;
    ensure!(identity.marks == [Mark::PostQuantum, Mark::ThisMachine]);
    ensure!(
        screen
            .announcement
            .ends_with("work laptop, post-quantum, this machine only"),
        "{}",
        screen.announcement
    );
    let rows: Vec<(&str, &Value)> = screen
        .details
        .iter()
        .map(|detail| (detail.label, &detail.value))
        .filter(|(label, _)| matches!(*label, "Kind" | "Machines" | "Touch"))
        .collect();
    ensure!(
        rows == [
            (
                "Kind",
                &Value::Marked(format!("{algorithm}, post-quantum"), Mark::PostQuantum)
            ),
            (
                "Machines",
                &Value::Marked(
                    "This one only, with its TPM and Secure Boot".to_owned(),
                    Mark::ThisMachine
                )
            ),
            ("Touch", &Value::Text("Once, then unlocked".to_owned())),
        ],
        "{rows:?}"
    );
    Ok(())
}

#[test]
fn a_native_key_has_no_composite_marks_or_touch_policy() -> Result<()> {
    let sk = Screen::of(&State::Pin {
        key: Key {
            kind: Some(KeyKind {
                algorithm: "sk-ssh-ed25519@openssh.com".to_owned(),
                post_quantum: false,
                this_machine: false,
                any_boot: false,
                touch: None,
            }),
            ..octopus()
        },
        request: github(),
        security_key: Some(desk()),
        mistake: None,
        grant: None,
        warning: None,
    });
    ensure!(
        sk.identity
            .as_ref()
            .is_some_and(|identity| identity.marks.is_empty())
    );
    ensure!(!sk.details.iter().any(|detail| detail.label == "Touch"));
    Ok(())
}

/// A key of this machine in any boot has the same mark, and Details says
/// what it isn't bound to.
#[test]
fn a_key_of_any_boot_says_so_in_details() -> Result<()> {
    let any_boot = Screen::of(&State::Pin {
        key: Key {
            kind: Some(KeyKind {
                algorithm: "ssh-ed25519".to_owned(),
                post_quantum: false,
                this_machine: true,
                any_boot: true,
                touch: Some(TouchPolicy::EverySignature),
            }),
            ..key(Some("💼"), "work laptop")
        },
        request: github(),
        security_key: Some(desk()),
        mistake: None,
        grant: None,
        warning: None,
    });
    ensure!(
        any_boot
            .identity
            .as_ref()
            .is_some_and(|identity| identity.marks == [Mark::ThisMachine])
    );
    ensure!(
        any_boot
            .details
            .iter()
            .any(|detail| detail.label == "Machines"
                && detail.value
                    == Value::Marked(
                        "This one only, with its TPM, in any boot".to_owned(),
                        Mark::ThisMachine
                    ))
    );
    Ok(())
}

/// `touch-signatures` covers every SSHSIG signature, not only git's.
#[test]
fn scopes_are_said_as_they_are() -> Result<()> {
    for (logins, signatures, said) in [
        (true, false, "logins"),
        (true, true, "logins and signatures"),
        (false, true, "signatures"),
    ] {
        let scope = Scope {
            logins,
            signatures,
            forwarded: false,
        };
        ensure!(scope_words(&scope) == said, "{}", scope_words(&scope));
    }
    Ok(())
}

/// A card's height covers its title, lines, rows and foot, and the window
/// grows by it above and below.
#[test]
fn the_card_grows_the_window_by_its_height() -> Result<()> {
    let screen = Screen::at(
        &touch_granting(
            laptop(true),
            Request::Unlock { command: None },
            Some(unlock(true, true)),
        ),
        &evening()?,
    );
    let card = note(&screen)?;
    let height = note_height(card, &Fixed);
    // Title, a line, two rows, a divider and two foot lines.
    ensure!(height > 150. && height < 300., "{height}");
    let fitted = fit(&screen, &Fixed);
    ensure!((fitted.card - height).abs() < f32::EPSILON);
    ensure!((window_height(fitted.card) - (HEIGHT + 2. * (8. + height))).abs() < 0.01);
    Ok(())
}

#[test]
fn locked_says_the_way_out_and_its_price_amber() -> Result<()> {
    let screen = Screen::of(&State::Locked {
        key: Some(octopus()),
        security_key: Some(nitrokey()),
        request: Some(github()),
    });
    let card = note(&screen)?;
    ensure!(card.warning && card.copy.is_none());
    ensure!(
        lines(card)
            == [
                "Every SSH key and age identity that comes from Nitrokey 3 stops working with it.",
                "Reset it with the tool for Nitrokey 3."
            ]
    );
    Ok(())
}

/// Clock times follow the locale: 12 hours where its territory writes them
/// so (US readers read "23:04" more slowly), else 24.
#[test]
fn clock_times_follow_the_locale() -> Result<()> {
    let now = evening()?;
    ensure!(clock(Duration::from_hours(1), &now, Hours::Twelve) == "11:04\u{a0}PM");
    ensure!(clock(Duration::from_hours(12), &now, Hours::Twelve) == "10:04\u{a0}AM");
    ensure!(clock(Duration::from_hours(30), &now, Hours::Twelve) == "Sun 4:04\u{a0}AM");
    let of = |values: &[(&str, &str)]| {
        let values: Vec<(String, String)> = values
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        Hours::of_locale(move |name| {
            values
                .iter()
                .find(|(known, _)| known == name)
                .map(|(_, value)| value.clone())
        })
    };
    ensure!(of(&[("LANG", "en_US.UTF-8")]) == Hours::Twelve);
    ensure!(of(&[("LANG", "de_DE.UTF-8")]) == Hours::TwentyFour);
    ensure!(of(&[("LANG", "en_GB.UTF-8")]) == Hours::TwentyFour);
    // LC_TIME before LANG, LC_ALL before both; an empty one doesn't count.
    ensure!(of(&[("LANG", "de_DE.UTF-8"), ("LC_TIME", "en_US.UTF-8")]) == Hours::Twelve);
    ensure!(of(&[("LC_TIME", "en_US.UTF-8"), ("LC_ALL", "en_GB.UTF-8")]) == Hours::TwentyFour);
    ensure!(of(&[("LC_ALL", ""), ("LANG", "en_CA.UTF-8@x")]) == Hours::Twelve);
    ensure!(of(&[]) == Hours::TwentyFour);
    let screen = Screen::at_in(
        &pin_granting(github(), no_touch(false, false)),
        &now,
        Hours::Twelve,
    );
    ensure!(
        lines(note(&screen)?)
            == ["Until you lock the screen or unplug the key, 11:04\u{a0}PM at the latest."]
    );
    Ok(())
}

/// Before the PIN skagent doesn't know whether the security key holds an
/// identity to finish: words that hold either way.
#[test]
fn an_identity_is_set_up_until_skagent_knows_which() -> Result<()> {
    let pin = |finish| State::Pin {
        key: identity(),
        request: Request::Create {
            finish,
            command: None,
        },
        security_key: Some(desk()),
        mistake: None,
        grant: None,
        warning: None,
    };
    let set_up = Screen::of(&pin(None));
    ensure!(text_of(&set_up.headline) == "Set up an age identity");
    ensure!(
        set_up
            .message
            .as_ref()
            .is_some_and(|message| message.text == "Touch the key each time it blinks")
    );
    ensure!(text_of(&Screen::of(&pin(Some(false))).headline) == "Create a new age identity");
    ensure!(
        read(&text_of(&Screen::of(&pin(Some(true))).headline))
            == "Finish the age identity Desk 5C NFC holds"
    );
    Ok(())
}

/// A window that couldn't grow for the card fails the request, and says
/// why in the popup's own frame: it closes by itself.
#[test]
fn no_room_for_the_card_is_said_in_the_frame() -> Result<()> {
    let screen = Screen::of(&State::Failed {
        key: Some(octopus()),
        security_key: Some(desk()),
        reason: Failure::NoRoom,
        request: Some(github()),
        named: None,
        used_up: None,
    });
    ensure!(text_of(&screen.headline) == "Couldn’t log in to github.com");
    let Some(Line::Plain(line)) = &screen.line else {
        bail!("{:?}", screen.line);
    };
    ensure!(read(&text_of(&line.words)) == "The screen had no room to show what agreeing allows");
    ensure!(screen.note.is_none() && screen.lingers.is_some());
    Ok(())
}
