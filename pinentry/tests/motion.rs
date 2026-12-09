//! How the picture moves between screens: design v6's tweens 19 (the square
//! becomes the touch's circle) and 21 (a row's security key becomes the
//! large picture).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use skagent_pinentry::fit::TILE;
use skagent_pinentry::motion::{CROSSFADE, Pose, Tween};
use skagent_pinentry::screen::{Picture, Screen, Tile};
use skagent_popup::{Key, Request, SecurityKey, State};

fn octopus() -> Key {
    Key {
        emoji: Some("🐙".to_owned()),
        label: "github-work".to_owned(),
        fingerprint: "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ".to_owned(),
    }
}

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
    own("Keychain 5 Nano", "🐢", 19_283_746)
}

fn unnamed(serial: u32) -> SecurityKey {
    SecurityKey {
        model: Some("YubiKey 5C".to_owned()),
        serial: Some(serial),
        ..SecurityKey::named(format!("YubiKey {serial}"))
    }
}

fn git() -> Request {
    Request::Sign {
        namespace: "git".to_owned(),
        by: None,
    }
}

fn pin(security_key: SecurityKey) -> Screen {
    Screen::of(&State::Pin {
        key: octopus(),
        request: git(),
        security_key: Some(security_key),
        mistake: None,
    })
}

fn touch(security_key: SecurityKey, again: bool) -> Screen {
    Screen::of(&State::Touch {
        key: octopus(),
        request: git(),
        security_key: Some(security_key),
        timeout_ms: 15_000,
        again,
    })
}

fn any_key(security_keys: Vec<SecurityKey>) -> Screen {
    Screen::of(&State::AnyKey {
        keys: vec![octopus(); security_keys.len()],
        holders: security_keys.iter().cloned().map(Some).collect(),
        security_keys,
        request: Some(git()),
    })
}

fn tile(screen: &Screen) -> Result<&Tile> {
    match &screen.picture {
        Picture::One(tile) => Ok(tile),
        other => bail!("not one tile: {other:?}"),
    }
}

fn close(a: f32, b: f32) -> bool {
    (a - b).abs() < 0.01
}

#[test]
fn the_square_becomes_the_touchs_circle_and_back() -> Result<()> {
    let to_touch = Tween::between(Some(&pin(desk())), &touch(desk(), false));
    ensure!(to_touch == Tween::Round { to_circle: true }, "{to_touch:?}");
    let touched = touch(desk(), false);
    let start = Pose::of(tile(&touched)?, TILE, to_touch, 0., false);
    ensure!(
        close(start.round, 0.) && close(start.shown, 0.),
        "{start:?}"
    );
    let end = Pose::of(tile(&touched)?, TILE, to_touch, 1., false);
    ensure!(
        close(end.round, 1.)
            && close(end.shown, 1.)
            && close(end.offset.0, 0.)
            && close(end.offset.1, 0.),
        "{end:?}"
    );
    // Its centre stays where it is, its size too.
    ensure!(close(start.side, TILE) && close(end.side, TILE));
    ensure!(close(to_touch.progress(CROSSFADE), 1.));

    let signed = Screen::of(&State::Signed {
        key: octopus(),
        request: git(),
        security_key: Some(desk()),
    });
    ensure!(Tween::between(Some(&touched), &signed) == Tween::Round { to_circle: false });
    Ok(())
}

#[test]
fn what_stays_a_circle_or_is_another_key_just_fades() -> Result<()> {
    // Touch once more: still the circle.
    let again = Tween::between(Some(&touch(desk(), false)), &touch(desk(), true));
    ensure!(again == Tween::Fade, "{again:?}");
    // Another security key isn't turned into this one.
    ensure!(Tween::between(Some(&pin(nano())), &touch(desk(), false)) == Tween::Fade);
    // A window's first screen fades in whole.
    ensure!(Tween::between(None, &touch(desk(), false)) == Tween::Fade);
    let still = Pose::of(tile(&touch(desk(), false))?, TILE, Tween::Fade, 1., false);
    ensure!(close(still.round, 1.) && close(still.shown, 1.) && close(still.dashes, 0.));
    Ok(())
}

#[test]
fn the_security_key_plugged_in_grows_out_of_the_row() -> Result<()> {
    let row = any_key(vec![desk(), nano()]);
    let tween = Tween::between(Some(&row), &pin(nano()));
    ensure!(
        tween
            == Tween::FromRow {
                index: 1,
                slots: 2,
                size: 72.,
                dashed: true,
            },
        "{tween:?}"
    );
    let pinned = pin(nano());
    let start = Pose::of(tile(&pinned)?, TILE, tween, 0., false);
    // The second of two 84 px slots 10 apart, centred; its 72 px tile 12
    // below the top. The large picture's centre is 56 below it.
    ensure!(
        close(start.offset.0, 47.) && close(start.offset.1, -8.),
        "{start:?}"
    );
    ensure!(close(start.side, 72.) && close(start.dashes, 1.) && close(start.shown, 0.));
    let end = Pose::of(tile(&pinned)?, TILE, tween, 1., false);
    ensure!(
        close(end.offset.0, 0.)
            && close(end.offset.1, 0.)
            && close(end.side, TILE)
            && close(end.dashes, 0.)
            && close(end.shown, 1.)
    );
    // Over 240 ms, half way at half the time.
    ensure!(close(tween.progress(Duration::from_millis(120)), 0.5));
    ensure!(close(tween.progress(Duration::from_millis(240)), 1.));
    Ok(())
}

#[test]
fn an_unnamed_yubikey_is_found_in_the_row_by_its_serial() -> Result<()> {
    let row = any_key(vec![
        unnamed(12_345_678),
        unnamed(28_461_937),
        unnamed(30_805_412),
    ]);
    let touched = touch(unnamed(28_461_937), false);
    let tween = Tween::between(Some(&row), &touched);
    ensure!(
        tween
            == Tween::FromRow {
                index: 1,
                slots: 3,
                size: 64.,
                dashed: true,
            },
        "{tween:?}"
    );
    // Into the touch: it rounds on its way.
    let half = Pose::of(tile(&touched)?, TILE, tween, 0.5, false);
    ensure!(close(half.round, 0.5) && close(half.side, 76.), "{half:?}");
    ensure!(Tween::between(Some(&row), &touch(unnamed(11_111_111), false)) == Tween::Fade);
    Ok(())
}

#[test]
fn the_touched_key_of_a_selection_grows_into_the_touch() -> Result<()> {
    let select = Screen::of(&State::Select {
        key: Some(octopus()),
        devices: 2,
        timeout_ms: 30_000,
        security_keys: vec![Some(desk()), Some(nano())],
        request: Some(git()),
    });
    let tween = Tween::between(Some(&select), &touch(desk(), true));
    let Tween::FromRow { index, dashed, .. } = tween else {
        bail!("not from the row: {tween:?}");
    };
    // Filled already: nothing dashed to fade.
    ensure!(index == 0 && !dashed);
    let queued = Pose::of(
        tile(&touch(desk(), true)).context("no tile")?,
        TILE,
        tween,
        0.,
        true,
    );
    // With the queue pill, the row sat lower.
    ensure!(close(queued.offset.1, 14.), "{queued:?}");
    Ok(())
}
