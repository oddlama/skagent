//! How the picture moves between screens: the tile becomes the touch's
//! circle and back, and a security key picked out of a row grows into the
//! one picture while the rest fade.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::time::Duration;

use anyhow::{Result, ensure};
use skagent_pinentry::fit::{SMALL_TILE, TILE, TILE_GAP};
use skagent_pinentry::motion::{CROSSFADE, Pose, Tween, row_offset};
use skagent_pinentry::screen::{Frame, Ring, Screen};
use skagent_popup::State;
use support::{desk, github, nano, octopus, pin, touch, unnamed};

fn select(security_keys: Vec<Option<skagent_popup::SecurityKey>>) -> Screen {
    Screen::of(&State::Select {
        key: Some(octopus()),
        devices: security_keys.len(),
        timeout_ms: 30_000,
        security_keys,
        request: Some(github()),
    })
}

#[test]
fn the_tile_rounds_into_the_touch_and_back() -> Result<()> {
    let asked = Screen::of(&pin(github()));
    let touched = Screen::of(&touch(github(), Some(desk())));
    ensure!(Tween::between(Some(&asked), &touched) == Tween::Round { to_circle: true });
    ensure!(Tween::between(Some(&touched), &asked) == Tween::Round { to_circle: false });
    // Halfway, half round; the ring comes in with it.
    let frame = Frame::Ring {
        ring: Ring::Touch,
        duration: Duration::from_secs(15),
    };
    let pose = Pose::of(frame, Tween::Round { to_circle: true }, 0.5);
    ensure!((pose.round - 0.5).abs() < f32::EPSILON && (pose.shown - 0.5).abs() < f32::EPSILON);
    ensure!((pose.width - TILE).abs() < f32::EPSILON);
    // Over within the crossfade.
    ensure!((Tween::Round { to_circle: true }.progress(CROSSFADE) - 1.).abs() < f32::EPSILON);
    // Another security key, or the first screen: it fades in.
    let other = Screen::of(&touch(github(), Some(unnamed("YubiKey 5C NFC", 1))));
    ensure!(Tween::between(Some(&asked), &other) == Tween::Fade);
    ensure!(Tween::between(None, &touched) == Tween::Fade);
    Ok(())
}

#[test]
fn the_key_touched_grows_out_of_its_row() -> Result<()> {
    let row = select(vec![Some(nano()), Some(desk()), None]);
    let touched = Screen::of(&touch(github(), Some(desk())));
    let tween = Tween::between(Some(&row), &touched);
    ensure!(
        tween
            == Tween::FromRow {
                index: 1,
                tiles: 3,
                dashed: false,
            },
        "{tween:?}"
    );
    let frame = Frame::Ring {
        ring: Ring::Touch,
        duration: Duration::from_secs(15),
    };
    // Where it was, as large as it was; then where the picture is.
    let start = Pose::of(frame, tween, 0.);
    ensure!((start.width - SMALL_TILE).abs() < f32::EPSILON && start.offset.abs() < f32::EPSILON);
    let end = Pose::of(frame, tween, 1.);
    ensure!((end.width - TILE).abs() < f32::EPSILON && end.offset.abs() < f32::EPSILON);
    // The first of three starts a tile and a gap to the left.
    let first = Pose::of(
        frame,
        Tween::FromRow {
            index: 0,
            tiles: 3,
            dashed: true,
        },
        0.,
    );
    ensure!(
        (first.offset + SMALL_TILE + TILE_GAP).abs() < 0.01,
        "{first:?}"
    );
    ensure!((first.dashes - 1.).abs() < f32::EPSILON);
    // Two drawings can't be told apart: they fade.
    let drawings = select(vec![None, None]);
    let nameless = Screen::of(&touch(github(), None));
    ensure!(Tween::between(Some(&drawings), &nameless) == Tween::Fade);
    Ok(())
}

#[test]
fn a_row_is_centred() {
    assert!((row_offset(0, 1)).abs() < f32::EPSILON);
    assert!((row_offset(0, 2) + row_offset(1, 2)).abs() < f32::EPSILON);
    assert!((row_offset(1, 3)).abs() < f32::EPSILON);
}
