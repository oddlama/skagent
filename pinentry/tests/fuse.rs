//! The fuse of a wait for a security key: where it burns, which dashes
//! burnt, what the time says.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::time::Duration;

use anyhow::{Result, ensure};
use skagent_pinentry::fuse::{
    self, DASH, GAP, HEIGHT, Outline, RADIUS, STROKE, WIDTH, burnt, ending, label, spoken,
};

fn near(one: (f32, f32), two: (f32, f32)) -> bool {
    (one.0 - two.0).abs() < 0.01 && (one.1 - two.1).abs() < 0.01
}

#[test]
fn the_time_is_written_in_minutes_then_seconds() -> Result<()> {
    let shown = |millis| label(Duration::from_millis(millis)).replace('\u{a0}', " ");
    ensure!(shown(120_000) == "2:00");
    ensure!(shown(118_000) == "1:58");
    ensure!(shown(60_000) == "1:00");
    ensure!(shown(59_000) == "59 s");
    ensure!(shown(7_000) == "7 s");
    // Up to the next second: it says 1 s until nothing is left.
    ensure!(shown(59_001) == "1:00");
    ensure!(shown(300) == "1 s");
    ensure!(shown(0) == "0 s");
    ensure!(shown(600_000) == "10:00");
    Ok(())
}

#[test]
fn the_time_is_said_in_words() -> Result<()> {
    let said = |seconds| spoken(Duration::from_secs(seconds));
    ensure!(said(118) == "1 minute 58 seconds");
    ensure!(said(120) == "2 minutes");
    ensure!(said(61) == "1 minute 1 second");
    ensure!(said(45) == "45 seconds");
    ensure!(said(0) == "0 seconds");
    Ok(())
}

#[test]
fn the_last_ten_seconds_are_the_end() -> Result<()> {
    ensure!(ending(Duration::from_secs(10)));
    ensure!(ending(Duration::from_secs(7)));
    ensure!(!ending(Duration::from_millis(10_001)));
    Ok(())
}

#[test]
fn what_burnt_is_what_went_of_the_whole() -> Result<()> {
    let total = Duration::from_secs(120);
    let is = |value: f32, expected: f32| (value - expected).abs() < 1e-6;
    ensure!(is(burnt(total, total), 0.));
    ensure!(is(burnt(total, Duration::from_secs(60)), 0.5));
    ensure!(is(burnt(total, Duration::ZERO), 1.));
    // Never beyond either end, and a wait of nothing has burnt.
    ensure!(is(burnt(total, Duration::from_secs(200)), 0.));
    ensure!(is(burnt(Duration::ZERO, Duration::ZERO), 1.));
    // What is left counts down from when the state came.
    ensure!(fuse::left(Duration::from_secs(74), Duration::from_secs(4)) == Duration::from_secs(70));
    ensure!(fuse::left(Duration::from_secs(1), Duration::from_secs(4)) == Duration::ZERO);
    Ok(())
}

#[test]
fn the_fuse_runs_clockwise_from_the_top_centre() -> Result<()> {
    let outline = Outline::default();
    let inset = STROKE / 2.;
    let radius = RADIUS - inset;
    let straight = 2. * (WIDTH - 2. * RADIUS) + 2. * (HEIGHT - 2. * RADIUS);
    let expected = straight + 2. * std::f32::consts::PI * radius;
    ensure!(
        (outline.length() - expected).abs() < 0.01,
        "{}",
        outline.length()
    );
    let length = outline.length();
    // The start and the end meet at the top centre.
    ensure!(near(outline.point(0.), (WIDTH / 2., inset)));
    ensure!(near(outline.point(length), (WIDTH / 2., inset)));
    // Clockwise: right along the top first, the bottom centre halfway.
    ensure!(near(outline.point(10.), (WIDTH / 2. + 10., inset)));
    ensure!(near(
        outline.point(length / 2.),
        (WIDTH / 2., HEIGHT - inset)
    ));
    // The right edge's middle a quarter of the way, past the corner.
    let quarter =
        (WIDTH / 2. - RADIUS) + std::f32::consts::FRAC_PI_2 * radius + (HEIGHT / 2. - RADIUS);
    ensure!(near(outline.point(quarter), (WIDTH - inset, HEIGHT / 2.)));
    // Every point lies on the outline: within the slot, never inside it.
    for step in 0..=200_u16 {
        let (x, y) = outline.point(length * f32::from(step) / 200.);
        ensure!(
            (0.0..=WIDTH).contains(&x) && (0.0..=HEIGHT).contains(&y),
            "{x} {y}"
        );
        let on_edge =
            x <= RADIUS || x >= WIDTH - RADIUS || y <= inset + 0.01 || y >= HEIGHT - inset - 0.01;
        ensure!(on_edge, "{x} {y} is inside the slot");
    }
    Ok(())
}

#[test]
fn the_dashes_stay_where_they_are_and_only_change_colour() -> Result<()> {
    let outline = Outline::default();
    let dashes = outline.dashes();
    ensure!(dashes.first() == Some(&(0., DASH)));
    ensure!(
        dashes
            .windows(2)
            .all(|pair| matches!(pair, [one, two] if (two.0 - one.0 - DASH - GAP).abs() < 1e-3))
    );
    // Untouched, all are left; burnt out, none.
    let fresh = fuse::split(&outline, 0.);
    ensure!(fresh.burnt.is_empty() && fresh.left == dashes);
    let gone = fuse::split(&outline, 1.);
    ensure!(gone.left.is_empty() && gone.burnt == dashes);
    // The burning end cuts the dash it is in: one part burnt, the rest left,
    // and together they are every dash.
    let at = DASH / 2. / outline.length();
    let cut = fuse::split(&outline, at);
    ensure!(
        cut.burnt
            .first()
            .is_some_and(|dash| (dash.1 - DASH / 2.).abs() < 1e-3)
    );
    ensure!(
        cut.left
            .first()
            .is_some_and(|dash| (dash.0 - DASH / 2.).abs() < 1e-3)
    );
    let total =
        |stretches: &[(f32, f32)]| stretches.iter().map(|(from, to)| to - from).sum::<f32>();
    let whole = total(&dashes);
    let parts = total(&cut.burnt) + total(&cut.left);
    ensure!((whole - parts).abs() < 1e-2, "{whole} {parts}");
    Ok(())
}

#[test]
fn a_dash_round_a_corner_is_drawn_round() -> Result<()> {
    let outline = Outline::default();
    // From the top edge round the top right corner onto the right edge.
    let corner_start = WIDTH / 2. - RADIUS;
    let points = outline.polyline(corner_start - 1., corner_start + 25.);
    ensure!(points.len() > 4, "{points:?}");
    ensure!(
        points
            .first()
            .is_some_and(|first| near(*first, outline.point(corner_start - 1.)))
    );
    ensure!(
        points
            .last()
            .is_some_and(|last| near(*last, outline.point(corner_start + 25.)))
    );
    // A straight dash is its two ends.
    ensure!(outline.polyline(0., DASH).len() == 2);
    Ok(())
}
