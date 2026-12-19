//! What the pointer over a button looks like.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Result, ensure};
use skagent_pinentry::theme::{Mode, Theme};

/// Under the pointer a fill is a shade darker in light mode and lighter
/// in dark mode, and stays a colour.
#[test]
fn a_hovered_fill_is_a_shade_away() -> Result<()> {
    let light = Theme::new(Mode::Light);
    let dark = Theme::new(Mode::Dark);
    ensure!(light.hovered(light.accent).l < light.accent.l);
    ensure!(dark.hovered(dark.accent).l > dark.accent.l);
    ensure!((light.hovered(light.accent).h - light.accent.h).abs() < f32::EPSILON);
    let black = gpui::Hsla {
        h: 0.,
        s: 0.,
        l: 0.,
        a: 1.,
    };
    ensure!(light.hovered(black).l.abs() < f32::EPSILON && dark.hovered(black).l > 0.);
    Ok(())
}
