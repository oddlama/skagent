//! What the pointer over a button and a pressed button look like.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Result, ensure};
use gpui::{Hsla, Rgba};
use skagent_pinentry::theme::{Mode, Shade, Theme};

#[test]
fn failure_ink_follows_the_error_fill() {
    use skagent_pinentry::theme::Fonts;
    use skagent_popup::style::{Color, Style};
    let mut style = Style::default();
    style.light.error = Color::rgb(0x00ff_ffff);
    let theme = Theme::styled(&style, Mode::Light, &Fonts::default());
    assert_eq!(theme.on_error, theme.text);
    assert_ne!(theme.on_error, theme.on_accent);
}

/// Each channel of `color` in 0 to 255.
fn channels(color: Hsla) -> [f32; 3] {
    let rgb = Rgba::from(color);
    [rgb.r * 255., rgb.g * 255., rgb.b * 255.]
}

/// A filled control is 6 % darker under the pointer and 12 % pressed in
/// light mode, as the design's `brightness(.94)` and `(.88)`, lighter in
/// dark; its hue stays.
#[test]
fn a_filled_control_shades_as_the_design_says() -> Result<()> {
    let light = Theme::new(Mode::Light);
    let dark = Theme::new(Mode::Dark);
    let accent = channels(light.accent);
    for (shade, factor) in [(Shade::Hovered, 0.94), (Shade::Pressed, 0.88)] {
        let shaded = channels(light.filled(light.accent, shade));
        for (made, rest) in shaded.iter().zip(accent) {
            ensure!(
                (made - rest * factor).abs() < 0.6,
                "{shade:?}: {made} from {rest}"
            );
        }
    }
    let hovered = light.filled(light.accent, Shade::Hovered);
    let pressed = light.filled(light.accent, Shade::Pressed);
    ensure!(pressed.l < hovered.l && hovered.l < light.accent.l);
    ensure!((hovered.h - light.accent.h).abs() < 0.01);
    let hovered = dark.filled(dark.accent, Shade::Hovered);
    ensure!(dark.filled(dark.accent, Shade::Pressed).l > hovered.l && hovered.l > dark.accent.l);
    Ok(())
}

/// A quiet control goes a step and two towards the text: darker in light,
/// lighter in dark, and stays a colour at the ends.
#[test]
fn a_quiet_control_goes_a_step_and_two() -> Result<()> {
    let light = Theme::new(Mode::Light);
    let dark = Theme::new(Mode::Dark);
    let (hovered, pressed) = (
        light.quiet(light.field, Shade::Hovered),
        light.quiet(light.field, Shade::Pressed),
    );
    ensure!(pressed.l < hovered.l && hovered.l < light.field.l);
    let (hovered, pressed) = (
        dark.quiet(dark.field, Shade::Hovered),
        dark.quiet(dark.field, Shade::Pressed),
    );
    ensure!(pressed.l > hovered.l && hovered.l > dark.field.l);
    let black = Hsla {
        h: 0.,
        s: 0.,
        l: 0.,
        a: 1.,
    };
    ensure!(light.quiet(black, Shade::Pressed).l.abs() < f32::EPSILON);
    ensure!(dark.quiet(black, Shade::Pressed).l > 0.);
    Ok(())
}
