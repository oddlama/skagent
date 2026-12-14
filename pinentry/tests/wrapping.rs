//! Where GPUI breaks the popup's lines, measured as the popup measures
//! (`ui::Measured`, the bundled fonts): a host whole on its line if it fits
//! there, else after its dots, never at its hyphens; the command word by
//! word in the monospaced font.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::borrow::Cow;
use std::sync::Arc;

use anyhow::{Context as _, Result, ensure};
use gpui::{TextSystem, WindowTextSystem};
use gpui_renderer_wgpu::CosmicTextSystem;
use skagent_pinentry::fit::{
    HEADLINE_WIDTH, Laid, Measure as _, Run, Style, ZERO_WIDTH_SPACE, breakable, fit,
};
use skagent_pinentry::screen::{Breaks, Look, Screen, Words, text_of};
use skagent_pinentry::theme::{Mode, Theme};
use skagent_pinentry::ui::Measured;
use skagent_popup::{Request, State};
use support::{github, named, pin};

/// GPUI's text system with the fonts the Nix package bundles, which the
/// devshell names too.
fn text_system() -> Result<WindowTextSystem> {
    let paths = option_env!("SKAGENT_PINENTRY_FONTS").context(
        "SKAGENT_PINENTRY_FONTS names no fonts: run the tests in the devshell or the Nix build",
    )?;
    let fonts = paths
        .split(':')
        .filter(|path| !path.is_empty())
        .map(|path| {
            std::fs::read(path)
                .map(Cow::Owned)
                .with_context(|| format!("reading the font {path}"))
        })
        .collect::<Result<Vec<_>>>()?;
    let text_system = Arc::new(TextSystem::new(Arc::new(
        CosmicTextSystem::new_without_system_fonts("Inter"),
    )));
    text_system.add_fonts(fonts)?;
    Ok(WindowTextSystem::new(text_system))
}

fn login(user: &str, host: &str) -> State {
    pin(Request::Login {
        user: user.to_owned(),
        host: named(host),
        via: None,
        further: Vec::new(),
        by: None,
    })
}

fn host(screen: &Screen) -> Result<String> {
    screen
        .headline
        .iter()
        .find(|words| words.look == Look::Target)
        .map(|words| words.text.clone())
        .context("no host")
}

#[test]
fn the_designs_pin_screen_takes_one_line_each() -> Result<()> {
    let text_system = text_system()?;
    let theme = Theme::new(Mode::Light);
    let measured = Measured {
        text_system: &text_system,
        theme: &theme,
    };
    let fitted = fit(&Screen::of(&pin(github())), &measured);
    ensure!(!fitted.small && fitted.headline_lines == 1, "{fitted:?}");
    let Some(Laid::Command { rows, space }) = &fitted.line else {
        anyhow::bail!("no command");
    };
    ensure!(
        rows.len() == 1 && *space > 6. && *space < 9.,
        "{rows:?} {space}"
    );
    Ok(())
}

#[test]
fn a_host_that_fits_on_a_line_moves_there_whole() -> Result<()> {
    let text_system = text_system()?;
    let theme = Theme::new(Mode::Light);
    let measured = Measured {
        text_system: &text_system,
        theme: &theme,
    };
    let fitted = fit(
        &Screen::of(&login("root", "build01.prod.example.com")),
        &measured,
    );
    ensure!(!fitted.small && fitted.headline_lines == 2, "{fitted:?}");
    ensure!(!host(&fitted.screen)?.contains(ZERO_WIDTH_SPACE));
    Ok(())
}

#[test]
fn a_long_host_breaks_after_its_dots() -> Result<()> {
    let text_system = text_system()?;
    let theme = Theme::new(Mode::Light);
    let measured = Measured {
        text_system: &text_system,
        theme: &theme,
    };
    // As the design draws it: "Log in as ec2-user to" /
    // "ec2-203-0-113-25.eu-central-1." / "compute.amazonaws.com".
    let fitted = fit(
        &Screen::of(&login(
            "ec2-user",
            "ec2-203-0-113-25.eu-central-1.compute.amazonaws.com",
        )),
        &measured,
    );
    ensure!(fitted.small && fitted.headline_lines == 3, "{fitted:?}");
    let host = host(&fitted.screen)?;
    ensure!(
        host.contains("1.\u{200b}compute.\u{200b}amazonaws.com"),
        "{host:?}"
    );
    ensure!(!host.contains('…'), "{host:?}");
    Ok(())
}

#[test]
fn what_keeps_a_host_together_takes_no_room() -> Result<()> {
    let text_system = text_system()?;
    let theme = Theme::new(Mode::Light);
    let measured = Measured {
        text_system: &text_system,
        theme: &theme,
    };
    // A label as wide as the headline: neither the dots nor the hyphens nor
    // the characters between them make it wider.
    for host in ["a-b.c-d.e-f.g-h.i-j.k-l", "build01.prod.example.com"] {
        let words = Words {
            text: host.to_owned(),
            look: Look::Target,
            breaks: Breaks::Host,
        };
        let style = Style::Headline {
            small: false,
            strong: true,
        };
        let marked = breakable(&words);
        let with = measured.width(Run {
            text: &marked,
            style,
        });
        let without = measured.width(Run { text: host, style });
        ensure!((with - without).abs() < 0.5, "{host}: {with} != {without}");
        ensure!(
            measured.lines(
                &[Run {
                    text: &marked,
                    style
                }],
                HEADLINE_WIDTH
            ) == 1,
            "{host}"
        );
    }
    Ok(())
}

#[test]
fn the_command_is_monospaced() -> Result<()> {
    let text_system = text_system()?;
    let theme = Theme::new(Mode::Light);
    let measured = Measured {
        text_system: &text_system,
        theme: &theme,
    };
    let style = Style::Command { program: false };
    let one = measured.width(Run { text: "x", style });
    let eight = measured.width(Run {
        text: "git push",
        style,
    });
    ensure!((eight - 8. * one).abs() < 0.5, "{eight} != 8 × {one}");
    // The headline is drawn with what keeps its host together, and reads
    // as it was.
    let fitted = fit(&Screen::of(&pin(github())), &measured);
    let headline = text_of(&fitted.screen.headline).replace(['\u{200b}', '\u{2060}'], "");
    ensure!(headline == "Log in as git to github.com", "{headline:?}");
    Ok(())
}
