//! Where GPUI breaks a fact's lines, measured as the popup measures
//! (`ui::Measured`, the bundled fonts): a host at its dots, never at its
//! hyphens, unless only Unicode's breaks fit it whole.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::sync::Arc;

use anyhow::{Context as _, Result, ensure};
use gpui::{TextSystem, WindowTextSystem};
use gpui_renderer_wgpu::CosmicTextSystem;
use skagent_pinentry::fit::{Breaks, CHIP_TEXT, Measure as _, Run, Style, fit_fact, shown};
use skagent_pinentry::screen::{Cut, Fact, FactKind, Icon, Look, Part};
use skagent_pinentry::theme::{Mode, Theme};
use skagent_pinentry::ui::Measured;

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

/// A tinted fact: `user@`, muted, and the host.
fn login(user: &str, host: &str) -> Fact {
    Fact {
        kind: FactKind::Target,
        icon: Icon::Globe,
        parts: vec![
            Part {
                text: format!("{user}@"),
                look: Look::Soft,
                cut: Cut::Keep,
            },
            Part {
                text: host.to_owned(),
                look: Look::Strong,
                cut: Cut::Host,
            },
        ],
    }
}

/// How many lines `fact`'s parts take, broken as `breaks` says.
fn lines(measured: &Measured<'_>, fact: &Fact, breaks: Breaks) -> usize {
    let texts: Vec<Cow<'_, str>> = fact.parts.iter().map(|part| shown(part, breaks)).collect();
    let runs: Vec<Run<'_>> = fact
        .parts
        .iter()
        .zip(&texts)
        .map(|(part, text)| Run {
            text,
            style: Style::Chip {
                target: true,
                look: part.look,
            },
        })
        .collect();
    measured.lines(&runs, CHIP_TEXT)
}

fn host_text(fact: &Fact) -> Result<&str> {
    Ok(fact.parts.get(1).context("no host")?.text.as_str())
}

#[test]
fn a_host_breaks_at_its_dots() -> Result<()> {
    let text_system = text_system()?;
    let theme = Theme::new(Mode::Light);
    let measured = Measured {
        text_system: &text_system,
        theme: &theme,
    };
    // Two lines either way: Unicode would break it as `bastion.eu-` /
    // `central-1.…`, so the popup breaks it at a dot.
    let via = login("root", "bastion.eu-central-1.corp.example.com.internal");
    ensure!(lines(&measured, &via, Breaks::Dots) == 2);
    let (fitted, taken) = fit_fact(&via, &measured, 2);
    ensure!(taken == 2);
    ensure!(
        host_text(&fitted)?
            == "bastion.\u{200b}eu-\u{2060}central-\u{2060}1.\u{200b}corp.\u{200b}example.\u{200b}com.internal",
        "{fitted:?}"
    );
    Ok(())
}

#[test]
fn a_hosts_last_two_labels_stay_on_one_line() -> Result<()> {
    let text_system = text_system()?;
    let theme = Theme::new(Mode::Light);
    let measured = Measured {
        text_system: &text_system,
        theme: &theme,
    };
    // As the hop shows it: with every dot a break, `com` would go to the
    // second line alone.
    let host = "bastion.eu-central-1.corp.example.com";
    let mut via = login("root", host);
    via.kind = FactKind::Neutral;
    let (fitted, taken) = fit_fact(&via, &measured, 2);
    ensure!(taken == 2);
    ensure!(
        host_text(&fitted)?.ends_with("corp.\u{200b}example.com"),
        "{fitted:?}"
    );
    Ok(())
}

#[test]
fn a_host_that_only_fits_whole_with_unicodes_breaks_gets_them() -> Result<()> {
    let text_system = text_system()?;
    let theme = Theme::new(Mode::Light);
    let measured = Measured {
        text_system: &text_system,
        theme: &theme,
    };
    let cloud = login(
        "ec2-user",
        "ec2-203-0-113-25.eu-central-1.compute.amazonaws.com",
    );
    // Its labels are long: broken at its dots it takes three lines.
    ensure!(lines(&measured, &cloud, Breaks::Dots) == 3);
    ensure!(lines(&measured, &cloud, Breaks::Unicode) == 2);
    let (fitted, taken) = fit_fact(&cloud, &measured, 2);
    ensure!(taken == 2);
    // Whole, rather than cut.
    ensure!(host_text(&fitted)? == "ec2-203-0-113-25.eu-central-1.compute.amazonaws.com");
    // On one line, it is cut, and breaks nowhere.
    let (cut, taken) = fit_fact(&cloud, &measured, 1);
    ensure!(taken == 1);
    let cut = host_text(&cut)?.replace(['\u{200b}', '\u{2060}'], "");
    ensure!(cut.contains('…') && cut.ends_with("amazonaws.com"), "{cut}");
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
    // A label as wide as the chip: neither the dots nor the hyphens nor the
    // characters between them make it wider.
    for host in ["a-b.c-d.e-f.g-h.i-j.k-l", "build01.prod.example.com"] {
        let fact = login("x", host);
        ensure!(
            lines(&measured, &fact, Breaks::Dots) == lines(&measured, &fact, Breaks::Unicode),
            "{host}"
        );
    }
    Ok(())
}
