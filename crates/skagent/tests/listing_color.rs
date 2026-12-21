//! `skagent status` in colour, as on a terminal: a test binary of its own,
//! since `colored`'s override is the process's and the other listing tests
//! turn it off.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Result, ensure};
use skagent::config::Config;
use skagent::listing::{Held, Holder, Plugged, SshKey, group, render};

const NOW: u64 = 1_800_000_000;

fn key(label: &str, pin_kept_until: Option<u64>) -> SshKey {
    SshKey {
        label: label.to_owned(),
        emoji: None,
        comment: label.to_owned(),
        fingerprint: "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ".to_owned(),
        pin_kept_until,
        grant: None,
        expires_at: None,
        destinations: vec!["jump".to_owned(), "jump>alice@target".to_owned()],
    }
}

/// Colour says something or nothing: the section underlined, the key bold,
/// green for what is ready, dimmed what is idle or merely there. Labels and
/// values that matter in the terminal's own colour, and never red or yellow:
/// nothing here is wrong.
#[test]
fn colour_marks_what_is_ready_and_dims_what_is_idle() -> Result<()> {
    colored::control::set_override(true);
    let config = Config::parse("[security-keys.41183222]\nname = \"Desk 5C NFC\"\n")?;
    let plugged = [Plugged {
        serial: Some(41_183_222),
        make: Some("YubiKey 5C NFC".to_owned()),
        pairing: None,
    }];
    let on_desk = Holder {
        plugged: Some(0),
        ..Holder::default()
    };
    let away = Holder {
        serial: Some(30_805_412),
        ..Holder::default()
    };
    let held = vec![
        Held::Ssh(on_desk, key("github-work", Some(NOW + 720))),
        Held::Ssh(away, key("old-laptop", None)),
    ];
    let text = render(&group(&config, &plugged, held, |_| None), NOW, false);
    for marked in [
        "\u{1b}[4mDesk 5C NFC:\u{1b}[0m\n",
        "    Status: \u{1b}[32m●\u{1b}[0m plugged in\n",
        "    Status: \u{1b}[2m○ not plugged in\u{1b}[0m\n",
        "  🔑 \u{1b}[1mgithub-work:\u{1b}[0m\n",
        "Fingerprint: \u{1b}[2mSHA256:\u{1b}[0m4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ\n",
        "        PIN: \u{1b}[32m✓\u{1b}[0m cached for 12 min\n",
        "        PIN: \u{1b}[2mnot cached\u{1b}[0m\n",
        "   Only for: \u{1b}[2m├─\u{1b}[0m jump\n",
    ] {
        ensure!(text.contains(marked), "no {marked:?} in {text:?}");
    }
    // Labels, serials and models are the terminal's own.
    ensure!(text.contains("     Serial: 41 183 222\n"), "{text:?}");
    ensure!(text.contains("      Model: YubiKey 5C NFC\n"), "{text:?}");
    // No red, no yellow, no background.
    for code in ["[31m", "[33m", "[41m", "[43m", "[7m"] {
        ensure!(!text.contains(code), "{code} in {text:?}");
    }
    Ok(())
}
