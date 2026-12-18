//! What the popup's tests show: the keys, security keys and requests of
//! design v7's reference screens, and a measure with a fixed width per
//! character.
#![allow(dead_code, reason = "each test file uses some of it")]

use skagent_pinentry::fit::{Measure, Run, Style};
use skagent_popup::{Caller, CommandLine, Host, Key, Request, Requester, SecurityKey, State};

pub fn key(emoji: Option<&str>, label: &str) -> Key {
    Key {
        emoji: emoji.map(str::to_owned),
        label: label.to_owned(),
        fingerprint: "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ".to_owned(),
        kind: None,
    }
}

pub fn octopus() -> Key {
    key(Some("🐙"), "github-work")
}

/// An age identity, as the agent names it.
pub fn identity() -> Key {
    Key {
        emoji: None,
        label: "age identity".to_owned(),
        fingerprint: "age1pq1x34nzs…fzv49zc0k".to_owned(),
        kind: None,
    }
}

/// A YubiKey the user named and gave an emoji.
pub fn own(name: &str, emoji: &str, serial: u32) -> SecurityKey {
    SecurityKey {
        serial: Some(serial),
        own_name: true,
        emoji: Some(emoji.to_owned()),
        ..SecurityKey::named(name)
    }
}

pub fn desk() -> SecurityKey {
    own("Desk 5C NFC", "🦊", 41_183_222)
}

pub fn nano() -> SecurityKey {
    own("Keychain 5 Nano", "🐢", 19_283_746)
}

/// A YubiKey nobody named, as the agent sends it.
pub fn unnamed(model: &str, serial: u32) -> SecurityKey {
    SecurityKey {
        model: Some(model.to_owned()),
        serial: Some(serial),
        ..SecurityKey::named("YubiKey")
    }
}

pub fn nitrokey() -> SecurityKey {
    SecurityKey::named("Nitrokey 3")
}

pub fn named(name: &str) -> Host {
    Host::Named {
        name: name.to_owned(),
        others: 0,
    }
}

pub fn host_key() -> Host {
    Host::HostKey {
        fingerprint: "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU".to_owned(),
    }
}

/// A command line of `words`, `wrappers` in front.
pub fn ran(wrappers: &str, words: &str) -> CommandLine {
    CommandLine {
        wrappers: wrappers.split_whitespace().map(str::to_owned).collect(),
        words: words.split_whitespace().map(str::to_owned).collect(),
    }
}

/// `git push origin main`, as the agent tells it.
pub fn push() -> Caller {
    Caller {
        program: "git".to_owned(),
        action: Some("push".to_owned()),
        repository: Some("oddlama/skagent.git".to_owned()),
        destination: Some("git@github.com".to_owned()),
        command: Some(ran("", "git push origin main")),
        ..Caller::default()
    }
}

/// `git commit` in `~/projects/skagent`, from an editor.
pub fn commit() -> Caller {
    Caller {
        program: "git".to_owned(),
        action: Some("commit".to_owned()),
        directory: Some("~/projects/skagent".to_owned()),
        started_by: Some("code".to_owned()),
        command: Some(ran("", "git commit")),
        ..Caller::default()
    }
}

pub fn login_to(host: Host) -> Request {
    Request::Login {
        user: "git".to_owned(),
        host,
        via: None,
        further: Vec::new(),
        by: Some(push()),
    }
}

pub fn github() -> Request {
    login_to(named("github.com"))
}

pub fn git_commit() -> Request {
    Request::Sign {
        namespace: "git".to_owned(),
        by: Some(commit()),
        from: None,
    }
}

pub fn agenix() -> Request {
    Request::Decrypt {
        by: Requester::Program {
            name: Some("agenix".to_owned()),
            file: Some("~/nixos-config/secrets/wifi.age".to_owned()),
            directory: Some("~/nixos-config".to_owned()),
            command: Some(ran("", "agenix -e secrets/wifi.age")),
        },
    }
}

pub fn pin(request: Request) -> State {
    State::Pin {
        key: octopus(),
        request,
        security_key: Some(desk()),
        mistake: None,
        grant: None,
        warning: None,
    }
}

pub fn touch(request: Request, security_key: Option<SecurityKey>) -> State {
    State::Touch {
        key: octopus(),
        request,
        security_key,
        timeout_ms: 15_000,
        again: false,
        grant: None,
        warning: None,
    }
}

/// Every character as wide as its style's average: wraps anywhere a line
/// may break, at spaces and zero-width spaces, never at a word joiner or a
/// non-breaking space.
pub struct Fixed;

impl Fixed {
    pub fn advance(style: Style) -> f32 {
        match style {
            Style::Headline { small: false, .. } => 11.,
            Style::Headline { small: true, .. } => 9.5,
            Style::Command { .. } => 7.8,
            Style::Plain => 7.,
            Style::Fingerprint => 7.5,
            Style::Hint => 6.,
            Style::NoteTitle { .. } => 7.6,
            Style::NoteLine | Style::NoteRow => 6.6,
            Style::NoteCode => 6.9,
            Style::NoteFoot => 6.3,
            Style::Slot { small: false } => 8.5,
            Style::Slot { small: true } => 7.4,
        }
    }
}

/// Characters that take room: a word joiner and a zero-width space don't.
pub fn visible(text: &str) -> f32 {
    let count = text
        .chars()
        .filter(|character| !matches!(character, '\u{200b}' | '\u{2060}'))
        .count();
    u16::try_from(count).map_or(f32::MAX, f32::from)
}

impl Measure for Fixed {
    fn lines(&self, runs: &[Run<'_>], width: f32) -> usize {
        // Words between break opportunities, each as wide as its style.
        let mut lines: usize = 1;
        let mut used = 0.;
        let mut word = 0.;
        let mut pending_space = 0.;
        for run in runs {
            let advance = Self::advance(run.style);
            for character in run.text.chars() {
                match character {
                    ' ' | '\u{200b}' => {
                        if used > 0. && used + pending_space + word > width {
                            lines = lines.saturating_add(1);
                            used = word;
                        } else {
                            used += pending_space + word;
                        }
                        word = 0.;
                        pending_space = if character == ' ' { advance } else { 0. };
                    }
                    '\u{2060}' => {}
                    _ => word += advance,
                }
            }
        }
        if used > 0. && used + pending_space + word > width {
            lines = lines.saturating_add(1);
            used = word;
        } else {
            used += pending_space + word;
        }
        // A word wider than a line goes on over lines of its own.
        let overflow = (used / width).ceil();
        let extra = (1..=u8::MAX)
            .find(|count| f32::from(*count) >= overflow)
            .map_or(0, |count| usize::from(count).saturating_sub(1));
        if used <= 0. {
            lines
        } else {
            lines.saturating_add(extra)
        }
    }

    fn width(&self, run: Run<'_>) -> f32 {
        Self::advance(run.style) * visible(run.text)
    }
}
