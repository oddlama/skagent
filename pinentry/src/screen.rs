//! What one screen of the popup shows, derived from the agent's state: the
//! content of design v7 (`docs/pinentry.md`), free of any GUI code so it can
//! be tested. How much of it fits is decided later ([`crate::fit`]): every
//! value here is whole, and says where it may break.
//!
//! Every screen answers three questions in the same places: what is being
//! asked (the headline, whose target is the only bold text), who asked (the
//! command the user ran, or a plain sentence) and what the user does about
//! it (the slot at the bottom). The identity sits in the footer, everything
//! else is in Details. A value too long for the popup, a host key's
//! fingerprint, goes on a card under it; so does what agreeing also does,
//! or what to do after a failure (design v7.2's attached card, a
//! [`Note`]): one card at most.

use std::time::Duration;

use jiff::Zoned;
use skagent_popup::{
    Batched, Caller, CommandLine, Counted, Failure, Forwarded, Grant, Granted, Host, Key, Mistake,
    ReplugStep, Request, Requester, Scope, SecurityKey, State, TouchPolicy, UsedUp, Wait, Warning,
};

/// Final screens stay this long before the next request or the end.
const SIGNED_FOR: Duration = Duration::from_millis(900);
/// As long as the agent gives a popup at all once it closed its input.
const FAILED_FOR: Duration = skagent_popup::LONGEST_LINGER;

/// Loaded keys shown; more become `+N`.
const MAX_LOADED: usize = 5;

/// Security keys a picture shows; with more, two and a `+N` tile.
const MAX_TILES: usize = 3;

/// Fingerprints the card under the popup shows; Details has the rest.
const MAX_FINGERPRINTS: usize = 3;

/// Programs whose first argument, unless it is an option, is part of what
/// they do: `git push`, `nix run`, `cargo run`. Their program pill takes it.
const SUBCOMMANDS: [&str; 18] = [
    "git",
    "nix",
    "cargo",
    "agenix",
    "jj",
    "hg",
    "gh",
    "docker",
    "podman",
    "kubectl",
    "systemctl",
    "nixos-rebuild",
    "home-manager",
    "npm",
    "pnpm",
    "yarn",
    "go",
    "just",
];

/// The command for a YubiKey that wants its PIN changed.
const YKMAN_CHANGE_PIN: &str = "ykman fido access change-pin";
/// The command that resets a YubiKey's FIDO application.
const YKMAN_RESET: &str = "ykman fido reset";

/// A receipt for what a request granted stays this long: there is a card
/// to read.
const GRANTED_FOR: Duration = Duration::from_secs(4);

/// One screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screen {
    /// The security key, or several.
    pub picture: Picture,
    /// What is being asked, or what happened: one sentence.
    pub headline: Vec<Words>,
    /// Who asked: the command, or a plain sentence (the reason, for a
    /// failure).
    pub line: Option<Line>,
    /// The hop a request came through, under the line.
    pub via: Option<Plain>,
    /// The keys loaded, under the line.
    pub loaded: Option<Loaded>,
    /// One line above the slot: what went wrong or needs saying.
    pub message: Option<Message>,
    /// What the user does.
    pub slot: Slot,
    /// The SSH key, in the footer.
    pub identity: Option<Identity>,
    /// What Details shows; empty for a screen without Details.
    pub details: Vec<Detail>,
    /// Values on the card under the popup: host key fingerprints.
    pub card: Vec<Fingerprint>,
    /// Fingerprints that didn't go on the card: Details has them.
    pub card_more: usize,
    /// The card under the popup when it says what agreeing also does, or
    /// what to do: then there are no fingerprints on it.
    pub note: Option<Note>,
    /// What Esc does: cancel the request (`[Esc] Cancel` in the footer), or
    /// close a final screen.
    pub close: Close,
    /// For screen readers when the screen appears: every value uncut.
    pub announcement: String,
    /// For final screens: how long they stay at least.
    pub lingers: Option<Duration>,
}

/// Words of a sentence that look alike and break alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Words {
    /// The text.
    pub text: String,
    /// How it looks.
    pub look: Look,
    /// Where its lines may break.
    pub breaks: Breaks,
}

impl Words {
    fn new(text: impl Into<String>, look: Look, breaks: Breaks) -> Self {
        Self {
            text: text.into(),
            look,
            breaks,
        }
    }

    /// Words of the sentence around the target.
    fn plain(text: impl Into<String>) -> Self {
        Self::new(text, Look::Plain, Breaks::Spaces)
    }

    /// The thing to check: bold.
    fn target(text: impl Into<String>, breaks: Breaks) -> Self {
        Self::new(text, Look::Target, breaks)
    }

    /// What deserves a second look: bold, amber.
    fn warning(text: impl Into<String>) -> Self {
        Self::new(text, Look::Warning, Breaks::Spaces)
    }
}

/// The whole text of `words`.
#[must_use]
pub fn text_of(words: &[Words]) -> String {
    words.iter().map(|words| words.text.as_str()).collect()
}

/// How words look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// The sentence's own colour.
    Plain,
    /// Bold, in the text colour: the host, the file, the commit.
    Target,
    /// Bold, amber: an unknown host, an unknown request.
    Warning,
}

/// Where a value's lines may break.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breaks {
    /// At its spaces, as text does.
    Spaces,
    /// A host: only after its dots, never between its last two labels, never
    /// at a hyphen. Shortened in the middle if nothing else fits.
    Host,
    /// A path: only after its slashes.
    Path,
    /// Nowhere: a file's or a key's name.
    Never,
}

/// The line under the headline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// The command the user ran.
    Command(Command),
    /// A sentence.
    Plain(Plain),
}

/// A command as it is shown: `~/projects/skagent $ timeout 40 [git push]
/// origin main`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Command {
    /// The directory it runs in, for a prompt in front: shown where the
    /// directory is what tells the request apart (commits, files).
    pub directory: Option<String>,
    /// What it was run with, in front of it: dimmed.
    pub wrappers: Vec<String>,
    /// The program, with what it does (`git push`): highlighted, never cut.
    pub program: String,
    /// Its arguments.
    pub arguments: Vec<String>,
}

impl Command {
    /// `words`, run in `directory` with `wrappers`, the program pill taking
    /// a subcommand. `None` without words.
    #[must_use]
    pub fn of(directory: Option<&str>, wrappers: &[String], words: &[String]) -> Option<Self> {
        let (program, rest) = words.split_first()?;
        let mut pill = vec![program.clone()];
        let mut arguments = rest.to_vec();
        // skagent's commands have two words: `skagent ssh new`.
        let taken = match program.as_str() {
            "skagent" => 2,
            program if SUBCOMMANDS.contains(&program) => 1,
            _ => 0,
        };
        for _ in 0..taken {
            match arguments.first() {
                Some(first) if !first.starts_with('-') && !first.is_empty() => {
                    pill.push(arguments.remove(0));
                }
                _ => break,
            }
        }
        Some(Self {
            directory: directory.map(str::to_owned),
            wrappers: wrappers.iter().map(|word| shell_word(word)).collect(),
            program: pill.join(" "),
            arguments: arguments.iter().map(|word| shell_word(word)).collect(),
        })
    }

    /// The whole command as one line of text, the prompt included.
    #[must_use]
    pub fn text(&self) -> String {
        let mut words: Vec<&str> = Vec::new();
        if let Some(directory) = &self.directory {
            words.push(directory);
            words.push("$");
        }
        words.extend(self.wrappers.iter().map(String::as_str));
        words.push(&self.program);
        words.extend(self.arguments.iter().map(String::as_str));
        words.join(" ")
    }
}

/// `word` as a shell would need it typed: in single quotes if it is empty
/// or holds a space or a character a shell reads. A `~` stays as it is: the
/// agent writes the home directory that way, as the prompt does.
#[must_use]
pub fn shell_word(word: &str) -> String {
    // `#` starts a comment only in front of a word.
    let plain = !word.is_empty()
        && !word.starts_with('#')
        && word.chars().all(|character| {
            !character.is_whitespace() && !"'\"\\$`!*?;&|<>()[]".contains(character)
        });
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// A plain sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plain {
    /// Its words.
    pub words: Vec<Words>,
    /// Its colour.
    pub tone: Tone,
    /// Where the words that give way first start, if any: when the
    /// headline takes three lines, the line keeps those before.
    pub short: Option<usize>,
}

impl Plain {
    fn muted(words: Vec<Words>) -> Self {
        Self {
            words,
            tone: Tone::Muted,
            short: None,
        }
    }

    fn said(text: impl Into<String>) -> Self {
        Self::muted(vec![Words::plain(no_widow(&text.into()))])
    }

    fn error(text: impl Into<String>) -> Self {
        Self {
            words: vec![Words::plain(no_widow(&text.into()))],
            tone: Tone::Error,
            short: None,
        }
    }
}

/// `text` with its last two words joined by a non-breaking space: a
/// sentence that wraps never leaves its last word alone on a line.
#[must_use]
pub fn no_widow(text: &str) -> String {
    match text.rsplit_once(' ') {
        Some((front, last)) if front.contains(' ') => format!("{front}\u{a0}{last}"),
        _ => text.to_owned(),
    }
}

/// The colour of a plain line or a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Muted text.
    Muted,
    /// A message that only informs: which security key is plugged in,
    /// which would do. Nothing about the request is in doubt.
    Neutral,
    /// Amber: look twice.
    Warning,
    /// Red: it failed.
    Error,
}

/// The keys loaded, as tiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// Up to `MAX_LOADED`.
    pub glyphs: Vec<Glyph>,
    /// How many more there are.
    pub more: usize,
}

/// The line above the slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// What it says.
    pub text: String,
    /// Amber or red.
    pub tone: Tone,
}

impl Message {
    fn warning(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Warning,
        }
    }

    fn neutral(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            tone: Tone::Neutral,
        }
    }
}

/// What the user does, at the bottom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Slot {
    /// Nothing: the screen closes by itself.
    None,
    /// The PIN field with its submit button.
    Pin {
        /// Normal, amber, or red after a wrong PIN.
        tone: Field,
        /// What the empty field says: `Desk 5C NFC PIN`.
        placeholder: String,
    },
    /// Touch the security key.
    Touch {
        /// Amber, for a request to look at twice.
        warning: bool,
        /// `Touch Desk 5C NFC`.
        text: String,
    },
    /// Plug a security key in, plug it in again, or unplug it first.
    Plug {
        /// `Plug in Desk 5C NFC`.
        text: String,
        /// The wait's countdown on the slot's outline. None for a re-plug
        /// nobody waits for, and from an agent that doesn't say: a still
        /// dashed outline.
        fuse: Option<Fuse>,
        /// Unplug it: the struck-through plug.
        unplug: bool,
    },
    /// The security key is looked for.
    Looking {
        /// `Looking for Desk 5C NFC…`.
        text: String,
    },
    /// Try again, with Enter.
    TryAgain,
    /// Close, quietly: a dead end.
    Close,
}

/// A wait for a security key, burning down on the Plug slot's outline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fuse {
    /// The whole wait.
    pub total: Duration,
    /// What was left of it when the state came.
    pub left: Duration,
}

impl Fuse {
    fn of(wait: Option<&Wait>) -> Option<Self> {
        wait.map(|wait| Self {
            total: Duration::from_millis(wait.total_ms),
            left: Duration::from_millis(wait.left_ms.min(wait.total_ms)),
        })
    }
}

impl Slot {
    /// Whether `self` looks like `other` but for the time: a wait that goes
    /// on burns on where it was, it doesn't fade in again.
    #[must_use]
    pub fn looks_like(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Plug { text, fuse, unplug },
                Self::Plug {
                    text: other_text,
                    fuse: other_fuse,
                    unplug: other_unplug,
                },
            ) => {
                text == other_text
                    && unplug == other_unplug
                    && fuse.map(|fuse| fuse.total) == other_fuse.map(|fuse| fuse.total)
            }
            _ => self == other,
        }
    }
}

/// How the PIN field looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// In the accent.
    Normal,
    /// Amber: the request deserves a second look.
    Warning,
    /// Red: the PIN was wrong. Cleared.
    Error,
}

/// The SSH key, in the footer: or the keys, any of which will do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Its emoji, or its initial: one for each key.
    pub glyphs: Vec<Glyph>,
    /// Its label, the keys' joined by commas, cut at the end if long.
    pub label: String,
    /// Its marks after the label, never cut: post-quantum, this machine
    /// only.
    pub marks: Vec<Mark>,
}

/// A mark after a key's label: what kind of key it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// PQ: post-quantum.
    PostQuantum,
    /// A computer: derived with this machine's TPM, so this machine only.
    ThisMachine,
}

impl Mark {
    /// What a screen reader says for it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PostQuantum => "post-quantum",
            Self::ThisMachine => "this machine only",
        }
    }
}

/// The card under the popup when it isn't about fingerprints (design
/// v7.2): what agreeing also grants, what to do after a failure, what
/// pairing means. An icon, a title, lines, rows of their own, and a foot
/// under a divider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// Its icon, in the title's row.
    pub icon: NoteIcon,
    /// Amber: forwarded requests in what is granted, a changed answer, a
    /// locked PIN.
    pub warning: bool,
    /// One sentence: what is granted, its scope bold; or what to do.
    pub title: Vec<Words>,
    /// Lines under it, muted: when it ends, in numbers; commands set apart.
    pub lines: Vec<Vec<Span>>,
    /// A command with a button that copies it.
    pub copy: Option<String>,
    /// Rows of their own across the card, each with an icon.
    pub rows: Vec<NoteRow>,
    /// Under a divider: the notification, what agrees.
    pub foot: Vec<String>,
    /// Whether the PIN or the touch on this screen agrees to what it says:
    /// then it has to be on the screen before the popup says `SHOWN`.
    pub agreed: bool,
}

/// A note's icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteIcon {
    /// An open lock: what goes without a touch.
    Unlocked,
    /// `i`: what to do.
    Info,
    /// A shield: look twice.
    Shield,
    /// A link: pairing.
    Link,
}

/// Text on a note's line or row: words, bold words, or a command set
/// apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    /// The text.
    pub text: String,
    /// A command, monospaced on a chip.
    pub code: bool,
    /// Semibold: what a row is about.
    pub strong: bool,
}

impl Span {
    fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            code: false,
            strong: false,
        }
    }

    /// A command: it breaks at its spaces, never at a hyphen of an option
    /// (`--create-credential`).
    fn code(text: impl Into<String>) -> Self {
        Self {
            text: text.into().replace('-', "-\u{2060}"),
            code: true,
            strong: false,
        }
    }

    /// Semibold words.
    fn strong(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            code: false,
            strong: true,
        }
    }
}

/// The text of a note's line.
#[must_use]
pub fn line_text(spans: &[Span]) -> String {
    spans.iter().map(|span| span.text.as_str()).collect()
}

/// A row across a note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteRow {
    /// Its icon.
    pub icon: RowIcon,
    /// What it says: a row that only says what it is about is bold; one
    /// that says more starts bold.
    pub spans: Vec<Span>,
    /// Amber: forwarded requests.
    pub warning: bool,
}

/// A note row's icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowIcon {
    /// A warning sign.
    Warning,
    /// An unplugged plug.
    Unplugged,
    /// `i`: a cause, and what to do about it.
    Info,
}

/// A row of Details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detail {
    /// What the row is: `Host`.
    pub label: &'static str,
    /// Its value, whole.
    pub value: Value,
}

/// The value of a row of Details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Text.
    Text(String),
    /// Text and a note after it, coloured: `github.com (known host)`.
    Noted {
        /// The text.
        text: String,
        /// The note.
        note: String,
        /// Its colour: green for known, amber for unknown.
        good: bool,
    },
    /// A command, as on the line.
    Command(Command),
    /// A key's emoji or initial and its name.
    Glyphed(Glyph, String),
    /// Text with a key's mark after it.
    Marked(String, Mark),
}

/// A host key's fingerprint, on the card under the popup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// Whose: `Host`, `Jump host`, or `Jump host 2` of several, by the
    /// order the agent was forwarded in. None for the host alone.
    pub whose: Option<String>,
    /// `SHA256`.
    pub algorithm: String,
    /// The hash, whole.
    pub hash: String,
}

/// The picture at the top.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Picture {
    /// One security key, or none known yet.
    One(Tile),
    /// Several, any of which will do, or which blink to be touched.
    Several {
        /// Up to `MAX_TILES`.
        faces: Vec<Face>,
        /// Those not shown, as a `+N` tile.
        more: usize,
        /// Plug one in: dashed. Else touch one: solid.
        dashed: bool,
    },
}

/// The one security key's picture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tile {
    /// Its emoji, or the drawing of a security key.
    pub face: Face,
    /// How it is framed.
    pub frame: Frame,
    /// The status badge.
    pub badge: Option<Badge>,
}

/// A picture's face.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Face {
    /// The emoji the user gave it, on the key tint.
    Emoji(String),
    /// The drawing of a security key, on the device tint: a YubiKey's with
    /// its gold contact, another's with a neutral one.
    Device {
        /// Whether it is a YubiKey.
        yubikey: bool,
    },
    /// This machine, on the device tint: where the machine, not the
    /// security key, is what the screen is about.
    Machine,
}

/// How the picture is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    /// A filled rounded square.
    Tile,
    /// A dashed outline without fill, still: plug it in.
    Dashed,
    /// Being looked for: a short segment runs round the ring's track.
    /// Dashed and unfilled while no security key is known yet.
    Looking {
        /// Whether skagent knows which security key it is.
        known: bool,
    },
    /// A circle in a ring that drains from 12 o'clock.
    Ring {
        /// What the ring counts down.
        ring: Ring,
        /// How long it drains.
        duration: Duration,
    },
}

/// What a ring counts down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ring {
    /// The touch, in the accent.
    Touch,
    /// The touch of a request to look at twice, amber.
    Warning,
    /// Until the result closes, grey.
    Closing,
}

/// The SSH key's emoji, or the initial of its label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Glyph {
    /// A configured emoji.
    Emoji(String),
    /// The first letter of the label, upper case.
    Initial(String),
}

/// A status badge on the picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Badge {
    /// ✓ on success, popping in: done.
    Done,
    /// ! on error: failed.
    Failed,
    /// A lock on error: locked.
    Lock,
    /// A clock on warning: timed out.
    Clock,
    /// ↻ on warning: re-plug.
    Replug,
    /// A pencil on warning: change the PIN.
    Pencil,
    /// "2×" on the accent: the second touch.
    Again,
}

/// The ✕ button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Close {
    /// Cancels the request.
    Cancel,
    /// Closes a final screen.
    Close,
}

impl Close {
    /// The accessible name.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cancel => "Cancel",
            Self::Close => "Close",
        }
    }
}

/// What a request does, for the words of its screens.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Doing<'state> {
    LogIn {
        user: &'state str,
        host: &'state Host,
    },
    Sign {
        what: String,
    },
    Unknown,
    Decrypt {
        file: Option<String>,
    },
    DecryptFor {
        host: &'state Host,
    },
    Create,
    /// Reading the recipient of an age identity the security key holds.
    Finish,
    /// One or the other, before skagent knows which.
    SetUp,
    CreateSshKey,
    RecoverSshKey,
    Unlock {
        label: &'state str,
    },
    Load,
}

impl<'state> Doing<'state> {
    fn of(request: Option<&'state Request>, key: Option<&'state Key>) -> Self {
        match request {
            Some(Request::Login { user, host, .. }) => Self::LogIn { user, host },
            Some(Request::Sign { namespace, by, .. }) => Self::Sign {
                what: signed_thing(namespace, by.as_ref()),
            },
            Some(Request::Unknown { .. }) => Self::Unknown,
            Some(Request::Decrypt {
                by: Requester::Program { file, .. },
            }) => Self::Decrypt {
                file: file.as_deref().map(file_name),
            },
            Some(Request::Decrypt {
                by: Requester::Forwarded { host, .. },
            }) => Self::DecryptFor { host },
            Some(Request::Create {
                finish: Some(true), ..
            }) => Self::Finish,
            Some(Request::Create {
                finish: Some(false),
                ..
            }) => Self::Create,
            Some(Request::Create { finish: None, .. }) => Self::SetUp,
            Some(Request::CreateSshKey { .. }) => Self::CreateSshKey,
            Some(Request::RecoverSshKey { .. }) => Self::RecoverSshKey,
            Some(Request::Unlock { .. }) => Self::Unlock {
                label: key.map_or("the SSH key", |key| key.label.as_str()),
            },
            None => Self::Load,
        }
    }

    /// What is asked: "Log in as git to **github.com**".
    fn asking(&self, security_key: Option<&SecurityKey>) -> Vec<Words> {
        match self {
            Self::LogIn { user, host } => {
                let mut words = vec![Words::plain(format!("Log in as {user} to "))];
                words.extend(host_words(host, false));
                words
            }
            Self::Sign { what } => vec![
                Words::plain(format!("Sign {} ", article(what))),
                Words::target(what.clone(), Breaks::Spaces),
            ],
            Self::Unknown => vec![Words::plain("Sign "), Words::warning("an unknown request")],
            Self::Decrypt { file } => vec![Words::plain("Decrypt "), file_target(file.as_deref())],
            Self::DecryptFor { host } => {
                let mut words = vec![Words::plain("Decrypt a file for ")];
                words.extend(host_words(host, false));
                words
            }
            Self::Create => vec![
                Words::plain("Create "),
                Words::target("a new age identity", Breaks::Spaces),
            ],
            Self::CreateSshKey => vec![
                Words::plain("Create "),
                Words::target("a new SSH key", Breaks::Spaces),
            ],
            Self::RecoverSshKey => vec![
                Words::plain("Recover "),
                Words::target("an SSH key", Breaks::Spaces),
            ],
            Self::SetUp => vec![
                Words::plain("Set up "),
                Words::target("an age identity", Breaks::Spaces),
            ],
            Self::Finish => {
                let mut words = vec![
                    Words::plain("Finish "),
                    Words::target("the age identity", Breaks::Spaces),
                ];
                if let Some(security_key) = security_key {
                    words.push(Words::plain(" "));
                    words.push(Words::new(
                        in_text(security_key),
                        Look::Plain,
                        Breaks::Never,
                    ));
                    words.push(Words::plain(" holds"));
                }
                words
            }
            Self::Unlock { label } => vec![
                Words::plain("Unlock "),
                Words::target(*label, Breaks::Spaces),
            ],
            Self::Load => match security_key {
                Some(security_key) => vec![
                    Words::plain("Load keys from "),
                    Words::target(in_text(security_key), Breaks::Never),
                ],
                None => vec![Words::plain("Load keys")],
            },
        }
    }

    /// What happened: "Logged in as git to **github.com**".
    fn done(&self, loaded: u64) -> Vec<Words> {
        match self {
            Self::LogIn { user, host } => {
                let mut words = vec![Words::plain(format!("Logged in as {user} to "))];
                words.extend(host_words(host, false));
                words
            }
            Self::Sign { what } => vec![
                Words::plain("Signed the "),
                Words::target(what.clone(), Breaks::Spaces),
            ],
            Self::Unknown => vec![
                Words::plain("Signed "),
                Words::warning("an unknown request"),
            ],
            Self::Decrypt { file } => {
                vec![Words::plain("Decrypted "), file_target(file.as_deref())]
            }
            Self::DecryptFor { host } => {
                let mut words = vec![Words::plain("Decrypted a file for ")];
                words.extend(host_words(host, false));
                words
            }
            Self::Create => vec![
                Words::plain("Created "),
                Words::target("a new age identity", Breaks::Spaces),
            ],
            Self::CreateSshKey => vec![
                Words::plain("Created "),
                Words::target("a new SSH key", Breaks::Spaces),
            ],
            Self::RecoverSshKey => vec![
                Words::plain("Recovered "),
                Words::target("an SSH key", Breaks::Spaces),
            ],
            Self::Finish => vec![
                Words::plain("Finished "),
                Words::target("the age identity", Breaks::Spaces),
            ],
            Self::SetUp => vec![
                Words::plain("Set up "),
                Words::target("an age identity", Breaks::Spaces),
            ],
            Self::Unlock { label } => vec![
                Words::plain("Unlocked "),
                Words::target(*label, Breaks::Spaces),
            ],
            Self::Load => vec![
                Words::plain("Loaded "),
                Words::target(counted(loaded, "SSH key", "SSH keys"), Breaks::Spaces),
            ],
        }
    }

    /// What failed: "Couldn't log in to **github.com**".
    fn failed(&self) -> Vec<Words> {
        match self {
            Self::LogIn { host, .. } => {
                let mut words = vec![Words::plain("Couldn’t log in to ")];
                words.extend(host_words(host, false));
                words
            }
            Self::Sign { what } => vec![
                Words::plain("Couldn’t sign the "),
                Words::target(what.clone(), Breaks::Spaces),
            ],
            Self::Unknown => vec![
                Words::plain("Couldn’t sign "),
                Words::warning("an unknown request"),
            ],
            Self::Decrypt { file } => vec![
                Words::plain("Couldn’t decrypt "),
                file_target(file.as_deref()),
            ],
            Self::DecryptFor { host } => {
                let mut words = vec![Words::plain("Couldn’t decrypt a file for ")];
                words.extend(host_words(host, false));
                words
            }
            Self::Create => vec![Words::plain("Couldn’t create the identity")],
            Self::Finish => vec![Words::plain("Couldn’t finish the identity")],
            Self::SetUp => vec![Words::plain("Couldn’t set up the identity")],
            Self::CreateSshKey => vec![
                Words::plain("Couldn’t make "),
                Words::target("a new SSH key", Breaks::Spaces),
            ],
            Self::RecoverSshKey => vec![Words::plain("Couldn’t recover the key")],
            Self::Unlock { label } => vec![
                Words::plain("Couldn’t unlock "),
                Words::target(*label, Breaks::Spaces),
            ],
            Self::Load => vec![Words::plain("Couldn’t load keys")],
        }
    }

    /// Whether it is about an age identity, which is named after its
    /// security key and has no label of its own: no identity in the footer.
    const fn age(&self) -> bool {
        matches!(
            self,
            Self::Decrypt { .. }
                | Self::DecryptFor { .. }
                | Self::Create
                | Self::Finish
                | Self::SetUp
        )
    }
}

/// Whether a host isn't known or verified.
fn doubtful(host: &Host) -> bool {
    !matches!(host, Host::Named { .. })
}

/// Whether `request` deserves a second look: a host it goes to or through
/// isn't known or verified, or what it signs isn't.
fn deserves_second_look(request: Option<&Request>) -> bool {
    match request {
        Some(Request::Unknown { .. }) => true,
        request => hops(request)
            .is_some_and(|(host, through)| doubtful(host) || through.into_iter().any(doubtful)),
    }
}

/// The host a request goes to, and those it came through in the order the
/// agent was forwarded, this machine's first: for a login, or a decryption
/// for another machine. For a signature through a forwarded agent, the
/// host it comes from.
fn hops(request: Option<&Request>) -> Option<(&Host, Vec<&Host>)> {
    match request? {
        Request::Login {
            host, via, further, ..
        }
        | Request::Decrypt {
            by: Requester::Forwarded { host, via, further },
        }
        | Request::Sign {
            from: Some(Forwarded { host, via, further }),
            ..
        }
        | Request::Unknown {
            from: Some(Forwarded { host, via, further }),
        } => Some((host, via.iter().chain(further).collect())),
        _ => None,
    }
}

/// Whether `request` is a signature from another machine: its headline
/// names no host, so the line under it names them all.
fn signs_for_another_machine(request: Option<&Request>) -> bool {
    matches!(
        request,
        Some(Request::Sign { from: Some(_), .. } | Request::Unknown { from: Some(_) })
    )
}

/// What a signature of `namespace` signs, as the headline names it: in
/// git's, a tag or a signed push where git says so, else a commit (also for
/// a rebase, a merge, a cherry-pick).
fn signed_thing(namespace: &str, by: Option<&Caller>) -> String {
    if namespace == "git" {
        match by.and_then(|caller| caller.action.as_deref()) {
            Some("tag") => "git tag",
            Some("push") => "git push",
            _ => "git commit",
        }
        .to_owned()
    } else {
        namespace.to_owned()
    }
}

/// "a" or "an", for the sound `word` starts with, as far as its letter tells.
#[must_use]
pub fn article(word: &str) -> &'static str {
    match word.chars().next().map(|first| first.to_ascii_lowercase()) {
        Some('a' | 'e' | 'i' | 'o' | 'u') => "an",
        _ => "a",
    }
}

/// "1 key", "3 keys".
fn counted(count: impl Into<u64>, one: &str, many: &str) -> String {
    match count.into() {
        1 => format!("1 {one}"),
        count => format!("{count} {many}"),
    }
}

/// A file's name, the last part of its path.
fn file_name(path: &str) -> String {
    path.rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or(path)
        .to_owned()
}

fn file_target(file: Option<&str>) -> Words {
    file.map_or_else(
        || Words::target("a file", Breaks::Spaces),
        |file| Words::target(file, Breaks::Never),
    )
}

/// A host in a sentence: its name in bold, or what is wrong with it in
/// amber. `again`: a second unknown one, after the first.
fn host_words(host: &Host, again: bool) -> Vec<Words> {
    match host {
        Host::Named { name, others } => {
            let mut words = vec![Words::target(name.clone(), Breaks::Host)];
            if *others > 0 {
                let others = counted(*others, "other host", "other hosts");
                words.push(Words::plain(format!(" or {others}").replace(' ', "\u{a0}")));
            }
            words
        }
        Host::HostKey { .. } if again => vec![Words::warning("another unknown host")],
        Host::HostKey { .. } => vec![Words::warning("an unknown host")],
        Host::Unverified => vec![Words::warning("an unverified host")],
    }
}

/// How `security_key` is named in a sentence: its own name, or a YubiKey
/// nobody named by its model and serial (`YubiKey 5C NFC 41 183 222`),
/// which never wraps, or what its maker calls it.
#[must_use]
pub fn in_text(security_key: &SecurityKey) -> String {
    match (security_key.own_name, security_key.serial) {
        (false, Some(serial)) => format!(
            "{}\u{a0}{}",
            security_key.model.as_deref().unwrap_or("YubiKey"),
            grouped_digits(serial)
        ),
        _ => security_key.name.clone(),
    }
}

/// `security_key` in few words, for the one line above the slot: its own
/// name, a YubiKey nobody named by its serial alone (`YubiKey 12 345 678`),
/// else what its maker calls it.
#[must_use]
pub fn short_text(security_key: &SecurityKey) -> String {
    match (security_key.own_name, security_key.serial) {
        (false, Some(serial)) => format!("YubiKey\u{a0}{}", grouped_digits(serial)),
        _ => security_key.name.clone(),
    }
}

/// How the PIN field names `security_key`: its own name, else its model,
/// else what its maker calls it.
fn for_field(security_key: &SecurityKey) -> String {
    match (security_key.own_name, &security_key.model) {
        (false, Some(model)) => model.clone(),
        _ => security_key.name.clone(),
    }
}

/// `12345678` as `12 345 678`, in groups of three from the right, joined
/// by non-breaking spaces: a serial never wraps.
#[must_use]
pub fn grouped_digits(number: u32) -> String {
    let digits: Vec<char> = number.to_string().chars().collect();
    let mut grouped = String::new();
    for (index, digit) in digits.iter().enumerate() {
        let left = digits.len().saturating_sub(index);
        if index > 0 && left % 3 == 0 {
            grouped.push('\u{a0}');
        }
        grouped.push(*digit);
    }
    grouped
}

fn is_yubikey(security_key: &SecurityKey) -> bool {
    security_key.serial.is_some()
}

/// The face of `security_key`, or of one nobody knows.
fn face(security_key: Option<&SecurityKey>) -> Face {
    match security_key {
        Some(SecurityKey {
            emoji: Some(emoji), ..
        }) => Face::Emoji(emoji.clone()),
        Some(security_key) => Face::Device {
            yubikey: is_yubikey(security_key),
        },
        None => Face::Device { yubikey: false },
    }
}

fn one(security_key: Option<&SecurityKey>, frame: Frame, badge: Option<Badge>) -> Picture {
    Picture::One(Tile {
        face: face(security_key),
        frame,
        badge,
    })
}

/// Several security keys: up to `MAX_TILES`, else two and `+N`.
fn several(faces: Vec<Face>, dashed: bool) -> Picture {
    if faces.len() <= MAX_TILES {
        return Picture::Several {
            faces,
            more: 0,
            dashed,
        };
    }
    let more = faces.len().saturating_sub(2);
    Picture::Several {
        faces: faces.into_iter().take(2).collect(),
        more,
        dashed,
    }
}

/// What the card under the popup says under `shown` fingerprints, and of
/// `more` that are only in Details.
#[must_use]
pub fn card_hint(shown: usize, more: usize) -> String {
    let compare = if shown == 1 {
        "Compare it with the one the host’s owner publishes."
    } else {
        "Compare them with the ones the hosts’ owners publish."
    };
    match more {
        0 => compare.to_owned(),
        1 => format!("{compare} 1 more is in Details."),
        more => format!("{compare} {more} more are in Details."),
    }
}

/// The key's emoji, or the initial of its label.
#[must_use]
pub fn glyph(key: &Key) -> Glyph {
    match &key.emoji {
        Some(emoji) => Glyph::Emoji(emoji.clone()),
        None => Glyph::Initial(
            key.label
                .chars()
                .find(|character| character.is_alphanumeric())
                .map_or_else(
                    || "?".to_owned(),
                    |initial| initial.to_uppercase().collect(),
                ),
        ),
    }
}

fn identity(key: &Key) -> Identity {
    Identity {
        glyphs: vec![glyph(key)],
        label: key.label.clone(),
        marks: marks(key),
    }
}

/// The marks of `key`: post-quantum, this machine only.
#[must_use]
pub fn marks(key: &Key) -> Vec<Mark> {
    let Some(kind) = &key.kind else {
        return Vec::new();
    };
    let mut marks = Vec::new();
    if kind.post_quantum {
        marks.push(Mark::PostQuantum);
    }
    if kind.this_machine {
        marks.push(Mark::ThisMachine);
    }
    marks
}

/// The foot of a card for what an unlock or a batch of signatures does.
const SIGNS_NOTIFICATION: &str =
    "skagent’s notification counts what it signs and has a Stop button.";
/// The foot of a card for a batch of decryptions.
const DECRYPTS_NOTIFICATION: &str =
    "skagent’s notification counts what it decrypts and has a Stop button.";
/// The foot of a receipt for what the notification ends.
const STOP_IN_NOTIFICATION: &str = "To end it sooner, press Stop in skagent’s notification.";

impl Note {
    /// A card for a grant: `lead` and the bold `scope` as its title.
    fn granting(lead: String, scope: String, lines: Vec<String>, foot: Vec<String>) -> Self {
        Self {
            icon: NoteIcon::Unlocked,
            warning: false,
            title: vec![Words::plain(lead), Words::target(scope, Breaks::Spaces)],
            lines: lines
                .into_iter()
                .map(|line| vec![Span::text(line)])
                .collect(),
            copy: None,
            rows: Vec::new(),
            foot,
            agreed: false,
        }
    }

    /// A card that says what to do: `title`, and `lines` under it.
    fn info(title: impl Into<String>, lines: Vec<Vec<Span>>) -> Self {
        Self {
            icon: NoteIcon::Info,
            warning: false,
            title: vec![Words::plain(title)],
            lines,
            copy: None,
            rows: Vec::new(),
            foot: Vec::new(),
            agreed: false,
        }
    }

    /// Amber, with a row of its own, where forwarded requests are in what
    /// it grants.
    fn forwarded(&mut self, forwarded: bool) {
        if forwarded {
            self.warning = true;
            self.rows.push(NoteRow {
                icon: RowIcon::Warning,
                spans: vec![Span::strong(
                    "Also when a remote host asks through a forwarded agent",
                )],
                warning: true,
            });
        }
    }
}

/// What `grant` covers.
fn scope_of(grant: &Grant) -> Scope {
    match &grant.what {
        Granted::NoTouch { scope }
        | Granted::Unlock { scope, .. }
        | Granted::Batch {
            of: Batched::Signatures { scope },
            ..
        } => *scope,
        Granted::Batch {
            of: Batched::Files, ..
        } => Scope::default(),
    }
}

/// What a grant's scope covers, in words: "logins and signatures".
#[must_use]
pub fn scope_words(scope: &Scope) -> &'static str {
    match (scope.logins, scope.signatures) {
        (true, true) => "logins and signatures",
        (true, false) => "logins",
        (false, true) => "signatures",
        (false, false) => "nothing",
    }
}

/// What a batch does without a touch, and the line about its notification.
fn batched(of: &Batched) -> (String, &'static str) {
    match of {
        Batched::Signatures { scope } => (
            format!("the {} this command asks for", scope_words(scope)),
            SIGNS_NOTIFICATION,
        ),
        Batched::Files => (
            "the files this command decrypts".to_owned(),
            DECRYPTS_NOTIFICATION,
        ),
    }
}

/// How long a batch lasts: "For 10 min, up to 50 of them.", with the clock
/// time once it runs.
fn batch_lasts(lasts: Duration, at: Option<&String>, at_most: Option<u64>) -> String {
    let mut parts = vec![format!("For {}", about(lasts.as_secs()))];
    parts.extend(at.map(|at| format!("{at} at the latest")));
    parts.extend(at_most.map(|number| match number {
        1 => "only 1".to_owned(),
        number => format!("up to {number} of them"),
    }));
    format!("{}.", parts.join(", "))
}

/// Until when an unlock lasts at most.
fn unlocked_until(detached: bool, lasts: Duration, at: &str) -> String {
    let what = if detached {
        "you lock the screen"
    } else {
        "you lock the screen or unplug the key"
    };
    format!(
        "The key stays unlocked in memory until {what}, {}.",
        until(lasts, at)
    )
}

/// When something lasting `lasts` ends at the latest, said with the clock
/// time `at`: "23:04 at the latest", under an hour "in 40 min, at 15:44 at
/// the latest".
#[must_use]
pub fn until(lasts: Duration, at: &str) -> String {
    if lasts < Duration::from_hours(1) {
        format!("in {}, at {at} at the latest", about(lasts.as_secs()))
    } else {
        format!("{at} at the latest")
    }
}

/// How clock times are written: as the system's locale has them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Hours {
    /// `23:04`.
    #[default]
    TwentyFour,
    /// `11:04 PM`.
    Twelve,
}

/// Locales whose territory writes the time in 12 hours: language and
/// territory, as glibc's locales have them.
const TWELVE_HOURS: [&str; 8] = [
    "en_US", "es_US", "en_CA", "en_AU", "en_NZ", "en_PH", "fil_PH", "en_IN",
];

impl Hours {
    /// As the locale for times says (`LC_ALL`, else `LC_TIME`, else
    /// `LANG`), which `variable` looks up: 12 hours where its language and
    /// territory write them so, else 24.
    #[must_use]
    pub fn of_locale(variable: impl Fn(&str) -> Option<String>) -> Self {
        let locale = ["LC_ALL", "LC_TIME", "LANG"]
            .into_iter()
            .find_map(|name| variable(name).filter(|value| !value.is_empty()));
        let Some(locale) = locale else {
            return Self::TwentyFour;
        };
        // `en_US.UTF-8@euro`: language and territory alone.
        let named = locale.split(['.', '@']).next().unwrap_or_default();
        if TWELVE_HOURS.contains(&named) {
            Self::Twelve
        } else {
            Self::TwentyFour
        }
    }
}

/// The clock time `lasts` after `now`, in hours and minutes as `hours`
/// says (`23:04`, `11:04 PM`), with the day where it is more than a day
/// away (`Sat 09:12`). A time beyond what the calendar holds is said as how
/// long it is.
#[must_use]
pub fn clock(lasts: Duration, now: &Zoned, hours: Hours) -> String {
    let Some(at) = jiff::SignedDuration::try_from(lasts)
        .ok()
        .and_then(|lasts| now.checked_add(lasts).ok())
    else {
        return format!("in {}", about(lasts.as_secs()));
    };
    let time = match hours {
        Hours::TwentyFour => "%H:%M",
        Hours::Twelve => "%-I:%M\u{a0}%p",
    };
    if lasts < Duration::from_hours(24) {
        at.strftime(time).to_string()
    } else {
        at.strftime(&format!("%a {time}")).to_string()
    }
}

/// `words` as a plain line has them: no bold, amber stays.
fn plain_look(words: Words) -> Words {
    Words {
        look: if words.look == Look::Warning {
            Look::Warning
        } else {
            Look::Plain
        },
        ..words
    }
}

/// About how long `seconds` are, never less: "45 s", "10 min", "2 h".
#[must_use]
pub fn about(seconds: u64) -> String {
    if seconds < 120 {
        format!("{seconds} s")
    } else if seconds < 7200 {
        format!("{} min", seconds.div_ceil(60))
    } else {
        format!("{} h", seconds.div_ceil(3600))
    }
}

/// "Wrong PIN, 6 tries left", or the last try said as such.
#[must_use]
pub fn wrong_pin(tries_left: u32) -> String {
    if tries_left == 1 {
        "Wrong PIN, last try before it locks".to_owned()
    } else {
        format!(
            "Wrong PIN, {}",
            counted(tries_left, "try left", "tries left")
        )
    }
}

/// What one request shows on every screen, whatever the state: the line,
/// the hop, the identity, Details and the card.
struct Context<'state> {
    doing: Doing<'state>,
    request: Option<&'state Request>,
    key: Option<&'state Key>,
    security_key: Option<&'state SecurityKey>,
    /// What agreeing also grants, or granted: it goes on the card.
    grant: Option<&'state Grant>,
    /// What the user has to see before they agree.
    warned: Option<Warning>,
    /// When the state came, for when a grant ends.
    now: Option<(&'state Zoned, Hours)>,
}

impl<'state> Context<'state> {
    fn new(
        request: Option<&'state Request>,
        key: Option<&'state Key>,
        security_key: Option<&'state SecurityKey>,
    ) -> Self {
        Self {
            doing: Doing::of(request, key),
            request,
            key,
            security_key,
            grant: None,
            warned: None,
            now: None,
        }
    }

    /// The same, with what agreeing grants and what to see first, as of
    /// `now`.
    fn granting(
        self,
        grant: Option<&'state Grant>,
        warned: Option<Warning>,
        now: (&'state Zoned, Hours),
    ) -> Self {
        Self {
            grant,
            warned,
            now: Some(now),
            ..self
        }
    }

    /// Whether the request deserves a second look: amber.
    fn warning(&self) -> bool {
        deserves_second_look(self.request)
            || self.warned.is_some()
            || self.grant.is_some_and(|grant| scope_of(grant).forwarded)
    }

    /// When the grant ends at the latest, as a clock time: `23:04`.
    fn ends(&self) -> Option<(Duration, String)> {
        let grant = self.grant?;
        let lasts = Duration::from_millis(grant.lasts_ms);
        let at = self.now.map_or_else(
            || about(lasts.as_secs()),
            |(now, hours)| clock(lasts, now, hours),
        );
        Some((lasts, at))
    }

    /// The security key in a sentence, or "the key".
    fn the_key(&self) -> String {
        self.security_key
            .map_or_else(|| "the security key".to_owned(), in_text)
    }

    /// The card that says what agreeing also grants, on the screen whose
    /// PIN (`by_pin`) or touch agrees to it.
    fn grant_note(&self, by_pin: bool) -> Option<Note> {
        let grant = self.grant?;
        let (lasts, at) = self.ends()?;
        let agree = if by_pin {
            "Typing your PIN agrees to this."
        } else {
            "Your touch agrees to this."
        };
        let mut note = match &grant.what {
            Granted::NoTouch { scope } => Note::granting(
                "Then no touch for ".to_owned(),
                scope_words(scope).to_owned(),
                vec![format!(
                    "Until you lock the screen or unplug the key, {}.",
                    until(lasts, &at)
                )],
                vec![agree.to_owned()],
            ),
            Granted::Unlock { scope, detached } => {
                let mut note = Note::granting(
                    "Then no touch for ".to_owned(),
                    format!("{} from this machine", scope_words(scope)),
                    vec![unlocked_until(*detached, lasts, &at)],
                    vec![SIGNS_NOTIFICATION.to_owned(), agree.to_owned()],
                );
                if *detached {
                    note.rows.push(NoteRow {
                        icon: RowIcon::Unplugged,
                        spans: vec![Span::strong(format!(
                            "Also while {} is unplugged",
                            self.the_key()
                        ))],
                        warning: false,
                    });
                }
                note
            }
            Granted::Batch { of, at_most, .. } => {
                let (what, notification) = batched(of);
                Note::granting(
                    "Then no touch for ".to_owned(),
                    what,
                    vec![batch_lasts(lasts, None, *at_most)],
                    vec![notification.to_owned(), agree.to_owned()],
                )
            }
        };
        note.forwarded(scope_of(grant).forwarded);
        note.agreed = true;
        Some(note)
    }

    /// The card that says what the request granted, now in place.
    fn receipt(&self) -> Option<Note> {
        let grant = self.grant?;
        let (lasts, at) = self.ends()?;
        let mut note = match &grant.what {
            Granted::NoTouch { scope } => Note::granting(
                "Now no touch for ".to_owned(),
                scope_words(scope).to_owned(),
                vec![format!(
                    "Until you lock the screen or unplug the key, {}.",
                    until(lasts, &at)
                )],
                vec![STOP_IN_NOTIFICATION.to_owned()],
            ),
            Granted::Unlock { scope, detached } => {
                let mut note = Note::granting(
                    "Now no touch for ".to_owned(),
                    format!("{} from this machine", scope_words(scope)),
                    vec![unlocked_until(*detached, lasts, &at)],
                    vec![STOP_IN_NOTIFICATION.to_owned()],
                );
                if *detached {
                    note.rows.push(NoteRow {
                        icon: RowIcon::Unplugged,
                        spans: vec![Span::strong(format!(
                            "Also while {} is unplugged",
                            self.the_key()
                        ))],
                        warning: false,
                    });
                }
                note
            }
            Granted::Batch { of, at_most, .. } => Note::granting(
                "Now no touch for ".to_owned(),
                batched(of).0,
                vec![batch_lasts(lasts, Some(&at), *at_most)],
                vec![STOP_IN_NOTIFICATION.to_owned()],
            ),
        };
        note.forwarded(scope_of(grant).forwarded);
        Some(note)
    }

    /// Who asks when a remote host uses an unlocked key: the host it comes
    /// from, and how (which gives way to a long headline).
    fn remote_line(&self) -> Option<Line> {
        let Some(Request::Login { via, further, .. }) = self.request else {
            return None;
        };
        let from = further.last().or(via.as_ref())?;
        let mut words = vec![Words::plain("from ")];
        words.extend(host_words(from, false).into_iter().map(plain_look));
        let short = words.len();
        words.push(Words::plain(", through a forwarded agent"));
        Some(Line::Plain(Plain {
            short: Some(short),
            ..Plain::muted(words)
        }))
    }

    /// Who asked: the command, or a sentence.
    fn line(&self) -> Option<Line> {
        match self.request? {
            Request::Login { by, .. } | Request::Sign { by, .. } => {
                let caller = by.as_ref()?;
                if caller.shared.is_some() {
                    return Some(Line::Plain(Plain::said("over a shared SSH connection")));
                }
                caller_command(caller).map(Line::Command)
            }
            Request::Unknown { .. } => Some(Line::Plain(Plain::said(
                "skagent can’t tell what this signature is for",
            ))),
            Request::Decrypt {
                by:
                    Requester::Program {
                        name,
                        file,
                        directory,
                        command,
                    },
            } => {
                let command = command
                    .as_ref()
                    .and_then(|command| {
                        Command::of(directory.as_deref(), &command.wrappers, &command.words)
                    })
                    .or_else(|| {
                        let name = name.clone()?;
                        Command::of(directory.as_deref(), &[], &[name])
                    });
                match (command, file) {
                    (Some(command), _) => Some(Line::Command(command)),
                    (None, Some(file)) => {
                        let folder = file.rsplit_once('/').map_or(".", |(folder, _)| folder);
                        Some(Line::Plain(Plain::muted(vec![
                            Words::plain("in "),
                            Words::new(folder, Look::Plain, Breaks::Path),
                        ])))
                    }
                    (None, None) => {
                        Some(Line::Plain(Plain::said("for a program skagent can’t name")))
                    }
                }
            }
            Request::Decrypt {
                by: Requester::Forwarded { .. },
            } => None,
            Request::Create {
                finish: Some(true), ..
            } => Some(Line::Plain(Plain::said(
                "It was made before. One touch reads its recipient.",
            ))),
            Request::Create { command, .. } => skagent_line(command.as_ref(), ["age", "new"]),
            Request::CreateSshKey { command } => skagent_line(command.as_ref(), ["ssh", "new"]),
            Request::RecoverSshKey { command } => {
                skagent_line(command.as_ref(), ["ssh", "recover"])
            }
            Request::Unlock { command } => skagent_line(command.as_ref(), ["ssh", "unlock"]),
        }
    }

    /// The hosts a request came through: the first, and how many more,
    /// amber if one of those isn't known. Details names them all.
    fn via(&self) -> Option<Plain> {
        let (host, mut through) = hops(self.request)?;
        let again = if signs_for_another_machine(self.request) {
            // The host it comes from, last on the way.
            through.push(host);
            false
        } else {
            matches!(host, Host::HostKey { .. })
        };
        let (first, further) = through.split_first()?;
        let mut words = vec![Words::plain("via ")];
        words.extend(host_words(first, again).into_iter().map(|words| Words {
            // A plain line has no bold.
            look: if words.look == Look::Warning {
                Look::Warning
            } else {
                Look::Plain
            },
            ..words
        }));
        if !further.is_empty() {
            let look = if further.iter().any(|hop| doubtful(hop)) {
                Look::Warning
            } else {
                Look::Plain
            };
            words.push(Words::plain(" and "));
            words.push(Words::new(
                format!("{}\u{a0}more", further.len()),
                look,
                Breaks::Never,
            ));
        }
        Some(Plain::muted(words))
    }

    /// The SSH key, for the footer: an age identity has no name of its own.
    fn identity(&self) -> Option<Identity> {
        if self.doing.age() {
            return None;
        }
        self.key.map(identity)
    }

    /// The host key fingerprints of hosts nobody named: the host's, then
    /// the jump hosts' in the order the agent was forwarded. None where the
    /// card says what agreeing grants: Details has them whole then.
    fn fingerprints(&self) -> Vec<Fingerprint> {
        let Some((host, through)) = hops(self.request).filter(|_| self.grant.is_none()) else {
            return Vec::new();
        };
        let jumps = through.len();
        let whose = std::iter::once("Host".to_owned()).chain((1..=jumps).map(|place| {
            if jumps == 1 {
                "Jump host".to_owned()
            } else {
                format!("Jump host {place}")
            }
        }));
        let found: Vec<(String, &str)> = std::iter::once(host)
            .chain(through)
            .zip(whose)
            .filter_map(|(host, whose)| match host {
                Host::HostKey { fingerprint } => Some((whose, fingerprint.as_str())),
                Host::Named { .. } | Host::Unverified => None,
            })
            .collect();
        // The host's alone needs no label; any other does.
        let alone = matches!((found.as_slice(), host), ([_], Host::HostKey { .. }));
        found
            .into_iter()
            .map(|(whose, fingerprint)| {
                let (algorithm, hash) = fingerprint
                    .split_once(':')
                    .unwrap_or(("SHA256", fingerprint));
                Fingerprint {
                    whose: (!alone).then_some(whose),
                    algorithm: algorithm.to_owned(),
                    hash: hash.to_owned(),
                }
            })
            .collect()
    }

    /// Everything known about the request, whole.
    fn details(&self) -> Vec<Detail> {
        let mut rows = Vec::new();
        let mut row = |label: &'static str, value: Value| rows.push(Detail { label, value });
        if let Some(request) = self.request {
            request_details(request, self.grant.is_none(), &mut row);
        }
        if let Some(key) = self.key {
            if self.doing.age() {
                if !key.fingerprint.is_empty() {
                    row("Identity", Value::Text(key.fingerprint.clone()));
                }
            } else {
                row("SSH key", Value::Glyphed(glyph(key), key.label.clone()));
                if let Some(kind) = &key.kind {
                    kind_rows(kind, &mut row);
                }
            }
        }
        if let Some(covers) = self.covers_row() {
            row("Covers", Value::Text(covers));
        }
        if let Some(ends) = self.ends_row() {
            row("Ends", Value::Text(ends));
        }
        if let Some(security_key) = self.security_key {
            row("Security key", security_key_value(security_key));
        }
        rows
    }

    /// What a grant covers, as the agent knows it: logins, and signatures
    /// of any namespace, from where.
    fn covers_row(&self) -> Option<String> {
        let what = |scope: &Scope| match (scope.logins, scope.signatures) {
            (true, true) => "Logins and all SSH signatures (git commits, tags, files)",
            (true, false) => "Logins",
            (false, true) => "All SSH signatures (git commits, tags, files)",
            (false, false) => "Nothing",
        };
        let whence = |scope: &Scope| {
            if scope.forwarded {
                "from this machine and through forwarded agents"
            } else {
                "from this machine"
            }
        };
        Some(match &self.grant?.what {
            Granted::NoTouch { scope } | Granted::Unlock { scope, .. } => {
                format!("{}, {}", what(scope), whence(scope))
            }
            Granted::Batch {
                of: Batched::Signatures { scope },
                ..
            } => format!("{}, for this command", what(scope)),
            Granted::Batch {
                of: Batched::Files, ..
            } => "The files this command decrypts".to_owned(),
        })
    }

    /// What ends a grant, all of it, and when at the latest.
    fn ends_row(&self) -> Option<String> {
        let grant = self.grant?;
        let (_, at) = self.ends()?;
        let how = match &grant.what {
            Granted::NoTouch { .. } => {
                "Locking the screen, unplugging the key, sleep or skagent forget"
            }
            Granted::Unlock {
                detached: false, ..
            } => "Stop, locking the screen, unplugging the key, sleep or skagent forget",
            Granted::Unlock { detached: true, .. } => {
                "Stop, locking the screen, sleep or skagent forget"
            }
            Granted::Batch { .. } => {
                "The command’s end, Stop, locking the screen, sleep or skagent forget"
            }
        };
        Some(format!("{how}; {at} at the latest"))
    }

    /// Dresses `screen`, which asks for the PIN (`by_pin`) or the touch:
    /// the card with what agreeing grants, the warning, the words for
    /// making keys.
    fn dress(&self, screen: &mut Screen, by_pin: bool) {
        screen.note = self.grant_note(by_pin);
        if self.warned == Some(Warning::RemoteUsesUnlocked) {
            screen.line = self.remote_line().or(screen.line.take());
            screen.via = None;
            if screen.message.is_none() {
                screen.message = Some(Message::warning("A remote host is using your unlocked key"));
            }
        }
        if matches!(
            self.doing,
            Doing::Create | Doing::SetUp | Doing::CreateSshKey
        ) && screen.message.is_none()
        {
            screen.message = Some(Message::neutral("Touch the key each time it blinks"));
        }
        if self.doing == Doing::Finish && !by_pin {
            screen.line = Some(Line::Plain(Plain::said(
                "It was made before. This touch reads its recipient.",
            )));
        }
    }

    /// The touch, the plug-in or the search, naming the security key.
    fn named(&self) -> String {
        self.security_key
            .map_or_else(|| "your security key".to_owned(), in_text)
    }

    fn placeholder(&self) -> String {
        self.security_key
            .map_or_else(|| "PIN".to_owned(), |key| format!("{} PIN", for_field(key)))
    }

    /// A screen of this request with `headline`, `picture` and `slot`, its
    /// line, hop, identity, Details and card.
    fn asking(&self, picture: Picture, slot: Slot) -> Screen {
        Screen {
            picture,
            headline: self.doing.asking(self.security_key),
            line: self.line(),
            via: self.via(),
            loaded: None,
            message: None,
            slot,
            identity: self.identity(),
            details: self.details(),
            card: self
                .fingerprints()
                .into_iter()
                .take(MAX_FINGERPRINTS)
                .collect(),
            card_more: self.fingerprints().len().saturating_sub(MAX_FINGERPRINTS),
            note: None,
            close: Close::Cancel,
            announcement: String::new(),
            lingers: None,
        }
    }

    /// A final screen: what happened, closing by itself. No Details, no
    /// card: nothing is asked any more.
    fn ending(
        &self,
        headline: Vec<Words>,
        line: Option<Line>,
        badge: Badge,
        lasts: Duration,
    ) -> Screen {
        Screen {
            picture: one(
                self.security_key,
                Frame::Ring {
                    ring: Ring::Closing,
                    duration: lasts,
                },
                Some(badge),
            ),
            headline,
            line,
            via: None,
            loaded: None,
            message: None,
            slot: Slot::None,
            identity: self.identity(),
            details: Vec::new(),
            card: Vec::new(),
            card_more: 0,
            note: None,
            close: Close::Close,
            announcement: String::new(),
            lingers: Some(lasts),
        }
    }

    /// A failure the user has to act on: it stays until closed, with a
    /// card that says what to do.
    fn stays(&self, headline: Vec<Words>, line: Plain, note: Note) -> Screen {
        Screen {
            picture: one(self.security_key, Frame::Tile, Some(Badge::Failed)),
            headline,
            line: Some(Line::Plain(line)),
            via: None,
            loaded: None,
            message: None,
            slot: Slot::Close,
            identity: self.identity(),
            details: Vec::new(),
            card: Vec::new(),
            card_more: 0,
            note: Some(note),
            close: Close::Close,
            announcement: String::new(),
            lingers: None,
        }
    }
}

/// A command of skagent's on the line: as the user ran it, else
/// `skagent` and `words`.
fn skagent_line(command: Option<&CommandLine>, words: [&str; 2]) -> Option<Line> {
    command
        .and_then(|command| Command::of(None, &command.wrappers, &command.words))
        .or_else(|| {
            let words: Vec<String> = std::iter::once("skagent")
                .chain(words)
                .map(str::to_owned)
                .collect();
            Command::of(None, &[], &words)
        })
        .map(Line::Command)
}

/// The rows of Details about what kind of key `kind` is.
fn kind_rows(kind: &skagent_popup::KeyKind, row: &mut impl FnMut(&'static str, Value)) {
    if kind.post_quantum {
        row(
            "Kind",
            Value::Marked(
                format!("{}, post-quantum", kind.algorithm),
                Mark::PostQuantum,
            ),
        );
    } else {
        row("Kind", Value::Text(kind.algorithm.clone()));
    }
    if kind.this_machine {
        let said = if kind.any_boot {
            "This one only, with its TPM, in any boot"
        } else {
            "This one only, with its TPM and Secure Boot"
        };
        row(
            "Machines",
            Value::Marked(said.to_owned(), Mark::ThisMachine),
        );
    } else if kind.touch.is_some() {
        row(
            "Machines",
            Value::Text("Any you plug the security key into".to_owned()),
        );
    }
    if let Some(touch) = kind.touch {
        let said = match touch {
            TouchPolicy::EverySignature => "For every signature",
            TouchPolicy::Unlocked => "Once, then unlocked",
            TouchPolicy::UnlockedDetached => "Once, then unlocked, also unplugged",
        };
        row("Touch", Value::Text(said.to_owned()));
    }
}

/// Base64 characters of a host key's fingerprint Details shows when the
/// card under the popup has it whole.
const SHORT_FINGERPRINT: usize = 8;

/// A host in Details: its name and whether it is known, or what is wrong.
/// The key of a host nobody named is on the card, the first
/// [`MAX_FINGERPRINTS`] of them in this order: `on_card` counts them, and
/// Details has a key that is on the card in short, any other whole.
fn host_value(host: &Host, on_card: &mut usize) -> Value {
    match host {
        Host::Named { name, others: 0 } => Value::Noted {
            text: name.clone(),
            note: "(known host)".to_owned(),
            good: true,
        },
        Host::Named { name, others } => Value::Noted {
            text: name.clone(),
            note: format!(
                "(known host, and {} with its key)",
                counted(*others, "other", "others")
            ),
            good: true,
        },
        Host::HostKey { fingerprint } => {
            let text = if *on_card < MAX_FINGERPRINTS {
                *on_card = on_card.saturating_add(1);
                short_fingerprint(fingerprint)
            } else {
                fingerprint.clone()
            };
            Value::Noted {
                text,
                note: "(unknown host)".to_owned(),
                good: false,
            }
        }
        Host::Unverified => Value::Noted {
            text: "not verified".to_owned(),
            note: "(the session isn’t bound to a host key)".to_owned(),
            good: false,
        },
    }
}

/// `SHA256:+DiY3wvv…`: the algorithm and the first few characters.
#[must_use]
pub fn short_fingerprint(fingerprint: &str) -> String {
    let (algorithm, hash) = fingerprint.split_once(':').unwrap_or(("", fingerprint));
    let head: String = hash.chars().take(SHORT_FINGERPRINT).collect();
    let cut = if hash.chars().count() > SHORT_FINGERPRINT {
        "…"
    } else {
        ""
    };
    if algorithm.is_empty() {
        format!("{head}{cut}")
    } else {
        format!("{algorithm}:{head}{cut}")
    }
}

/// The rows of Details about a request's host, its user if it logs in, and
/// the hosts it came through, one row each under Via in the order the agent
/// was forwarded.
fn host_details(
    host: &Host,
    user: Option<&str>,
    via: Option<&Host>,
    further: &[Host],
    card: bool,
    row: &mut impl FnMut(&'static str, Value),
) {
    // Without the card, every key is whole here.
    let mut on_card = if card { 0 } else { MAX_FINGERPRINTS };
    row("Host", host_value(host, &mut on_card));
    if let Some(user) = user {
        row("User", Value::Text(user.to_owned()));
    }
    for (place, hop) in via.into_iter().chain(further).enumerate() {
        row(
            if place == 0 { "Via" } else { "" },
            host_value(hop, &mut on_card),
        );
    }
}

/// The rows of Details about `request`; `card`: the card under the popup
/// has the keys of hosts nobody named.
fn request_details(request: &Request, card: bool, row: &mut impl FnMut(&'static str, Value)) {
    match request {
        Request::Login {
            user,
            host,
            via,
            further,
            by,
        } => {
            host_details(host, Some(user), via.as_ref(), further, card, row);
            if let Some(caller) = by {
                caller_details(caller, row);
            }
        }
        Request::Sign {
            namespace,
            by,
            from,
        } => {
            row("Signs", Value::Text(signed_thing(namespace, by.as_ref())));
            if let Some(Forwarded { host, via, further }) = from {
                host_details(host, None, via.as_ref(), further, card, row);
            }
            if let Some(caller) = by {
                caller_details(caller, row);
            }
        }
        Request::Unknown { from } => {
            row(
                "Signs",
                Value::Text("data of no kind skagent knows".to_owned()),
            );
            if let Some(Forwarded { host, via, further }) = from {
                host_details(host, None, via.as_ref(), further, card, row);
            }
        }
        Request::Decrypt {
            by:
                Requester::Program {
                    name,
                    file,
                    directory,
                    command,
                },
        } => {
            if let Some(file) = file {
                row("File", Value::Text(file.clone()));
            }
            let command = command
                .as_ref()
                .and_then(|command| Command::of(None, &command.wrappers, &command.words));
            match (command, name) {
                (Some(command), _) => row("Command", Value::Command(command)),
                (None, Some(name)) => row("Program", Value::Text(name.clone())),
                (None, None) => {}
            }
            if let Some(directory) = directory {
                row("Directory", Value::Text(directory.clone()));
            }
        }
        Request::Decrypt {
            by: Requester::Forwarded { host, via, further },
        } => {
            host_details(host, None, via.as_ref(), further, card, row);
        }
        Request::Create { .. }
        | Request::CreateSshKey { .. }
        | Request::RecoverSshKey { .. }
        | Request::Unlock { .. } => {}
    }
}

/// A security key in Details: its emoji and name, what its maker calls it
/// and its serial.
fn security_key_value(security_key: &SecurityKey) -> Value {
    let name = in_text(security_key).replace('\u{a0}', " ");
    let make = security_key
        .model
        .as_deref()
        .filter(|model| !name.starts_with(model));
    let mut parts = vec![name];
    parts.extend(make.map(str::to_owned));
    if security_key.own_name || make.is_some() {
        parts.extend(
            security_key
                .serial
                .map(|serial| format!("serial\u{a0}{}", grouped(serial))),
        );
    }
    let text = parts.join(", ");
    match &security_key.emoji {
        Some(emoji) => Value::Glyphed(Glyph::Emoji(emoji.clone()), text),
        None => Value::Text(text),
    }
}

/// Rows of Details about who asked.
fn caller_details(caller: &Caller, row: &mut impl FnMut(&'static str, Value)) {
    if let Some(shared) = &caller.shared {
        row("Connection", Value::Text(format!("shared, {shared}")));
    }
    if let Some(command) = caller
        .command
        .as_ref()
        .and_then(|command| Command::of(None, &command.wrappers, &command.words))
    {
        row("Command", Value::Command(command));
    } else if caller.shared.is_none() {
        let mut program = caller.program.clone();
        if let Some(action) = &caller.action {
            program.push(' ');
            program.push_str(action);
        }
        row("Program", Value::Text(program));
    }
    if let Some(remote) = &caller.remote_command {
        row("Runs there", Value::Text(remote.clone()));
    }
    if let Some(directory) = &caller.directory {
        row("Directory", Value::Text(directory.clone()));
    }
    if let Some(repository) = &caller.repository {
        row("Repository", Value::Text(repository.clone()));
    }
    if let Some(started_by) = &caller.started_by {
        row("Started by", Value::Text(started_by.clone()));
    }
}

/// The command `caller` was run as, with its directory for a signature;
/// what the process list names it if its command line isn't known.
fn caller_command(caller: &Caller) -> Option<Command> {
    let directory = caller.directory.as_deref();
    caller
        .command
        .as_ref()
        .and_then(|CommandLine { wrappers, words }| Command::of(directory, wrappers, words))
        .or_else(|| {
            let mut words = vec![caller.program.clone()];
            words.extend(caller.action.clone());
            Command::of(directory, &[], &words)
        })
}

/// `12345678` as `12 345 678`, never wrapped, for Details.
fn grouped(serial: u32) -> String {
    grouped_digits(serial)
}

impl Screen {
    /// The message line, and while the popup hasn't the keyboard on a
    /// screen that asks for the PIN, what to do about it: a PIN typed now
    /// would go to the window behind. Alone "Click the field to type
    /// here"; after the screen's own message a second line, both full
    /// sentences ("Wrong PIN, 6 tries left." "Click the field to type
    /// again."). At most two lines.
    #[must_use]
    pub fn messages(&self, keyboard: bool) -> Vec<Message> {
        let asks_pin = matches!(self.slot, Slot::Pin { .. });
        if keyboard || !asks_pin {
            return self.message.iter().cloned().collect();
        }
        let sentence = |message: &Message| Message {
            text: if message.text.ends_with(['.', '?', '!']) {
                message.text.clone()
            } else {
                format!("{}.", message.text)
            },
            tone: message.tone,
        };
        match &self.message {
            None => vec![Message::neutral("Click the field to type here")],
            Some(wrong) if wrong.tone == Tone::Error => vec![
                sentence(wrong),
                Message::neutral("Click the field to type again."),
            ],
            Some(message) => vec![
                sentence(message),
                Message::neutral("Click the field to type here."),
            ],
        }
    }

    /// The screen for `state`, arrived just now.
    #[must_use]
    pub fn of(state: &State) -> Self {
        Self::at(state, &Zoned::now())
    }

    /// The screen for `state`, arrived at `now`: when a grant ends is said
    /// as a clock time from there.
    #[must_use]
    pub fn at(state: &State, now: &Zoned) -> Self {
        Self::at_in(state, now, Hours::TwentyFour)
    }

    /// The screen for `state`, arrived at `now`, its clock times written as
    /// `hours` says.
    #[must_use]
    pub fn at_in(state: &State, now: &Zoned, hours: Hours) -> Self {
        let mut screen = compose(state, (now, hours));
        screen.announcement = screen.announce();
        screen
    }

    /// Whether the screen has Details to open.
    #[must_use]
    pub fn has_details(&self) -> bool {
        !self.details.is_empty()
    }

    /// What the screen says, for screen readers: the headline, who asked,
    /// the message and what to do.
    fn announce(&self) -> String {
        let mut said = vec![text_of(&self.headline)];
        match &self.line {
            Some(Line::Command(command)) => said.push(command.text()),
            Some(Line::Plain(plain)) => said.push(text_of(&plain.words)),
            None => {}
        }
        said.extend(self.via.as_ref().map(|via| text_of(&via.words)));
        said.extend(self.message.as_ref().map(|message| message.text.clone()));
        match &self.slot {
            Slot::Pin { placeholder, .. } => said.push(format!("Enter the {placeholder}")),
            Slot::Plug {
                text,
                fuse: Some(fuse),
                ..
            } => said.push(format!("{text}, {} left", crate::fuse::spoken(fuse.left))),
            Slot::Touch { text, .. } | Slot::Plug { text, .. } | Slot::Looking { text } => {
                said.push(text.clone());
            }
            Slot::TryAgain => said.push("Try again with Enter".to_owned()),
            Slot::None | Slot::Close => {}
        }
        if let Some(identity) = &self.identity {
            let mut key = identity.label.clone();
            for mark in &identity.marks {
                key.push_str(", ");
                key.push_str(mark.label());
            }
            said.push(key);
        }
        if let Some(note) = &self.note {
            said.push(text_of(&note.title));
            said.extend(note.lines.iter().map(|line| line_text(line)));
            said.extend(note.copy.clone());
            said.extend(note.rows.iter().map(|row| line_text(&row.spans)));
            said.extend(note.foot.iter().cloned());
        }
        said.into_iter()
            .map(|text| text.replace(['\u{a0}', '\u{200b}', '\u{2060}'], " "))
            .collect::<Vec<_>>()
            .join(". ")
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one arm per state, each a few lines: apart they say less"
)]
fn compose(state: &State, now: (&Zoned, Hours)) -> Screen {
    match state {
        State::Finding {
            key,
            request,
            security_key,
        } => {
            let context = Context::new(Some(request), Some(key), security_key.as_ref());
            let text = match security_key {
                Some(security_key) => format!("Looking for {}…", in_text(security_key)),
                None => "Looking for your security key…".to_owned(),
            };
            context.asking(
                one(
                    security_key.as_ref(),
                    Frame::Looking {
                        known: security_key.is_some(),
                    },
                    None,
                ),
                Slot::Looking { text },
            )
        }
        State::Pin {
            key,
            request,
            security_key,
            mistake,
            grant,
            warning,
        } => {
            let context = Context::new(Some(request), Some(key), security_key.as_ref()).granting(
                grant.as_ref(),
                *warning,
                now,
            );
            let mut screen = pin(&context, *mistake);
            context.dress(&mut screen, true);
            screen
        }
        State::LoadPin {
            security_key,
            mistake,
        } => {
            let context = Context::new(None, None, security_key.as_ref());
            Screen {
                line: Some(Line::Plain(Plain::said("into skagent"))),
                ..pin(&context, *mistake)
            }
        }
        State::Touch {
            key,
            request,
            security_key,
            timeout_ms,
            again,
            grant,
            warning,
        } => {
            let context = Context::new(Some(request), Some(key), security_key.as_ref()).granting(
                grant.as_ref(),
                *warning,
                now,
            );
            let warning = context.warning();
            let text = if *again {
                format!("Touch {} once more", context.named())
            } else {
                format!("Touch {}", context.named())
            };
            let mut screen = context.asking(
                one(
                    security_key.as_ref(),
                    Frame::Ring {
                        ring: if warning { Ring::Warning } else { Ring::Touch },
                        duration: Duration::from_millis(*timeout_ms),
                    },
                    again.then_some(Badge::Again),
                ),
                Slot::Touch { warning, text },
            );
            context.dress(&mut screen, false);
            screen
        }
        State::Pair {
            security_key,
            timeout_ms,
        } => {
            let context = Context::new(None, None, security_key.as_ref());
            let text = match security_key {
                Some(security_key) if security_key.own_name => {
                    format!("Touch {} once more", security_key.name)
                }
                _ => "Touch it once more".to_owned(),
            };
            let headline = match security_key {
                Some(security_key) => vec![
                    Words::plain("Pair "),
                    Words::target(in_text(security_key), Breaks::Never),
                ],
                None => vec![Words::plain("Pair your security key")],
            };
            let trusted = security_key
                .as_ref()
                .map_or_else(|| "this security key".to_owned(), in_text);
            Screen {
                headline,
                line: Some(Line::Plain(Plain::said(
                    "A security key skagent hasn’t paired yet",
                ))),
                note: Some(Note {
                    icon: NoteIcon::Link,
                    title: vec![
                        Words::plain("From now on, skagent trusts "),
                        Words::target(trusted, Breaks::Never),
                    ],
                    foot: vec!["Your touch agrees to this.".to_owned()],
                    agreed: true,
                    ..Note::info(
                        "",
                        vec![vec![Span::text("It uses it without asking to pair again.")]],
                    )
                }),
                ..context.asking(
                    one(
                        security_key.as_ref(),
                        Frame::Ring {
                            ring: Ring::Touch,
                            duration: Duration::from_millis(*timeout_ms),
                        },
                        Some(Badge::Again),
                    ),
                    Slot::Touch {
                        warning: false,
                        text,
                    },
                )
            }
        }
        State::Signed {
            key,
            request,
            security_key,
            grant,
        } => {
            let context = Context::new(Some(request), Some(key), security_key.as_ref()).granting(
                grant.as_ref(),
                None,
                now,
            );
            let note = context.receipt();
            // A receipt has a card to read.
            let lasts = if note.is_some() {
                GRANTED_FOR
            } else {
                SIGNED_FOR
            };
            let line = if context.doing == Doing::Finish {
                Some(Line::Plain(Plain::said(format!(
                    "{} already held it. Nothing new was created.",
                    context.the_key()
                ))))
            } else {
                context.line()
            };
            Screen {
                note,
                ..context.ending(context.doing.done(0), line, Badge::Done, lasts)
            }
        }
        State::Select {
            key,
            security_keys,
            devices,
            request,
            ..
        } => {
            let context = Context::new(request.as_ref(), key.as_ref(), None);
            let faces: Vec<Face> = if security_keys.is_empty() {
                (0..*devices).map(|_| face(None)).collect()
            } else {
                security_keys
                    .iter()
                    .map(|security_key| face(security_key.as_ref()))
                    .collect()
            };
            let text = match key {
                Some(key) => format!("Touch the key with {}", key.label),
                None => "Touch the key to load from".to_owned(),
            };
            let screen = context.asking(
                several(faces, false),
                Slot::Touch {
                    warning: context.warning(),
                    text,
                },
            );
            match (key, request) {
                (_, Some(_)) => screen,
                // Before the request said what it is, or to load keys.
                (Some(_), None) => Screen {
                    headline: vec![Words::plain("Choose the security key")],
                    ..screen
                },
                (None, None) => Screen {
                    line: Some(Line::Plain(Plain::said("into skagent"))),
                    ..screen
                },
            }
        }
        State::Loaded {
            security_key,
            keys,
            age_identities,
            derived_keys,
        } => {
            let context = Context::new(None, None, security_key.as_ref());
            let resident = u64::try_from(keys.len()).unwrap_or(u64::MAX);
            let ssh = resident.saturating_add(u64::from(*derived_keys));
            let headline = if ssh == 0 && *age_identities > 0 {
                vec![
                    Words::plain("Found "),
                    Words::target(
                        counted(*age_identities, "age identity", "age identities"),
                        Breaks::Spaces,
                    ),
                ]
            } else {
                context.doing.done(ssh)
            };
            let from = if ssh > 0 && (*age_identities > 0 || *derived_keys > 0) {
                let mut summary = vec![
                    format!("{resident} resident"),
                    format!("{derived_keys} derived"),
                ];
                if *age_identities > 0 {
                    summary.push(counted(*age_identities, "age identity", "age identities"));
                }
                Some(Line::Plain(Plain::muted(vec![Words::plain(
                    summary.join(" · "),
                )])))
            } else {
                security_key.as_ref().map(|security_key| {
                    Line::Plain(Plain::muted(vec![
                        Words::plain("from "),
                        Words::new(in_text(security_key), Look::Plain, Breaks::Never),
                    ]))
                })
            };
            Screen {
                loaded: (!keys.is_empty()).then(|| Loaded {
                    glyphs: keys.iter().take(MAX_LOADED).map(glyph).collect(),
                    more: keys.len().saturating_sub(MAX_LOADED),
                }),
                ..context.ending(headline, from, Badge::Done, SIGNED_FOR)
            }
        }
        State::WrongKey {
            key,
            security_key,
            other,
            request,
            wait,
        } => {
            let context = Context::new(request.as_ref(), Some(key), security_key.as_ref());
            let text = match security_key {
                Some(security_key) => format!("Plug in {}", in_text(security_key)),
                None => your_key(key),
            };
            let message = match other {
                Some(other) => {
                    let emoji = other
                        .emoji
                        .as_ref()
                        .map_or_default(|emoji| format!("{emoji} "));
                    format!("{emoji}{} doesn’t have {}", short_text(other), key.label)
                }
                None => format!("This security key doesn’t have {}", key.label),
            };
            Screen {
                // Nothing about the request is in doubt: no amber.
                message: Some(Message::neutral(message)),
                ..context.asking(
                    one(security_key.as_ref(), Frame::Dashed, None),
                    Slot::Plug {
                        text,
                        fuse: Fuse::of(wait.as_ref()),
                        unplug: false,
                    },
                )
            }
        }
        State::AnyKey {
            keys,
            security_keys,
            holders,
            request,
            wait,
        } => any_key(
            keys,
            security_keys,
            holders,
            request.as_ref(),
            Fuse::of(wait.as_ref()),
        ),
        State::NoKey {
            key,
            security_key,
            request,
            wait,
        } => {
            let context = Context::new(request.as_ref(), key.as_ref(), security_key.as_ref());
            let text = match (security_key, key) {
                (Some(security_key), _) => format!("Plug in {}", in_text(security_key)),
                (None, Some(key)) => your_key(key),
                (None, None) => "Plug in a security key".to_owned(),
            };
            let screen = context.asking(
                one(security_key.as_ref(), Frame::Dashed, None),
                Slot::Plug {
                    text,
                    fuse: Fuse::of(wait.as_ref()),
                    unplug: false,
                },
            );
            if request.is_none() && key.is_none() {
                // Loading keys, from whichever comes.
                Screen {
                    headline: vec![Words::plain("Load keys")],
                    line: Some(Line::Plain(Plain::said("into skagent"))),
                    ..screen
                }
            } else {
                screen
            }
        }
        State::Replug {
            key,
            security_key,
            tries_left,
            request,
            step,
            wait,
        } => {
            let context = Context::new(request.as_ref(), key.as_ref(), security_key.as_ref());
            let message = match tries_left {
                Some(tries) => format!(
                    "3 wrong PINs in a row, {}",
                    counted(*tries, "try left", "tries left")
                ),
                None => "3 wrong PINs in a row".to_owned(),
            };
            let named = context.named();
            // One step at a time in the slot, one fuse across both; the
            // picture is the key there, then gone. Nobody waiting: one
            // step, as before.
            let (frame, text, unplug) = match (wait, step) {
                (None, _) => (Frame::Tile, format!("Reinsert {named}"), false),
                (Some(_), ReplugStep::Unplug) => (Frame::Tile, format!("Unplug {named}"), true),
                (Some(_), ReplugStep::PlugIn) => {
                    (Frame::Dashed, format!("Plug {named} back in"), false)
                }
            };
            Screen {
                message: Some(Message::warning(message)),
                ..context.asking(
                    one(security_key.as_ref(), frame, Some(Badge::Replug)),
                    Slot::Plug {
                        text,
                        fuse: Fuse::of(wait.as_ref()),
                        unplug,
                    },
                )
            }
        }
        State::Locked {
            key,
            security_key,
            request,
        } => {
            let context = Context::new(request.as_ref(), key.as_ref(), security_key.as_ref());
            let named = context.named();
            let mut note = Note {
                icon: NoteIcon::Shield,
                warning: true,
                title: vec![Words::target(
                    "A reset is the only way out, and it erases every key on it.",
                    Breaks::Spaces,
                )],
                ..Note::info(
                    "",
                    vec![vec![Span::text(format!(
                        "Every SSH key and age identity that comes from {named} stops working \
                         with it."
                    ))]],
                )
            };
            // Other makes have tools of their own.
            if security_key.as_ref().is_some_and(is_yubikey) {
                note.copy = Some(YKMAN_RESET.to_owned());
                note.foot = vec!["Only for a YubiKey; other makes have their own tool.".to_owned()];
            } else {
                note.lines.push(vec![Span::text(format!(
                    "Reset it with the tool for {named}."
                ))]);
            }
            Screen {
                line: Some(Line::Plain(Plain::error("Too many wrong PINs in a row"))),
                note: Some(note),
                ..dead_end(
                    &context,
                    vec![
                        Words::plain("The PIN of "),
                        Words::target(named.clone(), Breaks::Never),
                        Words::plain(" is locked"),
                    ],
                    "",
                    Badge::Lock,
                )
            }
        }
        State::NewPin {
            key,
            security_key,
            request,
        } => {
            let context = Context::new(request.as_ref(), key.as_ref(), security_key.as_ref());
            let named = context.named();
            // Other makes have tools of their own.
            let note = if security_key.as_ref().is_some_and(is_yubikey) {
                Note {
                    copy: Some(YKMAN_CHANGE_PIN.to_owned()),
                    ..Note::info("Set it in a terminal, then try again.", Vec::new())
                }
            } else {
                Note::info(
                    format!("Set it with the tool for {named}, then try again."),
                    vec![vec![Span::text("skagent can’t set a PIN for you.")]],
                )
            };
            Screen {
                note: Some(note),
                ..dead_end(
                    &context,
                    vec![
                        Words::plain("Set a new PIN on "),
                        Words::target(named.clone(), Breaks::Never),
                        Words::plain(" first"),
                    ],
                    "It still has the temporary PIN",
                    Badge::Pencil,
                )
            }
        }
        State::Timeout {
            key,
            security_key,
            request,
        } => {
            let context = Context::new(request.as_ref(), key.as_ref(), security_key.as_ref());
            Screen {
                message: Some(Message::warning("Not touched in time. Your PIN is kept.")),
                ..context.asking(
                    one(security_key.as_ref(), Frame::Tile, Some(Badge::Clock)),
                    Slot::TryAgain,
                )
            }
        }
        State::Failed {
            key,
            security_key,
            reason,
            request,
            named,
            used_up,
        } => failed(
            key.as_ref(),
            security_key.as_ref(),
            *reason,
            named.as_ref(),
            used_up.as_ref(),
            request.as_ref(),
        ),
    }
}

/// The PIN, for a request or to load keys. After a reinsertion no PIN was
/// wrong: the tries left are the message, in amber, on a field as before.
fn pin(context: &Context<'_>, mistake: Option<Mistake>) -> Screen {
    let wrong = mistake.filter(|mistake| !mistake.replugged);
    let tone = match (wrong, context.warning()) {
        (Some(_), _) => Field::Error,
        (None, true) => Field::Warning,
        (None, false) => Field::Normal,
    };
    Screen {
        message: mistake.map(|mistake| {
            if mistake.replugged {
                Message::warning(counted(mistake.tries_left, "try left", "tries left"))
            } else {
                Message {
                    text: wrong_pin(mistake.tries_left),
                    tone: Tone::Error,
                }
            }
        }),
        ..context.asking(
            one(context.security_key, Frame::Tile, None),
            Slot::Pin {
                tone,
                placeholder: context.placeholder(),
            },
        )
    }
}

/// A screen where only a step the user takes elsewhere helps: no Details.
/// It stays until it is closed.
fn dead_end(context: &Context<'_>, headline: Vec<Words>, line: &str, badge: Badge) -> Screen {
    Screen {
        headline,
        line: Some(Line::Plain(Plain::said(line))),
        via: None,
        details: Vec::new(),
        card: Vec::new(),
        card_more: 0,
        identity: None,
        close: Close::Close,
        ..context.asking(
            one(context.security_key, Frame::Tile, Some(badge)),
            Slot::Close,
        )
    }
}

/// The slot's words for a key whose security key nobody knows.
fn your_key(key: &Key) -> String {
    format!("Plug in your {} key", key.label)
}

/// Security keys any of which will do, for the line above the slot: `Desk
/// 5C NFC or Keychain 5 Nano`, `A, B or Travel key`, `A, B or 2 others`.
/// YubiKeys nobody named share one "YubiKey": `YubiKey 12 345 678 or
/// 28 461 937`.
#[must_use]
pub fn either(security_keys: &[&SecurityKey]) -> String {
    let unnamed = security_keys
        .iter()
        .map(|security_key| match security_key {
            SecurityKey {
                own_name: false,
                serial: Some(serial),
                ..
            } => Some(grouped_digits(*serial)),
            _ => None,
        })
        .collect::<Option<Vec<String>>>();
    let (prefix, names) = match unnamed {
        Some(serials) if security_keys.len() > 1 => ("YubiKey\u{a0}", serials),
        _ => (
            "",
            security_keys
                .iter()
                .map(|security_key| short_text(security_key))
                .collect(),
        ),
    };
    let shown: Vec<String> = if names.len() > MAX_TILES {
        let others = names.len().saturating_sub(2);
        names
            .iter()
            .take(2)
            .cloned()
            .chain(std::iter::once(counted(
                u64::try_from(others).unwrap_or(u64::MAX),
                "other",
                "others",
            )))
            .collect()
    } else {
        names
    };
    let text = match shown.as_slice() {
        [] => String::new(),
        [only] => only.clone(),
        [first @ .., last] => format!("{} or {last}", first.join(", ")),
    };
    format!("{prefix}{text}")
}

/// Security keys any of which will do.
fn any_key(
    keys: &[Key],
    security_keys: &[SecurityKey],
    holders: &[Option<SecurityKey>],
    request: Option<&Request>,
    fuse: Option<Fuse>,
) -> Screen {
    // Each security key once, in the order asked for.
    let mut known: Vec<&SecurityKey> = Vec::new();
    let complete = holders.len() == keys.len() && holders.iter().all(Option::is_some);
    let listed: Vec<&SecurityKey> = if complete {
        holders.iter().flatten().collect()
    } else {
        security_keys.iter().collect()
    };
    for security_key in listed {
        let seen = known
            .iter()
            .any(|other| other.name == security_key.name && other.serial == security_key.serial);
        if !seen {
            known.push(security_key);
        }
    }
    let mut distinct: Vec<&Key> = Vec::new();
    for key in keys {
        if !distinct.iter().any(|other| other.label == key.label) {
            distinct.push(key);
        }
    }
    let key = (distinct.len() == 1).then(|| keys.first()).flatten();
    let context = Context::new(request, key, None);
    // Which would do goes above the slot, so the slot's words stay short
    // enough to sit beside the time.
    let (text, message) = match known.as_slice() {
        [] => ("Plug in a security key".to_owned(), None),
        [only] => (format!("Plug in {}", in_text(only)), None),
        all => (
            "Plug in one of these keys".to_owned(),
            Some(Message::neutral(either(all))),
        ),
    };
    let picture = if known.is_empty() {
        one(None, Frame::Dashed, None)
    } else {
        several(
            known
                .iter()
                .map(|security_key| face(Some(security_key)))
                .collect(),
            true,
        )
    };
    let mut screen = context.asking(
        picture,
        Slot::Plug {
            text,
            fuse,
            unplug: false,
        },
    );
    screen.message = message;
    // Several keys would do: all of them in the footer, `🐙🖊️ github-work,
    // github-sign`. Age identities have no labels of their own.
    if distinct.len() > 1 && !context.doing.age() {
        screen.identity = Some(Identity {
            glyphs: distinct.iter().map(|key| glyph(key)).collect(),
            label: distinct
                .iter()
                .map(|key| key.label.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            marks: Vec::new(),
        });
    }
    // Which key holds which identity.
    if complete && known.len() > 1 {
        for (key, holder) in keys.iter().zip(holders.iter().flatten()) {
            screen.details.push(Detail {
                label: "Holds",
                value: Value::Text(format!("{}: {}", in_text(holder), key.label)),
            });
        }
    }
    if request.is_none() {
        screen.headline = vec![Words::plain("Plug in a security key")];
    }
    screen
}

fn failed(
    key: Option<&Key>,
    security_key: Option<&SecurityKey>,
    reason: Failure,
    asked_for: Option<&SecurityKey>,
    used_up: Option<&UsedUp>,
    request: Option<&Request>,
) -> Screen {
    let context = Context::new(request, key, security_key);
    if let Some((headline, line, note)) = to_act_on(&context, reason, asked_for, used_up) {
        let screen = context.stays(headline, Plain::error(line), note);
        if reason == Failure::BootStateChanged {
            // The machine is the cause, not the security key.
            return Screen {
                picture: Picture::One(Tile {
                    face: Face::Machine,
                    frame: Frame::Tile,
                    badge: Some(Badge::Failed),
                }),
                ..screen
            };
        }
        return screen;
    }
    let named = security_key.map_or_else(|| "The security key".to_owned(), in_text);
    let label = key.map_or("the key", |key| key.label.as_str());
    let text = match reason {
        Failure::Unplugged => format!("{named} was unplugged too early"),
        Failure::Refused => format!("{named} refused"),
        Failure::NotOnKey if context.doing.age() => format!("{named} doesn’t have this identity"),
        Failure::NotOnKey if context.doing == Doing::Load => format!("{named} holds no SSH keys"),
        Failure::NotOnKey => format!("{named} doesn’t have {label}"),
        Failure::NoPin => format!("{named} has no PIN set"),
        Failure::NotForIdentity => "The file isn’t encrypted to this identity".to_owned(),
        Failure::AnotherIdentity => format!("{named} holds a different identity"),
        Failure::Unrecognized => "It isn’t the security key skagent paired".to_owned(),
        Failure::Duplicate => format!(
            "Two security keys claim to be {}",
            security_key.map_or_else(|| "this one".to_owned(), in_text)
        ),
        Failure::NotPluggedIn => match (security_key, key) {
            (Some(security_key), _) => format!("{} wasn’t plugged in", in_text(security_key)),
            (None, None) if request.is_some() => {
                "No security key was plugged in in time".to_owned()
            }
            (None, _) => "No security key was plugged in".to_owned(),
        },
        Failure::NotReplugged => format!("{named} wasn’t plugged back in"),
        // These stay with a card that says what to do (`to_act_on`); the
        // words are for an agent that sends them without what they need.
        Failure::NoCredential => format!("{named} holds no credential for SSH keys"),
        Failure::OtherSecurityKey => "Another security key was touched".to_owned(),
        Failure::AnswerChanged => format!("{named}’s answer was changed on its way"),
        Failure::TpmOtherKey => format!("This machine’s TPM gives another key than {label}"),
        Failure::BatchUsedUp => "The batch made what it was started for".to_owned(),
        Failure::TpmUnavailable => "This machine’s TPM can’t be opened".to_owned(),
        Failure::BootStateChanged => {
            format!("This machine’s Secure Boot state changed since {label} was made")
        }
        Failure::NoRoom => "The screen had no room to show what agreeing allows".to_owned(),
        Failure::Other => "Something went wrong. See skagent’s log.".to_owned(),
    };
    context.ending(
        context.doing.failed(),
        Some(Line::Plain(Plain::error(text))),
        Badge::Failed,
        FAILED_FOR,
    )
}

/// Name the boot policy, not a complete command that would also reset
/// the key's algorithm and touch policy to the defaults.
fn host_option(context: &Context<'_>) -> &'static str {
    let any_boot = context
        .key
        .and_then(|key| key.kind.as_ref())
        .is_some_and(|kind| kind.any_boot);
    if any_boot {
        "--host-any-boot"
    } else {
        "--host-secure-boot"
    }
}

/// A failure the user has to act on: its headline, the reason in red, and
/// the card that says what to do. `None` for one a retry fixes, which
/// closes by itself.
fn to_act_on(
    context: &Context<'_>,
    reason: Failure,
    asked_for: Option<&SecurityKey>,
    used_up: Option<&UsedUp>,
) -> Option<(Vec<Words>, String, Note)> {
    let the_key = context.the_key();
    let label = context.key.map_or("the key", |key| key.label.as_str());
    let acted_on = match reason {
        Failure::NoCredential => (
            context.doing.failed(),
            format!("{} holds no credential for SSH keys", capital(&the_key)),
            Note::info(
                "Nothing was put on the key.",
                vec![vec![
                    Span::text("To create the credential here, repeat the same command with "),
                    Span::code("--create-credential"),
                    Span::text(
                        " added. Or plug in the security key your other SSH keys come from.",
                    ),
                ]],
            ),
        ),
        Failure::OtherSecurityKey => {
            let named = asked_for.map_or_else(|| "the one named".to_owned(), in_text);
            (
                vec![
                    Words::plain("Couldn’t create "),
                    Words::target("the credential", Breaks::Spaces),
                ],
                format!("Another security key than {named} was touched"),
                Note::info(
                    "Nothing was asked of it.",
                    vec![vec![
                        Span::text(format!("Plug in {named} and run ")),
                        Span::code("skagent new"),
                        Span::text(" again."),
                    ]],
                ),
            )
        }
        Failure::AnswerChanged => (
            context.doing.failed(),
            format!("{}’s answer was changed on its way", capital(&the_key)),
            answer_changed(&the_key),
        ),
        Failure::TpmOtherKey => (
            context.doing.failed(),
            format!("This machine’s TPM gives another key than {label}"),
            Note::info(
                "The TPM was cleared, or the key was made on another machine.",
                vec![vec![
                    Span::text("Use "),
                    Span::code("skagent ssh new"),
                    Span::text(" with "),
                    Span::code(host_option(context)),
                    Span::text(format!(
                        " and the same type and policy. Replace {label} on your servers."
                    )),
                ]],
            ),
        ),
        Failure::BatchUsedUp => {
            let (line, note) = batch_used_up(used_up?);
            (context.doing.failed(), line, note)
        }
        Failure::TpmUnavailable => (
            context.doing.failed(),
            "This machine’s TPM can’t be opened".to_owned(),
            Note::info(
                format!("{label} works on this machine only, with its TPM."),
                vec![vec![Span::text(format!(
                    "Nothing was asked of {the_key}. The agent’s log says why the TPM couldn’t be \
                     opened."
                ))]],
            ),
        ),
        Failure::BootStateChanged => (
            context.doing.failed(),
            format!("This machine’s Secure Boot state changed since {label} was made"),
            boot_state_changed(label),
        ),
        Failure::Unplugged
        | Failure::Refused
        | Failure::NotOnKey
        | Failure::NoPin
        | Failure::NotPluggedIn
        | Failure::NotReplugged
        | Failure::Duplicate
        | Failure::Unrecognized
        | Failure::NotForIdentity
        | Failure::AnotherIdentity
        | Failure::NoRoom
        | Failure::Other => return None,
    };
    Some(acted_on)
}

/// The card for a key of `label` whose machine boots in another Secure
/// Boot state than it was made in: amber, as a boot nobody chose would
/// leave it. What the user can undo, what they can't, and what nobody
/// chose.
fn boot_state_changed(label: &str) -> Note {
    let cause = |question: &str, then: Vec<Span>| NoteRow {
        icon: RowIcon::Info,
        spans: std::iter::once(Span::strong(question))
            .chain(then)
            .collect(),
        warning: false,
    };
    Note {
        icon: NoteIcon::Shield,
        warning: true,
        title: vec![Words::target(
            format!("{label} works only in the Secure Boot state it was made in."),
            Breaks::Spaces,
        )],
        rows: vec![
            cause(
                "Turned Secure Boot off, or booted from something else?",
                vec![Span::text(
                    " Boot as before, with a dock in or out as then. The measurements must match.",
                )],
            ),
            cause(
                "A Secure Boot update?",
                vec![
                    Span::text(" Keep the update. Use another login to replace the key. Run "),
                    Span::code("skagent ssh new"),
                    Span::text(" with "),
                    Span::code("--host-secure-boot"),
                    Span::text(" and the same type and policy."),
                ],
            ),
        ],
        foot: vec![
            "Neither? Someone may have booted this machine another way. Look twice.".to_owned(),
        ],
        ..Note::info("", Vec::new())
    }
}

/// The card for an answer changed on its way from `the_key`: look twice.
fn answer_changed(the_key: &str) -> Note {
    Note {
        icon: NoteIcon::Shield,
        warning: true,
        title: vec![Words::target(
            "Look at what sits between the key and this machine",
            Breaks::Spaces,
        )],
        foot: vec![format!(
            "Unplug {the_key} and check the hub, adapter or cable in between."
        )],
        ..Note::info(
            "",
            vec![vec![Span::text(
                "The signature over the key’s answer doesn’t verify: a relay, or a fault. \
                 Nothing of it was used or kept.",
            )]],
        )
    }
}

/// The reason a batch's number was reached, and the card with the command
/// that starts another.
fn batch_used_up(used_up: &UsedUp) -> (String, Note) {
    let made = match (used_up.of, used_up.count) {
        (Counted::Signatures, 1) => "made the signature".to_owned(),
        (Counted::Signatures, count) => format!("made the {count} signatures"),
        (Counted::Files, 1) => "decrypted the file".to_owned(),
        (Counted::Files, count) => format!("decrypted the {count} files"),
    };
    let words: Vec<String> = ["skagent", "batch", "--"]
        .into_iter()
        .map(str::to_owned)
        .chain(used_up.command.words.iter().map(|word| shell_word(word)))
        .collect();
    (
        format!("The batch {made} it was started for"),
        Note::info(
            "Start another batch to go on.",
            vec![vec![Span::code(words.join(" "))]],
        ),
    )
}

/// `text` with its first letter in upper case, to start a sentence.
fn capital(text: &str) -> String {
    let mut characters = text.chars();
    characters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(characters).collect()
    })
}
