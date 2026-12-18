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
//! fingerprint, goes on a card under it.

use std::time::Duration;

use skagent_popup::{
    Caller, CommandLine, Failure, Forwarded, Host, Key, Mistake, Request, Requester, SecurityKey,
    State, Wait,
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
        if SUBCOMMANDS.contains(&program.as_str())
            && let Some(first) = rest.first()
            && !first.starts_with('-')
            && !first.is_empty()
        {
            pill.push(first.clone());
            arguments.remove(0);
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
}

impl Plain {
    fn muted(words: Vec<Words>) -> Self {
        Self {
            words,
            tone: Tone::Muted,
        }
    }

    fn said(text: impl Into<String>) -> Self {
        Self::muted(vec![Words::plain(no_widow(&text.into()))])
    }

    fn error(text: impl Into<String>) -> Self {
        Self {
            words: vec![Words::plain(no_widow(&text.into()))],
            tone: Tone::Error,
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
    /// Up to [`MAX_LOADED`].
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
    /// Plug a security key in, or plug it in again.
    Plug {
        /// `Plug in Desk 5C NFC`.
        text: String,
        /// The wait's countdown on the slot's outline. None for a re-plug,
        /// and from an agent that doesn't say: a still dashed outline.
        fuse: Option<Fuse>,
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
    /// A command to copy.
    Copy(&'static str),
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
                Self::Plug { text, fuse },
                Self::Plug {
                    text: other_text,
                    fuse: other_fuse,
                },
            ) => {
                text == other_text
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
        /// Up to [`MAX_TILES`].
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
    Batch {
        seconds: u64,
        files: Option<u64>,
    },
    Create,
    CreateSshKey,
    RecoverSshKey,
    Unlock,
    Load,
}

impl<'state> Doing<'state> {
    fn of(request: Option<&'state Request>) -> Self {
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
            Some(Request::Batch { seconds, files, .. }) => Self::Batch {
                seconds: *seconds,
                files: *files,
            },
            Some(Request::Create { .. }) => Self::Create,
            Some(Request::CreateSshKey { .. }) => Self::CreateSshKey,
            Some(Request::RecoverSshKey { .. }) => Self::RecoverSshKey,
            Some(Request::Unlock { .. }) => Self::Unlock,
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
            Self::Batch { seconds, files } => batch_words("Decrypt", *seconds, *files),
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
            Self::Unlock => vec![
                Words::plain("Unlock "),
                Words::target("an SSH key", Breaks::Spaces),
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
            Self::Batch { seconds, files } => batch_words("Unlocked", *seconds, *files),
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
            Self::Unlock => vec![
                Words::plain("Unlocked "),
                Words::target("an SSH key", Breaks::Spaces),
            ],
            Self::Load => vec![
                Words::plain("Loaded "),
                Words::target(counted(loaded, "key", "keys"), Breaks::Spaces),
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
            Self::Batch { .. } => vec![Words::plain("Couldn’t start decrypting")],
            Self::Create => vec![Words::plain("Couldn’t create the identity")],
            Self::CreateSshKey => vec![Words::plain("Couldn’t create the key")],
            Self::RecoverSshKey => vec![Words::plain("Couldn’t recover the key")],
            Self::Unlock => vec![Words::plain("Couldn’t unlock the key")],
            Self::Load => vec![Words::plain("Couldn’t load keys")],
        }
    }

    /// Whether it is about an age identity, which is named after its
    /// security key and has no label of its own: no identity in the footer.
    const fn age(&self) -> bool {
        matches!(
            self,
            Self::Decrypt { .. } | Self::DecryptFor { .. } | Self::Batch { .. } | Self::Create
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

/// "Decrypt **up to 30 files** for 10 min", "Decrypt files for **10 min**".
fn batch_words(verb: &str, seconds: u64, files: Option<u64>) -> Vec<Words> {
    // "10 min" on one line.
    let lasting = about(seconds).replace(' ', "\u{a0}");
    match files {
        Some(1) => vec![
            Words::plain(format!("{verb} ")),
            Words::target("1 file", Breaks::Spaces),
            Words::plain(format!(" for {lasting}")),
        ],
        Some(files) => vec![
            Words::plain(format!("{verb} ")),
            Words::target(format!("up to {files} files"), Breaks::Spaces),
            Words::plain(format!(" for {lasting}")),
        ],
        None => vec![
            Words::plain(format!("{verb} files for ")),
            Words::target(lasting, Breaks::Spaces),
        ],
    }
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

/// Several security keys: up to [`MAX_TILES`], else two and `+N`.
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
}

impl<'state> Context<'state> {
    fn new(
        request: Option<&'state Request>,
        key: Option<&'state Key>,
        security_key: Option<&'state SecurityKey>,
    ) -> Self {
        Self {
            doing: Doing::of(request),
            request,
            key,
            security_key,
        }
    }

    fn warning(&self) -> bool {
        deserves_second_look(self.request)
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
            Request::Batch {
                command, directory, ..
            } => {
                let words: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
                Command::of(directory.as_deref(), &[], &words).map(Line::Command)
            }
            Request::Create { .. } => Command::of(
                None,
                &[],
                &["skagent".to_owned(), "age".to_owned(), "new".to_owned()],
            )
            .map(Line::Command),
            Request::CreateSshKey { .. } => Command::of(
                None,
                &[],
                &["skagent".to_owned(), "ssh".to_owned(), "new".to_owned()],
            )
            .map(Line::Command),
            Request::RecoverSshKey { .. } => Command::of(
                None,
                &[],
                &["skagent".to_owned(), "ssh".to_owned(), "recover".to_owned()],
            )
            .map(Line::Command),
            Request::Unlock { .. } => Command::of(
                None,
                &[],
                &["skagent".to_owned(), "ssh".to_owned(), "unlock".to_owned()],
            )
            .map(Line::Command),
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

    /// The SSH key, for the footer: an age identity has no name of its own,
    /// and a key being created none yet.
    fn identity(&self) -> Option<Identity> {
        if self.doing.age() || matches!(self.doing, Doing::CreateSshKey | Doing::RecoverSshKey) {
            return None;
        }
        self.key.map(identity)
    }

    /// The host key fingerprints of hosts nobody named: the host's, then
    /// the jump hosts' in the order the agent was forwarded.
    fn fingerprints(&self) -> Vec<Fingerprint> {
        let Some((host, through)) = hops(self.request) else {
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
            request_details(request, &mut row);
        }
        if let Some(key) = self.key {
            if self.doing.age() {
                if !key.fingerprint.is_empty() {
                    row("Identity", Value::Text(key.fingerprint.clone()));
                }
            } else {
                row("Identity", Value::Glyphed(glyph(key), key.label.clone()));
            }
        }
        if let Some(security_key) = self.security_key {
            row("Security key", security_key_value(security_key));
        }
        rows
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
            close: Close::Close,
            announcement: String::new(),
            lingers: Some(lasts),
        }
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
    row: &mut impl FnMut(&'static str, Value),
) {
    let mut on_card = 0;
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

/// The rows of Details about `request`.
fn request_details(request: &Request, row: &mut impl FnMut(&'static str, Value)) {
    match request {
        Request::Login {
            user,
            host,
            via,
            further,
            by,
        } => {
            host_details(host, Some(user), via.as_ref(), further, row);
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
                host_details(host, None, via.as_ref(), further, row);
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
                host_details(host, None, via.as_ref(), further, row);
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
            host_details(host, None, via.as_ref(), further, row);
        }
        Request::Batch {
            command,
            seconds,
            files,
            directory,
        } => {
            let words: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
            if let Some(command) = Command::of(None, &[], &words) {
                row("Command", Value::Command(command));
            }
            if let Some(directory) = directory {
                row("Directory", Value::Text(directory.clone()));
            }
            row("Lasts", Value::Text(format!("up to {}", about(*seconds))));
            row(
                "Files",
                Value::Text(files.map_or_else(
                    || "as many as it asks for".to_owned(),
                    |files| format!("up to {files}"),
                )),
            );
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
    /// The screen for `state`.
    #[must_use]
    pub fn of(state: &State) -> Self {
        let mut screen = compose(state);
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
            } => said.push(format!("{text}, {} left", crate::fuse::spoken(fuse.left))),
            Slot::Touch { text, .. } | Slot::Plug { text, .. } | Slot::Looking { text } => {
                said.push(text.clone());
            }
            Slot::TryAgain => said.push("Try again with Enter".to_owned()),
            Slot::Copy(command) => said.push((*command).to_owned()),
            Slot::None | Slot::Close => {}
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
fn compose(state: &State) -> Screen {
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
            ..
        } => {
            let context = Context::new(Some(request), Some(key), security_key.as_ref());
            pin(&context, *mistake)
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
            ..
        } => {
            let context = Context::new(Some(request), Some(key), security_key.as_ref());
            let warning = context.warning();
            let text = if *again {
                format!("Touch {} once more", context.named())
            } else {
                format!("Touch {}", context.named())
            };
            context.asking(
                one(
                    security_key.as_ref(),
                    Frame::Ring {
                        ring: if warning { Ring::Warning } else { Ring::Touch },
                        duration: Duration::from_millis(*timeout_ms),
                    },
                    again.then_some(Badge::Again),
                ),
                Slot::Touch { warning, text },
            )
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
            Screen {
                headline,
                line: Some(Line::Plain(Plain::said(
                    "skagent will recognize it from now on",
                ))),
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
            ..
        } => {
            let context = Context::new(Some(request), Some(key), security_key.as_ref());
            context.ending(
                context.doing.done(0),
                context.line(),
                Badge::Done,
                SIGNED_FOR,
            )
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
        State::Loaded { security_key, keys } => {
            let context = Context::new(None, None, security_key.as_ref());
            let from = security_key.as_ref().map(|security_key| {
                Line::Plain(Plain::muted(vec![
                    Words::plain("from "),
                    Words::new(in_text(security_key), Look::Plain, Breaks::Never),
                ]))
            });
            Screen {
                loaded: Some(Loaded {
                    glyphs: keys.iter().take(MAX_LOADED).map(glyph).collect(),
                    more: keys.len().saturating_sub(MAX_LOADED),
                }),
                ..context.ending(
                    context
                        .doing
                        .done(u64::try_from(keys.len()).unwrap_or(u64::MAX)),
                    from,
                    Badge::Done,
                    SIGNED_FOR,
                )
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
            (keys, security_keys, holders),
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
        } => {
            let context = Context::new(request.as_ref(), key.as_ref(), security_key.as_ref());
            let message = match tries_left {
                Some(tries) => format!(
                    "3 wrong PINs in a row, {}",
                    counted(*tries, "try left", "tries left")
                ),
                None => "3 wrong PINs in a row".to_owned(),
            };
            Screen {
                message: Some(Message::warning(message)),
                ..context.asking(
                    one(security_key.as_ref(), Frame::Tile, Some(Badge::Replug)),
                    Slot::Plug {
                        text: format!("Reinsert {}", context.named()),
                        fuse: None,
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
            dead_end(
                &context,
                vec![
                    Words::plain("The PIN of "),
                    Words::target(context.named(), Breaks::Never),
                    Words::plain(" is locked"),
                ],
                "Only a reset helps, and it erases every key on it",
                Badge::Lock,
                Slot::Close,
            )
        }
        State::NewPin {
            key,
            security_key,
            request,
        } => {
            let context = Context::new(request.as_ref(), key.as_ref(), security_key.as_ref());
            // Other makes have tools of their own.
            let slot = if security_key.as_ref().is_some_and(is_yubikey) {
                Slot::Copy(YKMAN_CHANGE_PIN)
            } else {
                Slot::Close
            };
            dead_end(
                &context,
                vec![
                    Words::plain("Set a new PIN on "),
                    Words::target(context.named(), Breaks::Never),
                    Words::plain(" first"),
                ],
                "It still has the temporary PIN",
                Badge::Pencil,
                slot,
            )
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
            ..
        } => failed(
            key.as_ref(),
            security_key.as_ref(),
            *reason,
            request.as_ref(),
        ),
    }
}

/// The PIN, for a request or to load keys.
fn pin(context: &Context<'_>, mistake: Option<Mistake>) -> Screen {
    let tone = match (mistake, context.warning()) {
        (Some(_), _) => Field::Error,
        (None, true) => Field::Warning,
        (None, false) => Field::Normal,
    };
    Screen {
        message: mistake.map(|mistake| Message {
            text: wrong_pin(mistake.tries_left),
            tone: Tone::Error,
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
fn dead_end(
    context: &Context<'_>,
    headline: Vec<Words>,
    line: &str,
    badge: Badge,
    slot: Slot,
) -> Screen {
    Screen {
        headline,
        line: Some(Line::Plain(Plain::said(line))),
        via: None,
        details: Vec::new(),
        card: Vec::new(),
        card_more: 0,
        identity: None,
        close: Close::Close,
        ..context.asking(one(context.security_key, Frame::Tile, Some(badge)), slot)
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
    (keys, security_keys, holders): (&[Key], &[SecurityKey], &[Option<SecurityKey>]),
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
    let mut screen = context.asking(picture, Slot::Plug { text, fuse });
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
    request: Option<&Request>,
) -> Screen {
    let context = Context::new(request, key, security_key);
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
        Failure::NoCredential => format!("{named} holds no credential for SSH keys"),
        Failure::OtherSecurityKey => "Another security key was touched".to_owned(),
        Failure::AnswerChanged => format!("{named}’s answer was changed on its way"),
        Failure::TpmOtherKey => format!("This machine’s TPM gives another key than {label}"),
        Failure::BatchUsedUp => "The batch made what it was started for".to_owned(),
        Failure::TpmUnavailable => "This machine’s TPM can’t be opened".to_owned(),
        Failure::Other => "Something went wrong. See skagent’s log.".to_owned(),
    };
    context.ending(
        context.doing.failed(),
        Some(Line::Plain(Plain::error(text))),
        Badge::Failed,
        FAILED_FOR,
    )
}
