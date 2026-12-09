//! What one screen of the popup shows, derived from the agent's state: the
//! content of design v6 (`docs/pinentry.md`), free of any GUI code so it can
//! be tested. How much of it fits is decided later ([`crate::fit`]): every
//! value here is whole, and says how it may be cut.
//!
//! A screen is the security key's picture, a title that says what to do and
//! what for, a column of facts (what is allowed, tinted; the hops and the SSH
//! key, neutral; what processes say about themselves, dashed), a status line
//! when something needs saying, and at most one element at the bottom.

use std::time::Duration;

use skagent_popup::{Caller, Failure, Host, Key, Mistake, Request, Requester, SecurityKey, State};

/// PIN tries a YubiKey starts with: the dots of the re-plug screen.
pub const TOTAL_TRIES: u32 = 8;

/// Final screens stay this long before the next request or the end.
const SIGNED_FOR: Duration = Duration::from_millis(900);
/// As long as the agent gives a popup at all once it closed its input.
const FAILED_FOR: Duration = skagent_popup::LONGEST_LINGER;

/// Loaded keys shown as tiles; more become `+N`.
const MAX_TILES: usize = 5;

/// Security keys a row shows as tiles; with more, two and a `+N` tile.
const ROW_TILES: usize = 3;

/// Base64 characters of a host key fingerprint shown before the `…`.
const FINGERPRINT_CHARS: usize = 8;

/// After a host key nobody named: kept together, and on the next line
/// with its `·` if it doesn't fit.
const UNKNOWN_HOST: &str = " ·\u{a0}unknown\u{a0}host";

/// The command for a YubiKey that wants its PIN changed.
const YKMAN_CHANGE_PIN: &str = "ykman fido access change-pin";

/// One screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screen {
    /// The security key, or several.
    pub picture: Picture,
    /// What to do, and what for.
    pub title: String,
    /// What is allowed, top to bottom.
    pub facts: Vec<Fact>,
    /// What went wrong or needs saying, under the facts.
    pub status: Option<Status>,
    /// The element at the bottom.
    pub body: Body,
    /// The ✕ button.
    pub close: Close,
    /// For screen readers when the screen appears: every value uncut.
    pub announcement: String,
    /// For final screens: how long they stay at least.
    pub lingers: Option<Duration>,
}

/// The picture at the top.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Picture {
    /// One security key, or none known yet.
    One(Tile),
    /// Several, any of which will do, or which blink to be touched.
    Row {
        /// Up to [`ROW_TILES`].
        tiles: Vec<Tile>,
        /// Those beyond two when there are more than [`ROW_TILES`].
        more: Option<More>,
        /// What the row asks for.
        mode: RowMode,
    },
    /// The wrong security key is plugged in: it, an arrow, the one wanted.
    Swap {
        /// The one plugged in, faded.
        from: Tile,
        /// The one wanted, dashed.
        to: Tile,
    },
}

/// The `+N` tile of a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct More {
    /// The faces of the next two.
    pub faces: Vec<Face>,
    /// How many aren't shown as tiles.
    pub count: usize,
}

/// What a row of security keys asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowMode {
    /// Plug in any of them: dashed, breathing.
    Plug,
    /// Touch the one to use: each with a blinking ring.
    Select,
}

/// A security key's picture and its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tile {
    /// Its emoji, or the drawing of a security key.
    pub face: Face,
    /// How it is framed.
    pub frame: Frame,
    /// The status badge.
    pub badge: Option<Badge>,
    /// Its name, or what it is (`YubiKey 5C NFC`). Never dropped.
    pub name: Option<String>,
    /// A YubiKey's serial in groups of three digits, on a line of its own
    /// in tabular figures, never wrapped: for one without a name of its own.
    pub serial: Option<String>,
    /// The SSH keys it holds, under it: when several security keys hold
    /// different keys (`any-key`).
    pub keys: Vec<(Glyph, String)>,
}

/// A tile's face.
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

/// How a tile is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    /// A filled rounded square.
    Solid,
    /// A dashed outline without fill that breathes: plug it in.
    Missing,
    /// Being looked for: a segment of the accent runs along its outline.
    /// Dashed and unfilled while no security key is known yet.
    Looking {
        /// Whether skagent knows which security key it is.
        known: bool,
    },
    /// A circle in a countdown ring, with pulses: touch it.
    Ring {
        /// How long the ring drains.
        duration: Duration,
    },
    /// A blinking accent ring around the square: touch the one to use.
    Blink,
    /// Faded: the wrong one.
    Faded,
}

/// The SSH key's emoji, or the initial of its label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Glyph {
    /// A configured emoji.
    Emoji(String),
    /// The first letter of the label, upper case.
    Initial(String),
}

/// A status badge on a tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Badge {
    /// A plug on accent: plug one in.
    Plug,
    /// ↻ on warning, bobbing: re-plug.
    Replug,
    /// A clock on warning: timed out.
    Clock,
    /// A pencil on warning: change the PIN.
    Pencil,
    /// A lock on error: locked.
    Lock,
    /// ! on error: failed.
    Failed,
    /// ✓ on success, popping in: done.
    Done,
    /// "2×": the second touch.
    Again,
}

/// One fact of the column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    /// How it is drawn.
    pub kind: FactKind,
    /// Its icon.
    pub icon: Icon,
    /// Its text, in parts that look and give way differently.
    pub parts: Vec<Part>,
}

impl Fact {
    fn new(kind: FactKind, icon: Icon, parts: Vec<Part>) -> Self {
        Self { kind, icon, parts }
    }

    /// The whole text.
    #[must_use]
    pub fn text(&self) -> String {
        self.parts.iter().map(|part| part.text.as_str()).collect()
    }
}

/// How a fact is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactKind {
    /// What is allowed, verified: tinted with the accent, larger.
    Target,
    /// What is allowed, but its host isn't known or verified: tinted with
    /// the warning.
    Warning,
    /// A hop, the SSH key, a batch's limits.
    Neutral,
    /// What a process says about itself: dashed, one line.
    Claim,
    /// The file a decryption opens, as a process says it: dashed, two
    /// lines.
    File,
}

impl FactKind {
    /// How many lines it takes at most before it is cut.
    #[must_use]
    pub const fn max_lines(self) -> usize {
        match self {
            Self::Claim => 1,
            Self::Target | Self::Warning | Self::Neutral | Self::File => 2,
        }
    }
}

/// A fact's icon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Icon {
    /// A host.
    Globe,
    /// A host that isn't known or verified, an unknown request.
    Alert,
    /// The host a request goes through.
    Route,
    /// The SSH key: its emoji, or 🔑.
    Key(Option<String>),
    /// A git signature.
    Git,
    /// Another signature.
    Pen,
    /// A file.
    File,
    /// A command.
    Terminal,
    /// How long, how many.
    Clock,
    /// A program.
    Window,
    /// The security key's own: its keys, a new identity, its pairing.
    Card,
}

/// A piece of a fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// The text.
    pub text: String,
    /// How it looks.
    pub look: Look,
    /// How it gives way when it doesn't fit.
    pub cut: Cut,
}

impl Part {
    fn new(text: impl Into<String>, look: Look, cut: Cut) -> Self {
        Self {
            text: text.into(),
            look,
            cut,
        }
    }

    /// Fixed words, muted.
    fn soft(text: impl Into<String>) -> Self {
        Self::new(text, Look::Soft, Cut::Keep)
    }
}

/// How a part looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// The fact's own weight and colour.
    Plain,
    /// Muted, regular: fixed words.
    Soft,
    /// Semibold: the value that matters.
    Strong,
    /// Monospaced: fingerprints and commands.
    Mono,
}

/// How a part gives way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// Never: users, fixed words, fingerprints (already short).
    Keep,
    /// Dropped whole, the lowest first: "or 2 others", "started by …".
    Drop(u8),
    /// A host name, by whole labels: its last two stay.
    Host,
    /// A path: its last part stays.
    Path,
    /// A command: its start stays.
    Command,
    /// The user's own words: cut at the end.
    Own,
    /// A program's name: cut at the end, last of all.
    Program,
}

/// The status line, under the facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// What it says.
    pub text: String,
    /// Its colour.
    pub tone: Tone,
    /// What goes with it.
    pub extra: Extra,
}

/// How the status line is coloured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// `error`.
    Error,
    /// `warning-text`.
    Warning,
}

/// What goes with the status line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extra {
    /// Nothing.
    None,
    /// Tries left out of [`TOTAL_TRIES`], as dots and a caption.
    Tries(u32),
    /// A line that drains until the screen closes.
    Closing(Duration),
}

/// The element at the bottom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Nothing.
    Empty,
    /// The PIN field with its submit button.
    Pin {
        /// After a wrong PIN: the error ring, and a shake.
        error: bool,
        /// The submit button's accessible name.
        submit: &'static str,
    },
    /// The Try again button.
    TryAgain,
    /// A command to copy.
    Command(&'static str),
    /// The loaded keys, and how many more there are.
    Tiles {
        /// Up to five glyphs.
        glyphs: Vec<Glyph>,
        /// Keys beyond those.
        more: usize,
    },
}

/// The ✕ button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Close {
    /// No button.
    None,
    /// Cancels the request.
    Cancel,
    /// Closes a final screen.
    Close,
}

impl Close {
    /// The accessible name.
    #[must_use]
    pub fn label(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Cancel => Some("Cancel"),
            Self::Close => Some("Close"),
        }
    }
}

/// What a request does, for the words of its screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Doing {
    LogIn,
    Sign,
    Decrypt,
    Batch,
    Create,
    Load,
}

impl Doing {
    fn of(request: Option<&Request>) -> Self {
        match request {
            Some(Request::Login { .. }) => Self::LogIn,
            Some(Request::Sign { .. } | Request::Unknown) => Self::Sign,
            Some(Request::Decrypt { .. }) => Self::Decrypt,
            Some(Request::Batch { .. }) => Self::Batch,
            Some(Request::Create) => Self::Create,
            None => Self::Load,
        }
    }

    /// What it is, as `finding` says it.
    const fn name(self) -> &'static str {
        match self {
            Self::LogIn => "Log in",
            Self::Sign => "Sign",
            Self::Decrypt => "Decrypt",
            Self::Batch => "Decrypt files",
            Self::Create => "Create an identity",
            Self::Load => "Load keys",
        }
    }

    /// What for, after a verb: "to log in".
    const fn purpose(self) -> &'static str {
        match self {
            Self::LogIn => "to log in",
            Self::Sign => "to sign",
            Self::Decrypt => "to decrypt",
            Self::Batch => "to decrypt files",
            Self::Create => "to create an identity",
            Self::Load => "to load keys",
        }
    }

    fn touch(self, again: bool) -> String {
        match (self, again) {
            (Self::Batch, false) => "Touch once to decrypt files".to_owned(),
            (Self::Batch, true) => "Touch once more to start".to_owned(),
            (Self::Create, true) => "Touch once more to read it".to_owned(),
            (_, false) => format!("Touch {}", self.purpose()),
            (_, true) => format!("Touch once more {}", self.purpose()),
        }
    }

    const fn done(self) -> &'static str {
        match self {
            Self::LogIn | Self::Sign => "Signed",
            Self::Decrypt => "Decrypted",
            Self::Batch => "Batch started",
            Self::Create => "Created",
            Self::Load => "Loaded",
        }
    }

    const fn failed(self) -> &'static str {
        match self {
            Self::LogIn => "Couldn't log in",
            Self::Sign => "Couldn't sign",
            Self::Decrypt => "Couldn't decrypt",
            Self::Batch => "Couldn't start",
            Self::Create => "Couldn't create it",
            Self::Load => "Couldn't load keys",
        }
    }

    /// Whether the request is about an age identity, which is named after
    /// its security key: no key chip.
    const fn age(self) -> bool {
        matches!(self, Self::Decrypt | Self::Batch | Self::Create)
    }
}

impl Screen {
    /// The screen for `state`.
    #[must_use]
    pub fn of(state: &State) -> Self {
        let mut screen = Self::compose(state);
        screen.announcement = screen.announce();
        screen
    }

    fn compose(state: &State) -> Self {
        match state {
            State::Finding {
                key,
                request,
                security_key,
            } => finding(key, request, security_key.as_ref()),
            State::Pin {
                key,
                request,
                security_key,
                mistake,
            } => pin(key, request, security_key.as_ref(), *mistake),
            State::LoadPin {
                security_key,
                mistake,
            } => pin_screen(security_key.as_ref(), Doing::Load, Vec::new(), *mistake),
            State::Touch {
                key,
                security_key,
                timeout_ms,
                again,
                request,
            } => touch_for(key, request, security_key.as_ref(), *timeout_ms, *again),
            State::Pair {
                security_key,
                timeout_ms,
            } => touch(
                security_key.as_ref(),
                *timeout_ms,
                Some(Badge::Again),
                "Touch once more to pair it",
                vec![card("skagent recognizes it from now on")],
            ),
            State::Signed {
                key,
                request,
                security_key,
            } => signed(key, request, security_key.as_ref()),
            State::Select {
                key,
                devices,
                security_keys,
                request,
                ..
            } => select(key.as_ref(), *devices, security_keys, request.as_ref()),
            State::Loaded { security_key, keys } => loaded(security_key.as_ref(), keys),
            State::WrongKey {
                key,
                security_key,
                other,
                request,
            } => wrong_key(key, security_key.as_ref(), other.as_ref(), request.as_ref()),
            State::AnyKey {
                keys,
                security_keys,
                holders,
                request,
            } => any_key(keys, security_keys, holders, request.as_ref()),
            State::NoKey {
                key,
                security_key,
                request,
            } => no_key(key.as_ref(), security_key.as_ref(), request.as_ref()),
            State::Replug {
                key,
                security_key,
                tries_left,
                request,
            } => Trouble::Replug(*tries_left).screen(
                key.as_ref(),
                security_key.as_ref(),
                request.as_ref(),
            ),
            State::Locked {
                key,
                security_key,
                request,
            } => Trouble::Locked.screen(key.as_ref(), security_key.as_ref(), request.as_ref()),
            State::NewPin {
                key,
                security_key,
                request,
            } => Trouble::NewPin.screen(key.as_ref(), security_key.as_ref(), request.as_ref()),
            State::Timeout {
                key,
                security_key,
                request,
            } => Trouble::Timeout.screen(key.as_ref(), security_key.as_ref(), request.as_ref()),
            State::Failed {
                key,
                security_key,
                reason,
                request,
            } => failed(
                key.as_ref(),
                security_key.as_ref(),
                *reason,
                request.as_ref(),
            ),
        }
    }

    /// Everything the screen says, for screen readers.
    fn announce(&self) -> String {
        let mut said = vec![self.title.clone()];
        let tiles: Vec<&Tile> = match &self.picture {
            Picture::One(tile) => vec![tile],
            Picture::Row { tiles, .. } => tiles.iter().collect(),
            Picture::Swap { from, to } => vec![from, to],
        };
        for tile in tiles {
            match (&tile.name, &tile.serial) {
                (Some(name), Some(serial)) => said.push(format!("{name} {serial}")),
                (Some(name), None) => said.push(name.clone()),
                (None, Some(serial)) => said.push(format!("YubiKey {serial}")),
                (None, None) => {}
            }
        }
        said.extend(self.facts.iter().map(Fact::text));
        if let Some(status) = &self.status {
            said.push(status.text.clone());
            if let Extra::Tries(tries) = status.extra {
                said.push(tries_left(tries));
            }
        }
        said.join(", ")
    }
}

fn finding(key: &Key, request: &Request, security_key: Option<&SecurityKey>) -> Screen {
    let tile = match security_key {
        Some(security_key) => tile(security_key, Frame::Looking { known: true }, Place::Anchor),
        None => Tile {
            name: Some("Looking for your security key…".to_owned()),
            ..unknown(Frame::Looking { known: false })
        },
    };
    plain(
        Picture::One(tile),
        Doing::of(Some(request)).name(),
        request_facts(request, Some(key)),
    )
}

/// The touch for a request, or once more for it.
fn touch_for(
    key: &Key,
    request: &Request,
    security_key: Option<&SecurityKey>,
    timeout_ms: u64,
    again: bool,
) -> Screen {
    touch(
        security_key,
        timeout_ms,
        again.then_some(Badge::Again),
        &Doing::of(Some(request)).touch(again),
        request_facts(request, Some(key)),
    )
}

/// A screen that asks for a touch within `timeout_ms`.
fn touch(
    security_key: Option<&SecurityKey>,
    timeout_ms: u64,
    badge: Option<Badge>,
    title: &str,
    facts: Vec<Fact>,
) -> Screen {
    let frame = Frame::Ring {
        duration: Duration::from_millis(timeout_ms),
    };
    plain(
        Picture::One(anchor(security_key, frame, badge)),
        title,
        facts,
    )
}

fn signed(key: &Key, request: &Request, security_key: Option<&SecurityKey>) -> Screen {
    Screen {
        close: Close::None,
        lingers: Some(SIGNED_FOR),
        ..plain(
            Picture::One(anchor(security_key, Frame::Solid, Some(Badge::Done))),
            Doing::of(Some(request)).done(),
            request_facts(request, Some(key)),
        )
    }
}

/// What the security key needs done about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trouble {
    /// Re-plugged, after three wrong PINs; the tries left if known.
    Replug(Option<u32>),
    /// Nothing helps but a reset.
    Locked,
    /// A new PIN, set with the make's own tool.
    NewPin,
    /// A touch in time: the request can be tried again.
    Timeout,
}

impl Trouble {
    fn screen(
        self,
        key: Option<&Key>,
        security_key: Option<&SecurityKey>,
        request: Option<&Request>,
    ) -> Screen {
        let status = |text: &str, tone: Tone, extra: Extra| {
            Some(Status {
                text: text.to_owned(),
                tone,
                extra,
            })
        };
        match self {
            Self::Replug(tries) => Screen {
                status: status(
                    "3 wrong PINs in a row",
                    Tone::Warning,
                    tries.map_or(Extra::None, Extra::Tries),
                ),
                ..dead_end(
                    security_key,
                    Badge::Replug,
                    "Reinsert the security key",
                    key,
                    request,
                )
            },
            Self::Locked => Screen {
                status: status(
                    "Only a reset helps, and it erases every key on it",
                    Tone::Error,
                    Extra::None,
                ),
                close: Close::Close,
                ..dead_end(security_key, Badge::Lock, "PIN locked", key, request)
            },
            Self::NewPin => Screen {
                status: status(
                    "The PIN is still the temporary one",
                    Tone::Warning,
                    Extra::None,
                ),
                // Other makes have tools of their own.
                body: if security_key.is_some_and(is_yubikey) {
                    Body::Command(YKMAN_CHANGE_PIN)
                } else {
                    Body::Empty
                },
                close: Close::Close,
                ..dead_end(
                    security_key,
                    Badge::Pencil,
                    "Set a new PIN first",
                    key,
                    request,
                )
            },
            Self::Timeout => Screen {
                status: status(
                    "Not touched in time · the PIN is kept",
                    Tone::Warning,
                    Extra::None,
                ),
                body: Body::TryAgain,
                ..dead_end(
                    security_key,
                    Badge::Clock,
                    &format!("Try again {}", Doing::of(request).purpose()),
                    key,
                    request,
                )
            },
        }
    }
}

/// Where a tile is drawn: its name reads differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// The one large picture: an unnamed YubiKey as its model over its
    /// serial.
    Anchor,
    /// In a row: an unnamed YubiKey as its serial alone.
    Row,
}

fn is_yubikey(security_key: &SecurityKey) -> bool {
    security_key.serial.is_some()
}

/// `security_key`'s tile.
fn tile(security_key: &SecurityKey, frame: Frame, place: Place) -> Tile {
    let face = security_key.emoji.as_ref().map_or_else(
        || Face::Device {
            yubikey: is_yubikey(security_key),
        },
        |emoji| Face::Emoji(emoji.clone()),
    );
    let serial = security_key.serial.map(grouped_digits);
    let (name, serial) = match (security_key.own_name, serial, place) {
        (true, _, _) | (false, None, _) => (Some(security_key.name.clone()), None),
        (false, Some(serial), Place::Anchor) => (
            Some(
                security_key
                    .model
                    .clone()
                    .unwrap_or_else(|| "YubiKey".to_owned()),
            ),
            Some(serial),
        ),
        (false, Some(serial), Place::Row) => (None, Some(serial)),
    };
    Tile {
        face,
        frame,
        badge: None,
        name,
        serial,
        keys: Vec::new(),
    }
}

/// The tile of a security key nobody knows: the drawing, no name.
fn unknown(frame: Frame) -> Tile {
    Tile {
        face: Face::Device { yubikey: false },
        frame,
        badge: None,
        name: None,
        serial: None,
        keys: Vec::new(),
    }
}

/// The large picture of `security_key`, or of one nobody knows.
fn anchor(security_key: Option<&SecurityKey>, frame: Frame, badge: Option<Badge>) -> Tile {
    let tile = security_key.map_or_else(
        || unknown(frame),
        |security_key| tile(security_key, frame, Place::Anchor),
    );
    Tile { badge, ..tile }
}

/// How `security_key` is named in a sentence: its own name, or an unnamed
/// YubiKey as `YubiKey 12 345 678`, which never wraps.
fn in_text(security_key: &SecurityKey) -> String {
    match (security_key.own_name, security_key.serial) {
        (false, Some(serial)) => format!("YubiKey\u{a0}{}", grouped_digits(serial)),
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

/// A screen of a picture, a title and facts, cancelled with ✕.
fn plain(picture: Picture, title: &str, facts: Vec<Fact>) -> Screen {
    Screen {
        picture,
        title: title.to_owned(),
        facts,
        status: None,
        body: Body::Empty,
        close: Close::Cancel,
        announcement: String::new(),
        lingers: None,
    }
}

fn pin(
    key: &Key,
    request: &Request,
    security_key: Option<&SecurityKey>,
    mistake: Option<Mistake>,
) -> Screen {
    pin_screen(
        security_key,
        Doing::of(Some(request)),
        request_facts(request, Some(key)),
        mistake,
    )
}

/// A PIN screen: for a request (with its facts), or for loading keys.
fn pin_screen(
    security_key: Option<&SecurityKey>,
    doing: Doing,
    facts: Vec<Fact>,
    mistake: Option<Mistake>,
) -> Screen {
    let (facts, submit) = if doing == Doing::Load {
        (vec![card("Keys on this security key")], "Load")
    } else {
        (facts, "Unlock")
    };
    let picture = anchor(security_key, Frame::Solid, None);
    let (title, status) = match mistake {
        Some(mistake) => (
            "Enter the PIN again".to_owned(),
            Some(Status {
                text: if mistake.tries_left == 1 {
                    "Wrong PIN · last try before the PIN locks".to_owned()
                } else {
                    format!("Wrong PIN · {}", tries_left(mistake.tries_left))
                },
                tone: Tone::Error,
                extra: Extra::None,
            }),
        ),
        None => (format!("Enter PIN {}", doing.purpose()), None),
    };
    Screen {
        status,
        body: Body::Pin {
            error: mistake.is_some(),
            submit,
        },
        ..plain(Picture::One(picture), &title, facts)
    }
}

/// A screen that waits for the user to do something about the security
/// key: re-plug it, give up on it, change its PIN, try again.
fn dead_end(
    security_key: Option<&SecurityKey>,
    badge: Badge,
    title: &str,
    key: Option<&Key>,
    request: Option<&Request>,
) -> Screen {
    let facts = request.map_or_else(
        || key.map(key_chip).into_iter().collect(),
        |request| request_facts(request, key),
    );
    plain(
        Picture::One(anchor(security_key, Frame::Solid, Some(badge))),
        title,
        facts,
    )
}

fn select(
    key: Option<&Key>,
    devices: usize,
    security_keys: &[Option<SecurityKey>],
    request: Option<&Request>,
) -> Screen {
    let tiles: Vec<Tile> = if security_keys.is_empty() {
        (0..devices).map(|_| unknown(Frame::Blink)).collect()
    } else {
        security_keys
            .iter()
            .map(|security_key| match security_key {
                Some(security_key) => tile(security_key, Frame::Blink, Place::Row),
                None => unknown(Frame::Blink),
            })
            .collect()
    };
    let (title, facts) = match (key, request) {
        (Some(key), Some(request)) => (
            format!("Touch the security key with {}", key.label),
            request_facts(request, Some(key)),
        ),
        (Some(key), None) => (
            format!("Touch the security key with {}", key.label),
            vec![key_chip(key)],
        ),
        (None, _) => (
            "Touch a security key to load its keys".to_owned(),
            Vec::new(),
        ),
    };
    plain(row(tiles, RowMode::Select), &title, facts)
}

/// A row of `tiles`: up to [`ROW_TILES`], else two and a `+N` tile.
fn row(tiles: Vec<Tile>, mode: RowMode) -> Picture {
    if tiles.len() <= ROW_TILES {
        return Picture::Row {
            tiles,
            more: None,
            mode,
        };
    }
    let mut shown = tiles;
    let rest = shown.split_off(2);
    Picture::Row {
        tiles: shown,
        more: Some(More {
            faces: rest.iter().take(2).map(|tile| tile.face.clone()).collect(),
            count: rest.len(),
        }),
        mode,
    }
}

fn loaded(security_key: Option<&SecurityKey>, keys: &[Key]) -> Screen {
    let title = if keys.len() == 1 {
        "Loaded 1 key".to_owned()
    } else {
        format!("Loaded {} keys", keys.len())
    };
    Screen {
        body: Body::Tiles {
            glyphs: keys.iter().take(MAX_TILES).map(glyph).collect(),
            more: keys.len().saturating_sub(MAX_TILES),
        },
        close: Close::None,
        lingers: Some(SIGNED_FOR),
        ..plain(
            Picture::One(anchor(security_key, Frame::Solid, Some(Badge::Done))),
            &title,
            Vec::new(),
        )
    }
}

fn wrong_key(
    key: &Key,
    security_key: Option<&SecurityKey>,
    other: Option<&SecurityKey>,
    request: Option<&Request>,
) -> Screen {
    let from = other.map_or_else(
        || unknown(Frame::Faded),
        |other| tile(other, Frame::Faded, Place::Row),
    );
    let to = security_key.map_or_else(
        || unknown(Frame::Missing),
        |wanted| tile(wanted, Frame::Missing, Place::Row),
    );
    let title = security_key.map_or_else(
        || "Plug in your security key".to_owned(),
        |wanted| format!("Plug in {}", in_text(wanted)),
    );
    let status = match other {
        Some(other) => {
            let emoji = other
                .emoji
                .as_ref()
                .map(|emoji| format!("{emoji} "))
                .unwrap_or_default();
            format!("{emoji}{} doesn't have {}", in_text(other), key.label)
        }
        None => format!("This security key doesn't have {}", key.label),
    };
    let facts = request.map_or_else(
        || vec![key_chip(key)],
        |request| request_facts(request, Some(key)),
    );
    Screen {
        status: Some(Status {
            text: status,
            tone: Tone::Warning,
            extra: Extra::None,
        }),
        ..plain(Picture::Swap { from, to }, &title, facts)
    }
}

/// A row of the security keys any of which will do: each with the SSH key
/// it holds under it when they hold different ones, and then no key chip.
fn any_key(
    keys: &[Key],
    security_keys: &[SecurityKey],
    holders: &[Option<SecurityKey>],
    request: Option<&Request>,
) -> Screen {
    let doing = Doing::of(request);
    let labels: Vec<&str> = {
        let mut labels: Vec<&str> = Vec::new();
        for key in keys {
            if !labels.contains(&key.label.as_str()) {
                labels.push(&key.label);
            }
        }
        labels
    };
    let under = !doing.age() && labels.len() > 1;
    let mut tiles: Vec<Tile> = Vec::new();
    if holders.len() == keys.len() && holders.iter().all(Option::is_some) {
        // Each security key once, with the keys it holds.
        let mut owners: Vec<&SecurityKey> = Vec::new();
        for (key, holder) in keys.iter().zip(holders.iter().flatten()) {
            let held = (glyph(key), key.label.clone());
            let known = owners
                .iter()
                .position(|owner| owner.name == holder.name && owner.serial == holder.serial);
            if let Some(index) = known {
                if let (true, Some(existing)) = (under, tiles.get_mut(index)) {
                    existing.keys.push(held);
                }
            } else {
                let mut new = tile(holder, Frame::Missing, Place::Row);
                if under {
                    new.keys.push(held);
                }
                owners.push(holder);
                tiles.push(new);
            }
        }
    } else {
        tiles = security_keys
            .iter()
            .map(|security_key| tile(security_key, Frame::Missing, Place::Row))
            .collect();
    }
    let picture = if tiles.is_empty() {
        Picture::One(Tile {
            badge: Some(Badge::Plug),
            ..unknown(Frame::Missing)
        })
    } else {
        row(tiles, RowMode::Plug)
    };
    let title = match request {
        Some(_) => format!("Plug in a security key {}", doing.purpose()),
        None => "Plug in a security key".to_owned(),
    };
    // The key chip only when it says something the tiles don't.
    let chip_key = (!under && labels.len() == 1)
        .then(|| keys.first())
        .flatten();
    let facts = request.map_or_else(
        || chip_key.map(key_chip).into_iter().collect(),
        |request| request_facts(request, chip_key),
    );
    plain(picture, &title, facts)
}

fn no_key(
    key: Option<&Key>,
    security_key: Option<&SecurityKey>,
    request: Option<&Request>,
) -> Screen {
    let picture = Picture::One(anchor(security_key, Frame::Missing, Some(Badge::Plug)));
    let title = match (security_key, key) {
        (Some(security_key), _) => format!("Plug in {}", in_text(security_key)),
        (None, Some(key)) => format!("Plug in the security key with {}", key.label),
        (None, None) => "Plug in a security key to load keys".to_owned(),
    };
    let facts = match (request, key) {
        (Some(request), _) => request_facts(request, key),
        (None, Some(key)) => vec![key_chip(key)],
        (None, None) => Vec::new(),
    };
    plain(picture, &title, facts)
}

fn failed(
    key: Option<&Key>,
    security_key: Option<&SecurityKey>,
    reason: Failure,
    request: Option<&Request>,
) -> Screen {
    let doing = Doing::of(request);
    let label = key.map_or("the key", |key| key.label.as_str());
    let text = match reason {
        Failure::Unplugged => "Unplugged too early".to_owned(),
        Failure::Refused => "The security key refused".to_owned(),
        Failure::NotOnKey if doing.age() => "It doesn't have this identity".to_owned(),
        Failure::NotOnKey if doing == Doing::Load => "It holds no SSH keys".to_owned(),
        Failure::NotOnKey => format!("It doesn't have {label}"),
        Failure::NoPin => "It has no PIN set".to_owned(),
        Failure::NotForIdentity => "The file isn't encrypted to this identity".to_owned(),
        Failure::AnotherIdentity => "It has another identity".to_owned(),
        Failure::Unrecognized => "Not the security key skagent paired".to_owned(),
        Failure::Duplicate => "Two security keys claim to be this one".to_owned(),
        Failure::NotPluggedIn => match (security_key, key) {
            (Some(_), _) => "It wasn't plugged in".to_owned(),
            (None, None) if request.is_some() => {
                "No security key was plugged in in time".to_owned()
            }
            (None, _) => "No security key was plugged in".to_owned(),
        },
        Failure::Other => "Something went wrong · see skagent's log".to_owned(),
    };
    let facts = request.map_or_else(
        || key.map(key_chip).into_iter().collect(),
        |request| request_facts(request, key),
    );
    Screen {
        status: Some(Status {
            text,
            tone: Tone::Error,
            extra: Extra::Closing(FAILED_FOR),
        }),
        close: Close::Close,
        lingers: Some(FAILED_FOR),
        ..plain(
            Picture::One(anchor(security_key, Frame::Solid, Some(Badge::Failed))),
            doing.failed(),
            facts,
        )
    }
}

/// A fact of the security key's own, tinted.
fn card(text: &str) -> Fact {
    Fact::new(
        FactKind::Target,
        Icon::Card,
        vec![Part::new(text, Look::Strong, Cut::Own)],
    )
}

/// The SSH key's chip: its emoji and label.
fn key_chip(key: &Key) -> Fact {
    Fact::new(
        FactKind::Neutral,
        Icon::Key(key.emoji.clone()),
        vec![Part::new(key.label.clone(), Look::Plain, Cut::Own)],
    )
}

/// The facts of `request`, top to bottom: what is allowed, the hop it
/// goes through, the SSH key (`key`, unless an age identity's, which is
/// named after its security key), the file, who asks.
#[must_use]
pub fn request_facts(request: &Request, key: Option<&Key>) -> Vec<Fact> {
    let mut facts = Vec::new();
    match request {
        Request::Login {
            user, host, via, ..
        } => {
            facts.push(login_target(user, host));
            facts.extend(via.as_ref().map(via_fact));
        }
        Request::Sign { namespace, .. } if namespace == "git" => facts.push(Fact::new(
            FactKind::Target,
            Icon::Git,
            vec![Part::new("Git signature", Look::Strong, Cut::Keep)],
        )),
        Request::Sign { namespace, .. } => facts.push(Fact::new(
            FactKind::Target,
            Icon::Pen,
            vec![
                Part::new(format!("“{namespace}”"), Look::Strong, Cut::Own),
                Part::soft(" signature"),
            ],
        )),
        Request::Unknown => facts.push(Fact::new(
            FactKind::Warning,
            Icon::Alert,
            vec![Part::new("Unknown request", Look::Strong, Cut::Keep)],
        )),
        Request::Decrypt { by } => match by {
            Requester::Program { file, .. } => {
                facts.push(Fact::new(
                    FactKind::Target,
                    Icon::File,
                    vec![
                        Part::soft("1 file · for "),
                        Part::new("this computer", Look::Strong, Cut::Keep),
                    ],
                ));
                facts.extend(file.as_ref().map(|file| {
                    Fact::new(
                        FactKind::File,
                        Icon::File,
                        vec![Part::new(file.clone(), Look::Plain, Cut::Path)],
                    )
                }));
            }
            Requester::Forwarded { host, via } => {
                facts.push(host_fact("1 file · for ", host, Icon::File));
                facts.extend(via.as_ref().map(via_fact));
            }
        },
        Request::Batch {
            command,
            seconds,
            files,
            ..
        } => {
            facts.push(Fact::new(
                FactKind::Target,
                Icon::Terminal,
                vec![Part::new(command.clone(), Look::Mono, Cut::Command)],
            ));
            let mut limits = vec![Part::new(about(*seconds), Look::Plain, Cut::Keep)];
            if let Some(files) = files {
                let files = if *files == 1 {
                    " · 1 file".to_owned()
                } else {
                    format!(" · up to {files} files")
                };
                limits.push(Part::new(files, Look::Plain, Cut::Keep));
            }
            facts.push(Fact::new(FactKind::Neutral, Icon::Clock, limits));
        }
        Request::Create => facts.push(card("New age identity on this security key")),
    }
    if !Doing::of(Some(request)).age() {
        facts.extend(key.map(key_chip));
    }
    facts.extend(requester(request));
    facts
}

/// What a login allows: as which user, on which host.
fn login_target(user: &str, host: &Host) -> Fact {
    host_fact(&format!("{user}@"), host, Icon::Globe)
}

/// A host after `before` (`git@`, `1 file · for `): tinted with its name,
/// in the warning tint without one.
fn host_fact(before: &str, host: &Host, icon: Icon) -> Fact {
    let lead = Part::soft(before);
    match host {
        Host::Named { name, others } => {
            let mut parts = vec![lead, Part::new(name.clone(), Look::Strong, Cut::Host)];
            if *others > 0 {
                parts.push(Part::new(
                    with_others("", *others),
                    Look::Soft,
                    Cut::Drop(1),
                ));
            }
            Fact::new(FactKind::Target, icon, parts)
        }
        Host::HostKey { fingerprint } => Fact::new(
            FactKind::Warning,
            Icon::Alert,
            vec![
                lead,
                Part::new(short_fingerprint(fingerprint), Look::Mono, Cut::Keep),
                Part::soft(UNKNOWN_HOST),
            ],
        ),
        Host::Unverified => Fact::new(
            FactKind::Warning,
            Icon::Alert,
            vec![
                lead,
                Part::new("an unverified host", Look::Plain, Cut::Keep),
            ],
        ),
    }
}

/// The host a request comes through.
fn via_fact(host: &Host) -> Fact {
    let parts = match host {
        Host::Named { name, others } => {
            let mut parts = vec![
                Part::soft("via "),
                Part::new(name.clone(), Look::Strong, Cut::Host),
            ];
            if *others > 0 {
                parts.push(Part::new(
                    with_others("", *others),
                    Look::Soft,
                    Cut::Drop(1),
                ));
            }
            parts
        }
        Host::HostKey { fingerprint } => vec![
            Part::soft("via "),
            Part::new(short_fingerprint(fingerprint), Look::Mono, Cut::Keep),
            Part::soft(UNKNOWN_HOST),
        ],
        Host::Unverified => vec![Part::soft("via an unverified host")],
    };
    Fact::new(FactKind::Neutral, Icon::Route, parts)
}

/// " or 2 others" after `name`.
fn with_others(name: &str, others: u32) -> String {
    match others {
        0 => name.to_owned(),
        1 => format!("{name} or 1 other"),
        others => format!("{name} or {others} others"),
    }
}

/// Who asks, as processes say it: a claim, dashed. `None` for a request
/// from another machine, about which nothing here tells.
fn requester(request: &Request) -> Option<Fact> {
    let parts = match request {
        Request::Login { by, .. } | Request::Sign { by, .. } => caller_parts(by.as_ref()?),
        Request::Decrypt {
            by: Requester::Program {
                name, directory, ..
            },
        } => match (name, directory) {
            (None, None) => vec![Part::soft("a program skagent can't name")],
            (name, directory) => {
                let mut parts = vec![Part::new(
                    name.clone().unwrap_or_else(|| "a program".to_owned()),
                    Look::Strong,
                    Cut::Program,
                )];
                parts.extend(place(directory.as_deref(), Look::Plain, Cut::Path));
                parts
            }
        },
        Request::Decrypt {
            by: Requester::Forwarded { .. },
        }
        | Request::Unknown => return None,
        Request::Batch {
            command, directory, ..
        } => {
            // The command is verified and tinted above; its program and
            // where it was started are the claim.
            let program = command.split_whitespace().next()?;
            let mut parts = vec![Part::new(program, Look::Strong, Cut::Program)];
            parts.extend(place(directory.as_deref(), Look::Plain, Cut::Path));
            parts
        }
        Request::Create => vec![Part::new("skagent", Look::Strong, Cut::Keep)],
    };
    Some(Fact::new(FactKind::Claim, Icon::Window, parts))
}

/// ` · ` and `text`, if there is one.
fn place(text: Option<&str>, look: Look, cut: Cut) -> Vec<Part> {
    text.map(|text| vec![Part::soft(" · "), Part::new(text, look, cut)])
        .unwrap_or_default()
}

/// Who asks for a signature: the program and what it does, where (the
/// repository, the command run on the host, the directory), what started
/// it.
fn caller_parts(caller: &Caller) -> Vec<Part> {
    if let Some(shared) = &caller.shared {
        let program = Part::new(caller.program.clone(), Look::Strong, Cut::Program);
        // A socket named by a hash (`%C`) says nothing about whose it is.
        if named_by_hash(shared) {
            return vec![program, Part::soft(" · a shared connection")];
        }
        return vec![
            program,
            Part::soft(" · shared connection "),
            Part::new(shared.clone(), Look::Plain, Cut::Path),
        ];
    }
    let mut program = caller.program.clone();
    if let Some(action) = &caller.action {
        program.push(' ');
        program.push_str(action);
    }
    let mut parts = vec![Part::new(program, Look::Strong, Cut::Program)];
    if let Some(repository) = &caller.repository {
        parts.extend(place(Some(repository), Look::Plain, Cut::Path));
    } else if let Some(command) = &caller.remote_command {
        parts.extend(place(Some(command), Look::Mono, Cut::Command));
    } else if let Some(directory) = &caller.directory {
        parts.extend(place(Some(directory), Look::Plain, Cut::Path));
    }
    if let Some(started_by) = &caller.started_by {
        parts.push(Part::new(
            format!(" · started by {started_by}"),
            Look::Soft,
            Cut::Drop(1),
        ));
    }
    parts
}

/// Whether the file name of `path` holds OpenSSH's `%C`: 40 hexadecimal
/// digits in a row.
fn named_by_hash(path: &str) -> bool {
    /// SHA-1 in hex.
    const DIGITS: usize = 40;
    let name = path.rsplit('/').next().unwrap_or(path);
    let mut run = 0_usize;
    for character in name.chars() {
        run = if character.is_ascii_hexdigit() {
            run.saturating_add(1)
        } else {
            0
        };
        if run >= DIGITS {
            return true;
        }
    }
    false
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

/// `SHA256:+DiY3wvv…`: the algorithm and the first few characters.
#[must_use]
pub fn short_fingerprint(fingerprint: &str) -> String {
    let (algorithm, hash) = fingerprint.split_once(':').unwrap_or(("", fingerprint));
    let head: String = hash.chars().take(FINGERPRINT_CHARS).collect();
    let cut = if hash.chars().count() > FINGERPRINT_CHARS {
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

/// "6 tries left", "1 try left".
#[must_use]
pub fn tries_left(tries: u32) -> String {
    if tries == 1 {
        "1 try left".to_owned()
    } else {
        format!("{tries} tries left")
    }
}
