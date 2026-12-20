//! Where everything of a [`Screen`] sits, and how much of it fits, by
//! design v7's rules. Positions are fixed: the picture, the headline's top,
//! the slot and the footer never move. What is between the headline and
//! the slot gives way when it doesn't fit, in a fixed order.
//!
//! - The headline takes up to two lines at 21 px, else up to three at 18 px.
//!   Beyond that a host is shortened in the middle. A host breaks only after
//!   its dots, a path only after its slashes, nothing at a hyphen.
//! - The command is laid out word by word in up to two rows: the program is
//!   a pill that is never cut, a long directory in front is shortened in the
//!   middle, the arguments give way at the end.
//!
//! Text is measured through [`Measure`]: the popup measures with the fonts
//! it draws with, tests with a fixed width per character. Sizes are design
//! pixels; the popup scales them all.

use crate::screen::{Breaks, Command, Line, Note, Screen, Slot, Span, Words};

/// The window's size, without the card.
pub const WIDTH: f32 = 360.;
/// The window's height.
pub const HEIGHT: f32 = 400.;
/// The popup's corners.
pub const RADIUS: f32 = 22.;
/// Its edge.
pub const BORDER: f32 = 1.;
/// The padding at the sides.
pub const PAD_X: f32 = 24.;
/// The width inside it: the slot's, the headline's.
pub const CONTENT: f32 = WIDTH - 2. * PAD_X;

/// The picture's box: the same on every screen.
pub const PICTURE_TOP: f32 = 42.;
/// Its side.
pub const PICTURE: f32 = 96.;
/// A tile in it.
pub const TILE: f32 = 76.;
/// A tile's corners.
pub const TILE_RADIUS: f32 = 22.;
/// The ring's radius, to the middle of its stroke.
pub const RING_RADIUS: f32 = 45.;
/// The ring's stroke.
pub const RING_STROKE: f32 = 4.;
/// A tile of several in a row.
pub const SMALL_TILE: f32 = 62.;
/// The gap between them.
pub const TILE_GAP: f32 = 10.;
/// A badge on the picture.
pub const BADGE: f32 = 26.;

/// The headline's top edge.
pub const HEADLINE_TOP: f32 = 156.;
/// Its width.
pub const HEADLINE_WIDTH: f32 = 312.;
/// Its size and line height, and those for a long one.
pub const HEADLINE: (f32, f32) = (21., 27.);
/// A long headline.
pub const HEADLINE_SMALL: (f32, f32) = (18., 24.);
/// Most lines of a headline.
const HEADLINE_LINES: usize = 3;

/// Above the command.
pub const COMMAND_GAP: f32 = 7.;
/// The command's width.
pub const COMMAND_WIDTH: f32 = 304.;
/// A command's or a plain line's height.
pub const LINE: f32 = 20.;
/// A program pill's padding, left and right.
pub const PILL_PAD: f32 = 5.;
/// Above a plain line.
pub const PLAIN_GAP: f32 = 6.;
/// A plain line's width.
pub const PLAIN_WIDTH: f32 = 300.;
/// Most rows of the command, lines of a plain line or the hop.
const LINE_ROWS: usize = 2;
/// Above the loaded keys.
pub const LOADED_GAP: f32 = 14.;
/// The loaded keys' tiles.
pub const LOADED: f32 = 36.;

/// The message's line height.
pub const MESSAGE_LINE: f32 = 19.;
/// Between the message and the slot.
pub const MESSAGE_GAP: f32 = 10.;
/// The slot's top edge.
pub const SLOT_TOP: f32 = 296.;
/// Its height.
pub const SLOT_HEIGHT: f32 = 52.;
/// The PIN field's ring (drawn 2 px at any scale, like every ring).
pub const PIN_RING: f32 = 2.;
/// Its padding, left and right, inside the ring.
pub const PIN_PAD: (f32, f32) = (16., 4.);
/// Between what was typed and the submit button.
pub const PIN_GAP: f32 = 8.;
/// The submit button, square.
pub const SUBMIT: f32 = 40.;
/// The caret: its width and height.
pub const CARET: (f32, f32) = (2., 20.);
/// A typed PIN's dots: their diameter, and the room between two. Circles
/// of their own, not a font's bullets, so that no font sets them apart.
pub const PIN_DOT: (f32, f32) = (6.5, 3.5);
/// Between the last dot and the caret: a little more than between dots.
pub const CARET_AFTER: f32 = PIN_DOT.1 + 1.5;
/// The room for a typed PIN's dots: the field's inside, less its padding,
/// the submit button and the caret after them.
pub const PIN_DOTS_ROOM: f32 =
    CONTENT - 2. * PIN_RING - PIN_PAD.0 - PIN_PAD.1 - PIN_GAP - SUBMIT - CARET_AFTER - CARET.0;

/// How many of `typed` dots are drawn: all that fit whole, the first ones.
/// A longer PIN's further dots would only be cut off.
#[must_use]
pub fn pin_dots(typed: usize) -> usize {
    let (diameter, apart) = PIN_DOT;
    let mut fit = 0_usize;
    let mut width = diameter;
    while fit < typed && width <= PIN_DOTS_ROOM {
        fit = fit.saturating_add(1);
        width += diameter + apart;
    }
    fit
}
/// The footer's top edge.
pub const FOOTER_TOP: f32 = 360.;
/// Its height.
pub const FOOTER: f32 = 22.;
/// The least room between what the screen says and what comes under it.
const ROOM: f32 = 10.;

/// Between the popup and the card under it.
pub const CARD_GAP: f32 = 8.;
/// The card's padding: above, at the sides, below.
pub const CARD_PAD: (f32, f32, f32) = (12., 16., 14.);
/// Between the card's lines.
pub const CARD_ROW_GAP: f32 = 4.;
/// A label's height on the card.
pub const CARD_LABEL: f32 = 18.;
/// A fingerprint's line height.
pub const CARD_VALUE: f32 = 18.;
/// The hint's line height.
pub const CARD_HINT: f32 = 17.;
/// The width of the card's text.
pub const CARD_TEXT: f32 = WIDTH - 2. * CARD_PAD.1;

/// The padding of a note, design v7.2's card: above, right, below, left.
pub const NOTE_PAD: (f32, f32, f32, f32) = (14., 18., 15., 14.);
/// Its icons' column.
pub const NOTE_ICON: f32 = 22.;
/// Between the icons and the text.
pub const NOTE_COLUMN_GAP: f32 = 10.;
/// Between its rows.
pub const NOTE_ROW_GAP: f32 = 3.;
/// Its title's line height; 15 px.
pub const NOTE_TITLE: f32 = 21.;
/// A line's height; 13 px.
pub const NOTE_LINE: f32 = 18.;
/// Above a row of its own.
pub const NOTE_ROW_TOP: f32 = 7.;
/// The divider: above it, itself, under it.
pub const NOTE_DIVIDER: (f32, f32, f32) = (9., 1., 5.);
/// A foot line's height; 12.5 px.
pub const NOTE_FOOT: f32 = 17.;
/// Above the command to copy.
pub const NOTE_COPY_TOP: f32 = 4.;
/// The command to copy: its copy button's height.
pub const NOTE_COPY: f32 = 28.;
/// The width of a note's text.
pub const NOTE_TEXT: f32 = WIDTH - NOTE_PAD.1 - NOTE_PAD.3 - NOTE_ICON - NOTE_COLUMN_GAP;

/// A word joiner: no line breaks before or after it. Drawn as nothing.
pub const WORD_JOINER: char = '\u{2060}';
/// A line may break after it. Drawn as nothing.
pub const ZERO_WIDTH_SPACE: char = '\u{200b}';
/// Where something was left out.
pub const ELLIPSIS: &str = "…";

/// How a run of text is drawn, for measuring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// The headline, 21 or 18 px; its target is semibold.
    Headline {
        /// At 18 px.
        small: bool,
        /// Semibold: the target.
        strong: bool,
    },
    /// The command, 13 px monospaced; its program semibold.
    Command {
        /// The program.
        program: bool,
    },
    /// A plain line, 14 px.
    Plain,
    /// A fingerprint, 12.5 px monospaced.
    Fingerprint,
    /// The card's hint, 12 px.
    Hint,
    /// A note's title, 15 px; the scope semibold.
    NoteTitle {
        /// Semibold.
        strong: bool,
    },
    /// A note's line, 13 px.
    NoteLine,
    /// A command on a note, 11.5 px monospaced.
    NoteCode,
    /// A note's row of its own, 13 px semibold.
    NoteRow,
    /// A note's foot, 12.5 px.
    NoteFoot,
    /// The slot's words, semibold: 15 px, or 13 when they don't fit.
    Slot {
        /// At 13 px.
        small: bool,
    },
}

/// A run of text in one style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run<'text> {
    /// The text.
    pub text: &'text str,
    /// How it is drawn.
    pub style: Style,
}

/// Measures text as it is drawn.
pub trait Measure {
    /// How many lines `runs` take when wrapped at `width` design pixels.
    fn lines(&self, runs: &[Run<'_>], width: f32) -> usize;
    /// How wide `run` is on one line, in design pixels.
    fn width(&self, run: Run<'_>) -> f32;
}

/// What fits of a screen, and where.
#[derive(Debug, Clone, PartialEq)]
pub struct Fitted {
    /// The screen, its text as it is drawn: with the characters that say
    /// where lines break, and a long host shortened.
    pub screen: Screen,
    /// Whether the headline is set at 18 px.
    pub small: bool,
    /// How many lines the headline takes.
    pub headline_lines: usize,
    /// The line under the headline as it is drawn.
    pub line: Option<Laid>,
    /// How many lines the hop takes; 0 when it gave way.
    pub via_lines: usize,
    /// Whether the slot's words are set smaller, on two lines if they
    /// must, to fit whole.
    pub slot_small: bool,
    /// The card's height; 0 without one.
    pub card: f32,
}

impl Fitted {
    /// The window's height: the popup, and the card under it with as much
    /// room above the popup, so the popup stays where it is.
    #[must_use]
    pub fn window_height(&self) -> f32 {
        window_height(self.card)
    }
}

/// The window's height with a card `card` tall under the popup.
#[must_use]
pub fn window_height(card: f32) -> f32 {
    if card > 0. {
        HEIGHT + 2. * (CARD_GAP + card)
    } else {
        HEIGHT
    }
}

/// The line under the headline, laid out.
#[derive(Debug, Clone, PartialEq)]
pub enum Laid {
    /// The command's rows, and the room between their pieces.
    Command {
        /// The rows.
        rows: Vec<Row>,
        /// A space, between the pieces of a row.
        space: f32,
    },
    /// A sentence of so many lines.
    Plain(usize),
}

/// A row of the command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Its pieces, left to right, a space between each.
    pub pieces: Vec<Piece>,
}

impl Row {
    /// Its text, as one line.
    #[must_use]
    pub fn text(&self) -> String {
        self.pieces
            .iter()
            .map(|piece| piece.text.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Words of a row that look alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    /// The words.
    pub text: String,
    /// How they look.
    pub kind: Kind,
}

/// How a piece of the command looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Dimmed: the directory, its `$`, wrappers.
    Faint,
    /// The program, highlighted.
    Program,
    /// An argument.
    Argument,
}

/// What can give way when the screen is too tall, in order: what a process
/// says about itself (the command) before the hop the session binding
/// verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    ViaOneLine,
    LineOneRow,
    NoLine,
    NoVia,
}

const STEPS: [Step; 4] = [
    Step::ViaOneLine,
    Step::LineOneRow,
    Step::NoLine,
    Step::NoVia,
];

/// What of `screen` fits, measured by `measure`.
#[must_use]
pub fn fit(screen: &Screen, measure: &impl Measure) -> Fitted {
    let (headline, small, headline_lines) = fit_headline(&screen.headline, measure);
    // A line's tail gives way to a headline of three lines.
    let screen = &Screen {
        line: screen.line.clone().map(|line| match line {
            Line::Plain(plain) if headline_lines >= HEADLINE_LINES => {
                Line::Plain(crate::screen::Plain {
                    words: plain
                        .words
                        .iter()
                        .take(plain.short.unwrap_or(usize::MAX))
                        .cloned()
                        .collect(),
                    short: None,
                    ..plain
                })
            }
            line => line,
        }),
        ..screen.clone()
    };
    let mut taken: Vec<Step> = Vec::new();
    loop {
        let rows = if taken.contains(&Step::LineOneRow) {
            1
        } else {
            LINE_ROWS
        };
        let (line, laid) = match &screen.line {
            Some(line) if !taken.contains(&Step::NoLine) => {
                let (line, laid) = lay_out(line, measure, rows);
                (Some(line), Some(laid))
            }
            _ => (None, None),
        };
        let (via, via_lines) = match &screen.via {
            Some(via) if !taken.contains(&Step::NoVia) => {
                let most = if taken.contains(&Step::ViaOneLine) {
                    1
                } else {
                    LINE_ROWS
                };
                let (words, lines) = plain_lines(&via.words, measure);
                let via = crate::screen::Plain {
                    words,
                    ..via.clone()
                };
                (Some(via), lines.min(most))
            }
            _ => (None, 0),
        };
        let fitted = Fitted {
            screen: Screen {
                headline: headline.clone(),
                line,
                via,
                ..screen.clone()
            },
            small,
            headline_lines,
            line: laid,
            via_lines,
            slot_small: slot_small(&screen.slot, measure),
            card: card_height(screen, measure),
        };
        if bottom(&fitted) <= limit(screen) {
            return fitted;
        }
        match STEPS.iter().find(|step| !taken.contains(step)) {
            Some(step) => taken.push(*step),
            None => return fitted,
        }
    }
}

/// Where what the screen says ends.
#[must_use]
pub fn bottom(fitted: &Fitted) -> f32 {
    let line_height = if fitted.small {
        HEADLINE_SMALL.1
    } else {
        HEADLINE.1
    };
    let mut bottom = HEADLINE_TOP + line_height * count(fitted.headline_lines);
    match &fitted.line {
        Some(Laid::Command { rows, .. }) => bottom += COMMAND_GAP + LINE * count(rows.len()),
        Some(Laid::Plain(lines)) => bottom += PLAIN_GAP + LINE * count(*lines),
        None => {}
    }
    if fitted.via_lines > 0 {
        bottom += PLAIN_GAP + LINE * count(fitted.via_lines);
    }
    if fitted.screen.loaded.is_some() {
        bottom += LOADED_GAP + LOADED;
    }
    bottom
}

/// How far what the screen says may reach: to the message, the slot, or
/// with neither to the footer. The message with the most lines it may show,
/// so that nothing moves when the popup gets or loses the keyboard.
fn limit(screen: &Screen) -> f32 {
    let lines = screen.messages(false).len();
    let above = if lines > 0 {
        SLOT_TOP - MESSAGE_GAP - MESSAGE_LINE * count(lines)
    } else if screen.slot == Slot::None {
        FOOTER_TOP
    } else {
        SLOT_TOP
    };
    above - ROOM
}

fn count(lines: usize) -> f32 {
    u16::try_from(lines).map_or(f32::MAX, f32::from)
}

/// The headline as it is drawn, whether at 18 px, and its lines: at 21 px
/// if two lines hold it, else at 18 px, a host shortened in the middle if
/// three don't.
fn fit_headline(words: &[Words], measure: &impl Measure) -> (Vec<Words>, bool, usize) {
    let lines = |words: &[Words], small: bool| {
        let texts: Vec<String> = words.iter().map(breakable).collect();
        let runs: Vec<Run<'_>> = words
            .iter()
            .zip(&texts)
            .map(|(words, text)| Run {
                text,
                style: Style::Headline {
                    small,
                    strong: words.look != crate::screen::Look::Plain,
                },
            })
            .collect();
        measure.lines(&runs, HEADLINE_WIDTH).max(1)
    };
    // A host that fits on a line moves there whole; one that doesn't
    // breaks at its dots.
    let host_width = |words: &Words, small: bool| {
        measure.width(Run {
            text: &words.text,
            style: Style::Headline {
                small,
                strong: true,
            },
        })
    };
    // A whole host at 18 px reads better than one broken at 21.
    for whole in [true, false] {
        for small in [false, true] {
            let most = if small { HEADLINE_LINES } else { 2 };
            let candidate = if whole {
                kept_whole(words, |host| host_width(host, small) <= HEADLINE_WIDTH)
            } else {
                Some(words.to_vec())
            };
            let Some(candidate) = candidate else {
                continue;
            };
            let taken = lines(&candidate, small);
            if taken <= most {
                return (drawn(&candidate), small, taken);
            }
        }
    }
    // A host shortened in the middle, keeping as much as fits.
    let Some(host) = words.iter().position(|words| words.breaks == Breaks::Host) else {
        return (drawn(words), true, HEADLINE_LINES);
    };
    let whole = words.get(host).map_or_default(|words| words.text.clone());
    let shortened = |keep: usize| {
        let mut words = words.to_vec();
        if let Some(host) = words.get_mut(host) {
            host.text = middle_of_host(&whole, keep);
        }
        words
    };
    let longest = whole.chars().count();
    let (mut low, mut high, mut best) = (1, longest, 1);
    while low <= high {
        let middle = low.saturating_add(high) / 2;
        if lines(&shortened(middle), true) <= HEADLINE_LINES {
            best = middle;
            low = middle.saturating_add(1);
        } else if middle == 0 {
            break;
        } else {
            high = middle.saturating_sub(1);
        }
    }
    let words = shortened(best);
    let taken = lines(&words, true).min(HEADLINE_LINES);
    (drawn(&words), true, taken)
}

/// `host` in about `keep` characters: its start and its last two labels
/// (whose it is), `…` between. Whole if it is that short already.
#[must_use]
pub fn middle_of_host(host: &str, keep: usize) -> String {
    let length = host.chars().count();
    if length <= keep {
        return host.to_owned();
    }
    let labels: Vec<&str> = host.split('.').collect();
    let tail = match labels.len().checked_sub(2) {
        Some(split) if split > 0 => labels.get(split..).map(|last| last.join(".")),
        _ => None,
    };
    let Some(tail) = tail else {
        let kept: String = host.chars().take(keep.max(1)).collect();
        return format!("{kept}{ELLIPSIS}");
    };
    let head_length = keep
        .saturating_sub(tail.chars().count().saturating_add(1))
        .max(1);
    let head: String = host.chars().take(head_length).collect();
    format!("{head}{ELLIPSIS}{tail}")
}

/// `words` with every host whole, if `fits` says each fits on a line.
fn kept_whole(words: &[Words], fits: impl Fn(&Words) -> bool) -> Option<Vec<Words>> {
    let hosts: Vec<&Words> = words
        .iter()
        .filter(|words| words.breaks == Breaks::Host)
        .collect();
    if hosts.is_empty() || !hosts.into_iter().all(fits) {
        return None;
    }
    Some(
        words
            .iter()
            .map(|words| Words {
                breaks: if words.breaks == Breaks::Host {
                    Breaks::Never
                } else {
                    words.breaks
                },
                ..words.clone()
            })
            .collect(),
    )
}

/// `words` as they are drawn: their text with the characters that say where
/// lines break.
fn drawn(words: &[Words]) -> Vec<Words> {
    words
        .iter()
        .map(|words| Words {
            text: breakable(words),
            ..words.clone()
        })
        .collect()
}

/// `words`' text with zero-width spaces where it may break and word joiners
/// where it must not: after a host's dots but its last, after a path's
/// slashes, never after a hyphen, nowhere in a name.
#[must_use]
pub fn breakable(words: &Words) -> String {
    let text = &words.text;
    let last_dot = text.rfind('.');
    let mut shown = String::with_capacity(text.len().saturating_mul(2));
    for (at, character) in text.char_indices() {
        match (words.breaks, character) {
            (Breaks::Never, ' ') => shown.push('\u{a0}'),
            _ => shown.push(character),
        }
        match (words.breaks, character) {
            (Breaks::Host, '.') if Some(at) != last_dot => shown.push(ZERO_WIDTH_SPACE),
            (Breaks::Path, '/') => shown.push(ZERO_WIDTH_SPACE),
            (Breaks::Never | Breaks::Path, '.' | '/' | '_') | (_, '-') => {
                shown.push(WORD_JOINER);
            }
            _ => {}
        }
    }
    shown
}

/// A plain line as it is drawn, and how many lines it takes: a host whole
/// on a line of its own if it fits there and that takes no more lines.
fn plain_lines(words: &[Words], measure: &impl Measure) -> (Vec<Words>, usize) {
    let lines = |words: &[Words]| {
        let text: String = words.iter().map(breakable).collect();
        measure
            .lines(
                &[Run {
                    text: &text,
                    style: Style::Plain,
                }],
                PLAIN_WIDTH,
            )
            .max(1)
    };
    let at_dots = lines(words);
    let fits = |host: &Words| {
        measure.width(Run {
            text: &host.text,
            style: Style::Plain,
        }) <= PLAIN_WIDTH
    };
    match kept_whole(words, fits) {
        Some(whole) if lines(&whole) <= at_dots => (drawn(&whole), at_dots),
        _ => (drawn(words), at_dots),
    }
}

/// `line` as it is drawn, laid out in up to `rows` rows.
fn lay_out(line: &Line, measure: &impl Measure, rows: usize) -> (Line, Laid) {
    match line {
        Line::Command(command) => (
            line.clone(),
            Laid::Command {
                rows: command_rows(command, measure, COMMAND_WIDTH, rows),
                space: space(measure),
            },
        ),
        Line::Plain(plain) => {
            let (words, lines) = plain_lines(&plain.words, measure);
            let drawn = Line::Plain(crate::screen::Plain {
                words,
                ..plain.clone()
            });
            (drawn, Laid::Plain(lines.min(rows)))
        }
    }
}

/// A space between the pieces of a command, as wide as it is drawn.
#[must_use]
pub fn space(measure: &impl Measure) -> f32 {
    measure.width(Run {
        text: " ",
        style: Style::Command { program: false },
    })
}

/// `command` in rows of `width`, at most `most` of them (none for as many as
/// it takes): word by word, the program whole, a long directory shortened
/// in the middle so the program fits next to it, and `…` where the rest
/// was left out.
#[must_use]
pub fn command_rows(
    command: &Command,
    measure: &impl Measure,
    width: f32,
    most: usize,
) -> Vec<Row> {
    let piece_width = |text: &str, kind: Kind| {
        let program = kind == Kind::Program;
        let pad = if program { 2. * PILL_PAD } else { 0. };
        measure.width(Run {
            text,
            style: Style::Command { program },
        }) + pad
    };
    let space = piece_width(" ", Kind::Argument);
    let mut tokens: Vec<Piece> = Vec::new();
    if let Some(directory) = &command.directory {
        // The prompt and the program on the first row.
        let beside = piece_width("$", Kind::Faint)
            + piece_width(&command.program, Kind::Program)
            + 2. * space;
        let room = width - beside;
        let shown = shortened_path(directory, |text| piece_width(text, Kind::Faint) <= room);
        tokens.push(Piece {
            text: shown,
            kind: Kind::Faint,
        });
        tokens.push(Piece {
            text: "$".to_owned(),
            kind: Kind::Faint,
        });
    }
    tokens.extend(command.wrappers.iter().map(|word| Piece {
        text: word.clone(),
        kind: Kind::Faint,
    }));
    tokens.push(Piece {
        text: command.program.clone(),
        kind: Kind::Program,
    });
    tokens.extend(command.arguments.iter().map(|word| Piece {
        text: word.clone(),
        kind: Kind::Argument,
    }));
    // Word by word, a word too long for a row of its own broken in it.
    let mut rows: Vec<Vec<Piece>> = Vec::new();
    let mut row: Vec<Piece> = Vec::new();
    let mut used = 0.;
    for token in tokens {
        let wide = piece_width(&token.text, token.kind);
        let need = if row.is_empty() {
            wide
        } else {
            used + space + wide
        };
        if need <= width {
            used = need;
            row.push(token);
            continue;
        }
        if !row.is_empty() {
            rows.push(std::mem::take(&mut row));
        }
        // Alone on a row, broken where it must.
        let mut rest = token.text.clone();
        loop {
            let whole = piece_width(&rest, token.kind);
            if whole <= width {
                used = whole;
                row.push(Piece {
                    text: rest,
                    kind: token.kind,
                });
                break;
            }
            let fits = longest_prefix(&rest, |text| piece_width(text, token.kind) <= width);
            let (head, tail) = split_at_char(&rest, fits.max(1));
            rows.push(vec![Piece {
                text: head,
                kind: token.kind,
            }]);
            rest = tail;
        }
    }
    if !row.is_empty() {
        rows.push(row);
    }
    if most > 0 && rows.len() > most {
        rows.truncate(most);
        if let Some(last) = rows.last_mut() {
            end_with_ellipsis(last, width, space, &piece_width);
        }
    }
    rows.into_iter().map(merged).collect()
}

/// `row`, made to end in `…` within `width`: its last arguments give way,
/// never the program.
fn end_with_ellipsis(
    row: &mut Vec<Piece>,
    width: f32,
    space: f32,
    piece_width: &impl Fn(&str, Kind) -> f32,
) {
    let wide = |row: &[Piece]| {
        let pieces: f32 = row
            .iter()
            .map(|piece| piece_width(&piece.text, piece.kind))
            .sum();
        pieces + space * count(row.len().saturating_sub(1))
    };
    let ellipsis = piece_width(ELLIPSIS, Kind::Argument);
    loop {
        if wide(row) + space + ellipsis <= width {
            break;
        }
        match row.last_mut() {
            Some(last) if last.kind != Kind::Program && last.text.chars().count() > 1 => {
                let keep = last.text.chars().count().saturating_sub(1);
                last.text = last.text.chars().take(keep).collect();
            }
            Some(last) if last.kind != Kind::Program => {
                row.pop();
            }
            // Only the program is left: the ellipsis goes without room.
            _ => break,
        }
    }
    row.push(Piece {
        text: ELLIPSIS.to_owned(),
        kind: Kind::Argument,
    });
}

/// Neighbouring pieces that look alike, as one.
fn merged(pieces: Vec<Piece>) -> Row {
    let mut merged: Vec<Piece> = Vec::new();
    for piece in pieces {
        match merged.last_mut() {
            Some(last) if last.kind == piece.kind && piece.kind != Kind::Program => {
                last.text.push(' ');
                last.text.push_str(&piece.text);
            }
            _ => merged.push(piece),
        }
    }
    Row { pieces: merged }
}

/// `path` as long as `fits` allows: whole, else its start and its last
/// part (`~/proje…/skagent-integration`), else the end of its last part.
#[must_use]
pub fn shortened_path(path: &str, fits: impl Fn(&str) -> bool) -> String {
    if fits(path) {
        return path.to_owned();
    }
    let last = path
        .trim_end_matches('/')
        .rfind('/')
        .and_then(|at| path.get(at..))
        .unwrap_or(path);
    let front = path.chars().count().saturating_sub(last.chars().count());
    let head = |keep: usize| {
        let start: String = path.chars().take(keep).collect();
        format!("{start}{ELLIPSIS}{last}")
    };
    let keep = longest_prefix_by(front, |keep| fits(&head(keep)));
    if keep > 0 {
        return head(keep);
    }
    // Only the end of its last part.
    let length = last.chars().count();
    let tail = |keep: usize| {
        let end: String = last.chars().skip(length.saturating_sub(keep)).collect();
        format!("{ELLIPSIS}{end}")
    };
    tail(longest_prefix_by(length, |keep| fits(&tail(keep))).max(1))
}

/// How many characters of `text`'s start `fits` takes, at most.
fn longest_prefix(text: &str, fits: impl Fn(&str) -> bool) -> usize {
    longest_prefix_by(text.chars().count(), |keep| {
        fits(&text.chars().take(keep).collect::<String>())
    })
}

/// The largest `keep` up to `most` that `fits`, by bisection; 0 for none.
fn longest_prefix_by(most: usize, fits: impl Fn(usize) -> bool) -> usize {
    let (mut low, mut high, mut best) = (1, most, 0);
    while low <= high {
        let middle = low.saturating_add(high) / 2;
        if fits(middle) {
            best = middle;
            low = middle.saturating_add(1);
        } else {
            high = middle.saturating_sub(1);
        }
    }
    best
}

fn split_at_char(text: &str, at: usize) -> (String, String) {
    (
        text.chars().take(at).collect(),
        text.chars().skip(at).collect(),
    )
}

/// The room for the slot's words: the slot less its padding, its border,
/// its glyph and the gap after it.
pub const SLOT_TEXT: f32 = CONTENT - 2. * 12. - 2. * 2. - 18. - 10.;

/// Whether `slot`'s words don't fit on one line at 15 px: two keys' names.
/// Then they are set at 13 px, on two lines if they must.
fn slot_small(slot: &Slot, measure: &impl Measure) -> bool {
    let text = match slot {
        Slot::Touch { text, .. } | Slot::Plug { text, .. } | Slot::Looking { text } => text,
        Slot::None | Slot::Pin { .. } | Slot::TryAgain | Slot::Close => {
            return false;
        }
    };
    measure.width(Run {
        text,
        style: Style::Slot { small: false },
    }) > SLOT_TEXT
}

/// How tall the card under the popup is: 0 without fingerprints or a
/// note.
#[must_use]
pub fn card_height(screen: &Screen, measure: &impl Measure) -> f32 {
    if let Some(note) = &screen.note {
        return note_height(note, measure);
    }
    if screen.card.is_empty() {
        return 0.;
    }
    let (top, _, below) = CARD_PAD;
    let hint = crate::screen::card_hint(screen.card.len(), screen.card_more);
    let hint_lines = measure
        .lines(
            &[Run {
                text: &hint,
                style: Style::Hint,
            }],
            CARD_TEXT,
        )
        .max(1);
    let mut height = top + CARD_HINT * count(hint_lines) + below;
    for fingerprint in &screen.card {
        let lines = measure
            .lines(
                &[Run {
                    text: &fingerprint.hash,
                    style: Style::Fingerprint,
                }],
                CARD_TEXT,
            )
            .max(1);
        height += CARD_LABEL + CARD_ROW_GAP + CARD_VALUE * count(lines) + CARD_ROW_GAP;
    }
    height
}

/// The runs of a note's line: words, and commands set apart.
#[must_use]
pub fn note_runs(spans: &[Span]) -> Vec<Run<'_>> {
    spans
        .iter()
        .map(|span| Run {
            text: &span.text,
            style: if span.code {
                Style::NoteCode
            } else {
                Style::NoteLine
            },
        })
        .collect()
}

/// The runs of a note's row: its bold words in the row's style, others as
/// a line's, commands set apart.
#[must_use]
pub fn note_row_runs(spans: &[Span]) -> Vec<Run<'_>> {
    spans
        .iter()
        .map(|span| Run {
            text: &span.text,
            style: if span.code {
                Style::NoteCode
            } else if span.strong {
                Style::NoteRow
            } else {
                Style::NoteLine
            },
        })
        .collect()
}

/// How many lines `runs` take on a note, one at least.
fn note_lines(runs: &[Run<'_>], measure: &impl Measure) -> f32 {
    count(measure.lines(runs, NOTE_TEXT).max(1))
}

/// How tall `note` is: its title, lines, the command to copy, its rows,
/// the divider and its foot, a row's gap between each, and its padding.
#[must_use]
pub fn note_height(note: &Note, measure: &impl Measure) -> f32 {
    let (top, _, below, _) = NOTE_PAD;
    let title: Vec<Run<'_>> = note
        .title
        .iter()
        .map(|words| Run {
            text: &words.text,
            style: Style::NoteTitle {
                strong: words.look != crate::screen::Look::Plain,
            },
        })
        .collect();
    let mut height = top + NOTE_TITLE * note_lines(&title, measure);
    for line in &note.lines {
        height += NOTE_ROW_GAP + NOTE_LINE * note_lines(&note_runs(line), measure);
    }
    if note.copy.is_some() {
        height += NOTE_ROW_GAP + NOTE_COPY_TOP + NOTE_COPY;
    }
    for row in &note.rows {
        let runs = note_row_runs(&row.spans);
        height += NOTE_ROW_GAP + NOTE_ROW_TOP + NOTE_LINE * note_lines(&runs, measure);
    }
    if !note.foot.is_empty() {
        let (above, divider, under) = NOTE_DIVIDER;
        height += NOTE_ROW_GAP + above + divider + under;
        for foot in &note.foot {
            let runs = [Run {
                text: foot,
                style: Style::NoteFoot,
            }];
            height += NOTE_ROW_GAP + NOTE_FOOT * note_lines(&runs, measure);
        }
    }
    height + below
}
