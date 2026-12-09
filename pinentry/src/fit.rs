//! How much of a [`Screen`] fits the window, by design v6's rules: a value
//! first takes a second line in its chip, then gives way by its kind (a
//! host keeps its last two labels, a path its last part, a command its
//! start), and if the screen is still too tall, whole parts give way in a
//! fixed order: who asks, the title's second line, the picture's size.
//!
//! Text is measured through [`Measure`]: the popup measures with the fonts
//! it draws with, tests with a fixed width per character. Sizes are design
//! pixels; the window is [`WIDTH`] × [`HEIGHT`] whatever the scale, which
//! the popup applies to everything, and to what it measures.

use std::borrow::Cow;

use crate::screen::{Body, Cut, Extra, Fact, FactKind, Icon, Look, Part, Picture, Screen};

/// The window's size, the same for every state.
pub const WIDTH: f32 = 360.;
/// The window's height.
pub const HEIGHT: f32 = 400.;

/// Padding of the window: above, at the sides, below.
pub const PAD_TOP: f32 = 20.;
/// At the sides.
pub const PAD_X: f32 = 24.;
/// Below.
pub const PAD_BOTTOM: f32 = 20.;

/// The card's border, inside the window.
pub const BORDER: f32 = 1.;

/// The width of the text column: the window less its border and padding.
pub const COLUMN: f32 = WIDTH - 2. * (BORDER + PAD_X);

/// A row of security keys moves down this much while the queue pill shows.
pub const QUEUED_OFFSET: f32 = 22.;

/// The tile's size as designed.
pub const TILE: f32 = 88.;
/// The tile when the screen needs room.
pub const TILE_SMALLER: f32 = 72.;
/// The tile when it needs more, at a large scale.
pub const TILE_SMALLEST: f32 = 56.;

/// Room around the large picture in its slot.
pub const SLOT_MARGIN: f32 = 24.;

/// Room above a row of security keys.
pub const ROW_TOP: f32 = 12.;
/// A slot of a row: the tile, its name or serial, and the SSH keys it
/// holds.
pub const ROW_SLOT: f32 = 84.;
/// The gap between a row's slots.
pub const ROW_GAP: f32 = 10.;

/// A row of security keys with their names.
pub const ROW_HEIGHT: f32 = 132.;

/// Gaps between the parts, from the top.
pub const GAP_NAME: f32 = 6.;
/// Between the name and the title.
pub const GAP_TITLE: f32 = 8.;
/// Between the title and the facts.
pub const GAP_FACTS: f32 = 12.;
/// Between facts.
pub const GAP_FACT: f32 = 4.;
/// Between the facts and the status.
pub const GAP_STATUS: f32 = 10.;
/// Between the status and what goes with it.
pub const GAP_EXTRA: f32 = 6.;
/// Above the element at the bottom.
pub const GAP_BODY: f32 = 10.;

/// Line heights.
pub const LINE_NAME: f32 = 16.;
/// The serial under a name.
pub const LINE_SERIAL: f32 = 14.;
/// The title.
pub const LINE_TITLE: f32 = 24.;
/// The status.
pub const LINE_STATUS: f32 = 18.;

/// A chip's inner width: the column less its padding, icon and gap.
pub const CHIP_TEXT: f32 = COLUMN - 2. * 10. - 14. - 8.;

/// Heights of the element at the bottom.
const FIELD: f32 = 52.;
/// The command to copy.
pub const COMMAND: f32 = 44.;
/// The Try again button.
const BUTTON: f32 = 44.;
/// The loaded keys' tiles.
const KEY_TILES: f32 = 32.;
/// The tries dots with their caption.
const TRIES: f32 = 7. + 4. + 16.;
/// The closing line.
const CLOSING: f32 = 8. + 3.;

/// Fewest characters a value keeps when it is cut, by kind.
const MIN_KEEP: usize = 8;

/// How a run of text is drawn, for measuring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// 19/600.
    Title,
    /// 12/500, the security key's name.
    Name,
    /// 11/500, a name under a tile in a row.
    RowName,
    /// 13/500, the status.
    Status,
    /// A part of a chip: what is allowed (15) or the rest (13), and how it
    /// looks.
    Chip {
        /// Of the tinted chip.
        target: bool,
        /// Its look.
        look: Look,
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
}

/// What fits of a screen.
#[derive(Debug, Clone, PartialEq)]
pub struct Fitted {
    /// The screen, its facts cut and those that gave way gone.
    pub screen: Screen,
    /// How many lines each fact may take, in order.
    pub fact_lines: Vec<usize>,
    /// How many lines the title may take.
    pub title_lines: usize,
    /// The tile's size.
    pub tile: f32,
    /// Whether who asks gave way.
    pub dropped_requester: bool,
    /// Whether the neutral facts gave way.
    pub dropped_neutral: bool,
}

/// What can give way when a screen is too tall, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Requester,
    TitleOneLine,
    Tile72,
    ChipsOneLine,
    Tile56,
    Neutral,
}

const STEPS: [Step; 6] = [
    Step::Requester,
    Step::TitleOneLine,
    Step::Tile72,
    Step::ChipsOneLine,
    Step::Tile56,
    Step::Neutral,
];

/// What of `screen` fits, measured by `measure`. `queued`: whether the
/// queue pill shows.
#[must_use]
pub fn fit(screen: &Screen, measure: &impl Measure, queued: bool) -> Fitted {
    let mut taken: Vec<Step> = Vec::new();
    loop {
        let fitted = layout(screen, measure, &taken);
        if height(&fitted, measure, queued) <= HEIGHT {
            return fitted;
        }
        match STEPS.iter().find(|step| !taken.contains(step)) {
            Some(step) => taken.push(*step),
            None => return fitted,
        }
    }
}

/// `screen` with `taken` given way.
fn layout(screen: &Screen, measure: &impl Measure, taken: &[Step]) -> Fitted {
    let one_line = taken.contains(&Step::ChipsOneLine);
    let dropped_requester =
        taken.contains(&Step::Requester) && screen.facts.iter().any(is_requester);
    let dropped_neutral = taken.contains(&Step::Neutral)
        && screen
            .facts
            .iter()
            .any(|fact| fact.kind == FactKind::Neutral);
    let mut facts = Vec::new();
    let mut fact_lines = Vec::new();
    for fact in &screen.facts {
        if (dropped_requester && is_requester(fact))
            || (dropped_neutral && fact.kind == FactKind::Neutral)
        {
            continue;
        }
        let max = if one_line { 1 } else { fact.kind.max_lines() };
        let (cut, lines) = fit_fact(fact, measure, max);
        facts.push(cut);
        fact_lines.push(lines);
    }
    let tile = if taken.contains(&Step::Tile56) {
        TILE_SMALLEST
    } else if taken.contains(&Step::Tile72) {
        TILE_SMALLER
    } else {
        TILE
    };
    Fitted {
        screen: Screen {
            facts,
            ..screen.clone()
        },
        fact_lines,
        title_lines: if taken.contains(&Step::TitleOneLine) {
            1
        } else {
            2
        },
        tile,
        dropped_requester,
        dropped_neutral,
    }
}

fn is_requester(fact: &Fact) -> bool {
    fact.kind == FactKind::Claim && fact.icon == Icon::Window
}

/// How tall `fitted` is, in design pixels, with its bottom element and the
/// padding.
#[must_use]
pub fn height(fitted: &Fitted, measure: &impl Measure, queued: bool) -> f32 {
    let screen = &fitted.screen;
    let mut total = BORDER + PAD_TOP;
    match &screen.picture {
        Picture::One(tile) => {
            total += fitted.tile + SLOT_MARGIN;
            if let Some(name) = &tile.name {
                let lines = measure
                    .lines(
                        &[Run {
                            text: name,
                            style: Style::Name,
                        }],
                        COLUMN,
                    )
                    .clamp(1, 2);
                total += GAP_NAME + LINE_NAME * lines_f32(lines);
            }
            if tile.serial.is_some() {
                total += LINE_SERIAL;
            }
        }
        Picture::Row { .. } | Picture::Swap { .. } => {
            total += ROW_HEIGHT;
            if queued {
                total += QUEUED_OFFSET;
            }
        }
    }
    let title = measure
        .lines(
            &[Run {
                text: &screen.title,
                style: Style::Title,
            }],
            COLUMN,
        )
        .clamp(1, fitted.title_lines);
    total += GAP_TITLE + LINE_TITLE * lines_f32(title);
    if !screen.facts.is_empty() {
        total += GAP_FACTS;
        for (index, (fact, lines)) in screen.facts.iter().zip(&fitted.fact_lines).enumerate() {
            if index > 0 {
                total += GAP_FACT;
            }
            total += chip_height(fact.kind, *lines);
        }
    }
    if let Some(status) = &screen.status {
        let lines = measure
            .lines(
                &[Run {
                    text: &status.text,
                    style: Style::Status,
                }],
                COLUMN,
            )
            .clamp(1, 2);
        total += GAP_STATUS + LINE_STATUS * lines_f32(lines);
        total += match status.extra {
            Extra::None => 0.,
            Extra::Tries(_) => GAP_EXTRA + TRIES,
            Extra::Closing(_) => CLOSING,
        };
    }
    total += match screen.body {
        Body::Empty => 0.,
        Body::Pin { .. } => GAP_BODY + FIELD,
        Body::Command(_) => GAP_BODY + COMMAND,
        Body::TryAgain => GAP_BODY + BUTTON,
        Body::Tiles { .. } => GAP_FACTS + KEY_TILES,
    };
    total + PAD_BOTTOM + BORDER
}

fn lines_f32(lines: usize) -> f32 {
    u16::try_from(lines).map_or(f32::MAX, f32::from)
}

/// A chip's height with `lines` lines.
#[must_use]
pub fn chip_height(kind: FactKind, lines: usize) -> f32 {
    let (one, two) = match kind {
        FactKind::Target | FactKind::Warning => (30., 50.),
        FactKind::Neutral | FactKind::Claim | FactKind::File => (26., 44.),
    };
    if lines > 1 { two } else { one }
}

/// `fact` cut to `max` lines: first its droppable parts go, lowest first,
/// then its values give way by their kind, a program's name last. A host
/// breaks at its dots, or where Unicode says if only that way it fits
/// whole. Returns the fact as it is drawn (see [`shown`]) and how many
/// lines it takes.
#[must_use]
pub fn fit_fact(fact: &Fact, measure: &impl Measure, max: usize) -> (Fact, usize) {
    let target = matches!(fact.kind, FactKind::Target | FactKind::Warning);
    let lines_as = |parts: &[Part], breaks: Breaks| {
        let texts: Vec<Cow<'_, str>> = parts.iter().map(|part| shown(part, breaks)).collect();
        let runs: Vec<Run<'_>> = parts
            .iter()
            .zip(&texts)
            .map(|(part, text)| Run {
                text,
                style: Style::Chip {
                    target,
                    look: part.look,
                },
            })
            .collect();
        measure.lines(&runs, CHIP_TEXT).max(1)
    };
    let lines = |parts: &[Part]| lines_as(parts, Breaks::Dots);
    let drawn = |parts: &[Part], breaks: Breaks| Fact {
        parts: parts
            .iter()
            .map(|part| Part {
                text: shown(part, breaks).into_owned(),
                ..part.clone()
            })
            .collect(),
        ..fact.clone()
    };
    // Whole, if it fits either way of breaking.
    let whole = |parts: &[Part]| {
        [Breaks::Dots, Breaks::Unicode]
            .into_iter()
            .find_map(|breaks| {
                let taken = lines_as(parts, breaks);
                (taken <= max).then(|| (drawn(parts, breaks), taken))
            })
    };
    let mut parts = fact.parts.clone();
    if let Some(fitted) = whole(&parts) {
        return fitted;
    }
    let mut drops: Vec<u8> = parts
        .iter()
        .filter_map(|part| match part.cut {
            Cut::Drop(order) => Some(order),
            _ => None,
        })
        .collect();
    drops.sort_unstable();
    drops.dedup();
    for order in drops {
        parts.retain(|part| part.cut != Cut::Drop(order));
        if let Some(fitted) = whole(&parts) {
            return fitted;
        }
    }
    // Values by their kind, a program's name last.
    let mut order: Vec<usize> = (0..parts.len())
        .filter(|index| {
            parts.get(*index).is_some_and(|part| {
                matches!(part.cut, Cut::Host | Cut::Path | Cut::Command | Cut::Own)
            })
        })
        .collect();
    order.extend((0..parts.len()).filter(|index| {
        parts
            .get(*index)
            .is_some_and(|part| part.cut == Cut::Program)
    }));
    for index in order {
        let Some(whole) = parts.get(index).map(|part| part.text.clone()) else {
            continue;
        };
        let Some(cut) = parts.get(index).map(|part| part.cut) else {
            continue;
        };
        let longest = whole.chars().count();
        // The longest kept length that fits, by bisection.
        let (mut low, mut high) = (MIN_KEEP.min(longest), longest);
        let mut best = low;
        while low <= high {
            let middle = low.saturating_add(high) / 2;
            if let Some(part) = parts.get_mut(index) {
                part.text = cut_value(&whole, cut, middle);
            }
            if lines(&parts) <= max {
                best = middle;
                low = middle.saturating_add(1);
            } else if middle == 0 {
                break;
            } else {
                high = middle.saturating_sub(1);
            }
        }
        if let Some(part) = parts.get_mut(index) {
            part.text = cut_value(&whole, cut, best);
        }
        if lines(&parts) <= max {
            break;
        }
    }
    let taken = lines(&parts).min(max);
    (drawn(&parts, Breaks::Dots), taken)
}

/// A word joiner: no line breaks before or after it. Drawn as nothing.
const WORD_JOINER: char = '\u{2060}';
/// A line may break after it. Drawn as nothing.
const ZERO_WIDTH_SPACE: char = '\u{200b}';

/// Where a host's lines may break.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breaks {
    /// At its dots but the last, never at its hyphens: `bastion.` /
    /// `eu-central-1.…` rather than `bastion.eu-` / `central-1.…`, which is
    /// how Unicode's line breaking has it, and never between the last two
    /// labels.
    Dots,
    /// As Unicode has it: for a host that fits whole only that way.
    Unicode,
}

/// `part`'s text as it is drawn and measured, its lines breaking as
/// `breaks` says. Only a host's change.
#[must_use]
pub fn shown(part: &Part, breaks: Breaks) -> Cow<'_, str> {
    if part.cut != Cut::Host || breaks == Breaks::Unicode || !part.text.contains(['.', '-']) {
        return Cow::Borrowed(&part.text);
    }
    // The last two labels stay together, as when a host is cut: whose it
    // is reads on one line.
    let last_dot = part.text.rfind('.');
    let mut text = String::with_capacity(part.text.len().saturating_mul(2));
    for (at, character) in part.text.char_indices() {
        text.push(character);
        match character {
            '-' => text.push(WORD_JOINER),
            '.' if Some(at) != last_dot => text.push(ZERO_WIDTH_SPACE),
            _ => {}
        }
    }
    Cow::Owned(text)
}

/// `value` cut by `cut` to about `keep` characters (and an ellipsis).
/// Whole if it is that short already.
#[must_use]
pub fn cut_value(value: &str, cut: Cut, keep: usize) -> String {
    if value.chars().count() <= keep {
        return value.to_owned();
    }
    match cut {
        Cut::Host => cut_host(value, keep),
        Cut::Path => cut_path(value, keep),
        Cut::Keep | Cut::Drop(_) => value.to_owned(),
        Cut::Command | Cut::Own | Cut::Program => cut_end(value, keep),
    }
}

/// The first `keep` characters and `…`.
fn cut_end(value: &str, keep: usize) -> String {
    let kept: String = value.chars().take(keep.max(1)).collect();
    format!("{}…", kept.trim_end())
}

/// The last `keep` characters after `…`.
fn cut_start(value: &str, keep: usize) -> String {
    let count = value.chars().count();
    let kept: String = value
        .chars()
        .skip(count.saturating_sub(keep.max(1)))
        .collect();
    format!("…{kept}")
}

/// A host name by whole labels: the first that fit, `…`, the last two
/// (whose it is). A cut can't leave something that reads like another
/// domain.
fn cut_host(host: &str, keep: usize) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    let Some(split) = labels.len().checked_sub(2).filter(|split| *split > 0) else {
        return cut_end(host, keep);
    };
    let (front, back) = labels.split_at(split);
    let tail = back.join(".");
    let room = keep.saturating_sub(tail.chars().count().saturating_add(1));
    let mut head = String::new();
    for label in front {
        let longer = if head.is_empty() {
            (*label).to_owned()
        } else {
            format!("{head}.{label}")
        };
        if longer.chars().count() > room {
            break;
        }
        head = longer;
    }
    if head.is_empty() {
        let first = front.first().copied().unwrap_or_default();
        head = first.chars().take(room.max(1)).collect();
    }
    format!("{head}…{tail}")
}

/// A path that keeps its last part (the repository, the file) and as much
/// of its start as fits.
fn cut_path(path: &str, keep: usize) -> String {
    let last = path
        .rfind('/')
        .map_or(path, |at| path.get(at..).unwrap_or(path));
    let last_count = last.chars().count();
    if keep <= last_count {
        return cut_start(path, keep);
    }
    let front: String = path.chars().take(keep.saturating_sub(last_count)).collect();
    format!("{front}…{last}")
}
