//! The fuse: a wait for a security key, burning down the dashed outline of
//! the Plug slot (design v7.1). Where the burning end is, which dashes burnt
//! and what the time says, without GPUI: the popup draws it, the tests check
//! it.
//!
//! The outline is the slot's rounded rectangle, stroked inside its edge. It
//! starts at the top centre and runs clockwise; what burnt grows from the
//! start. The dashes stay where they are, only their colour changes.

use std::time::Duration;

/// The slot's width.
pub const WIDTH: f32 = 312.;
/// The slot's height.
pub const HEIGHT: f32 = 52.;
/// The slot's corner radius.
pub const RADIUS: f32 = 15.;
/// The outline's width, inside the slot's edge.
pub const STROKE: f32 = 2.;
/// A dash.
pub const DASH: f32 = 6.;
/// The gap after a dash.
pub const GAP: f32 = 5.;
/// The last seconds, drawn in the fuse's end colour.
pub const ENDING: Duration = Duration::from_secs(10);
/// How often the fuse is drawn anew: it moves a few pixels a second.
pub const TICK: Duration = Duration::from_millis(125);

/// Straight pieces a quarter circle is drawn with.
const ARC_STEPS: u16 = 8;

/// A point in the slot, in design pixels from its top left corner.
pub type Point = (f32, f32);

/// A stretch of the outline, from and to a distance along it.
pub type Stretch = (f32, f32);

/// The dashes of an outline, split where it burnt.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Split {
    /// The dashes, or parts of them, that burnt.
    pub burnt: Vec<Stretch>,
    /// Those still to burn.
    pub left: Vec<Stretch>,
}

/// What is left of a wait that had `left` when its state came, `since`
/// then.
#[must_use]
pub fn left(left: Duration, since: Duration) -> Duration {
    left.saturating_sub(since)
}

/// How much of the fuse burnt, 0 to 1: none with all of `total` left, all
/// with nothing left.
#[must_use]
pub fn burnt(total: Duration, left: Duration) -> f32 {
    if total.is_zero() {
        return 1.;
    }
    let burnt = 1. - left.as_secs_f32() / total.as_secs_f32();
    burnt.clamp(0., 1.)
}

/// Whether the wait is in its last seconds.
#[must_use]
pub fn ending(left: Duration) -> bool {
    left <= ENDING
}

/// The whole seconds the time shows: up, so it says `1 s` until nothing is
/// left.
fn seconds(left: Duration) -> u64 {
    let whole = left.as_secs();
    if left.subsec_nanos() > 0 {
        whole.saturating_add(1)
    } else {
        whole
    }
}

/// The time on the outline: `1:58` from a minute up, `45 s` below.
#[must_use]
pub fn label(left: Duration) -> String {
    let seconds = seconds(left);
    if seconds >= 60 {
        format!("{}:{:02}", seconds / 60, seconds % 60)
    } else {
        format!("{seconds}\u{a0}s")
    }
}

/// The time for a screen reader: `1 minute 58 seconds`.
#[must_use]
pub fn spoken(left: Duration) -> String {
    let seconds = seconds(left);
    let (minutes, seconds) = (seconds / 60, seconds % 60);
    let unit = |count: u64, one: &str| match count {
        1 => format!("1 {one}"),
        count => format!("{count} {one}s"),
    };
    let mut said = Vec::new();
    if minutes > 0 {
        said.push(unit(minutes, "minute"));
    }
    if seconds > 0 || minutes == 0 {
        said.push(unit(seconds, "second"));
    }
    said.join(" ")
}

/// One piece of the outline: a straight edge or a quarter circle.
#[derive(Debug, Clone, Copy)]
enum Piece {
    Line {
        from: Point,
        to: Point,
    },
    /// A quarter circle around `center`, from `start` (radians, 0 at 3
    /// o'clock, clockwise on the screen) a quarter turn on.
    Arc {
        center: Point,
        start: f32,
    },
}

impl Piece {
    fn length(self, radius: f32) -> f32 {
        match self {
            Self::Line { from, to } => (to.0 - from.0).hypot(to.1 - from.1),
            Self::Arc { .. } => radius * std::f32::consts::FRAC_PI_2,
        }
    }

    /// The point `along` the piece, of its `length`.
    fn at(self, along: f32, length: f32, radius: f32) -> Point {
        let t = if length > 0. {
            (along / length).clamp(0., 1.)
        } else {
            0.
        };
        match self {
            Self::Line { from, to } => (from.0 + (to.0 - from.0) * t, from.1 + (to.1 - from.1) * t),
            Self::Arc { center, start } => {
                let angle = start + std::f32::consts::FRAC_PI_2 * t;
                (
                    center.0 + radius * angle.cos(),
                    center.1 + radius * angle.sin(),
                )
            }
        }
    }
}

/// The outline the fuse burns along: the middle of the stroke.
#[derive(Debug, Clone)]
pub struct Outline {
    pieces: Vec<Piece>,
    radius: f32,
}

impl Default for Outline {
    fn default() -> Self {
        Self::new(WIDTH, HEIGHT, RADIUS, STROKE)
    }
}

impl Outline {
    /// The outline of a `width` × `height` slot with corners of `radius`,
    /// stroked `stroke` wide inside its edge.
    #[must_use]
    pub fn new(width: f32, height: f32, radius: f32, stroke: f32) -> Self {
        let inset = stroke / 2.;
        let radius = (radius - inset).max(0.);
        let (left, top) = (inset, inset);
        let (right, bottom) = (width - inset, height - inset);
        let centre = width / 2.;
        let half_pi = std::f32::consts::FRAC_PI_2;
        let pi = std::f32::consts::PI;
        let pieces = vec![
            Piece::Line {
                from: (centre, top),
                to: (right - radius, top),
            },
            Piece::Arc {
                center: (right - radius, top + radius),
                start: -half_pi,
            },
            Piece::Line {
                from: (right, top + radius),
                to: (right, bottom - radius),
            },
            Piece::Arc {
                center: (right - radius, bottom - radius),
                start: 0.,
            },
            Piece::Line {
                from: (right - radius, bottom),
                to: (left + radius, bottom),
            },
            Piece::Arc {
                center: (left + radius, bottom - radius),
                start: half_pi,
            },
            Piece::Line {
                from: (left, bottom - radius),
                to: (left, top + radius),
            },
            Piece::Arc {
                center: (left + radius, top + radius),
                start: pi,
            },
            Piece::Line {
                from: (left + radius, top),
                to: (centre, top),
            },
        ];
        Self { pieces, radius }
    }

    /// How long the outline is.
    #[must_use]
    pub fn length(&self) -> f32 {
        self.pieces
            .iter()
            .map(|piece| piece.length(self.radius))
            .sum()
    }

    /// The point `distance` along the outline from the top centre,
    /// clockwise. Beyond either end: that end.
    #[must_use]
    pub fn point(&self, distance: f32) -> Point {
        let mut rest = distance.max(0.);
        for piece in &self.pieces {
            let length = piece.length(self.radius);
            if rest <= length {
                return piece.at(rest, length, self.radius);
            }
            rest -= length;
        }
        self.pieces.last().map_or((0., 0.), |piece| {
            let length = piece.length(self.radius);
            piece.at(length, length, self.radius)
        })
    }

    /// The points from `from` to `to` along the outline: the ends, and
    /// enough between them that a corner reads round.
    #[must_use]
    pub fn polyline(&self, from: f32, to: f32) -> Vec<Point> {
        let mut points = vec![self.point(from)];
        let mut start = 0.;
        for piece in &self.pieces {
            let length = piece.length(self.radius);
            let end = start + length;
            if let Piece::Arc { .. } = piece {
                for step in 1..ARC_STEPS {
                    let at = start + length * f32::from(step) / f32::from(ARC_STEPS);
                    if at > from && at < to {
                        points.push(piece.at(at - start, length, self.radius));
                    }
                }
            }
            if end > from && end < to {
                points.push(piece.at(length, length, self.radius));
            }
            start = end;
        }
        points.push(self.point(to));
        points
    }

    /// The dashes, as stretches along the outline from its start: a dash,
    /// a gap, and so on, the last cut where the outline ends.
    #[must_use]
    pub fn dashes(&self) -> Vec<Stretch> {
        let length = self.length();
        let mut dashes = Vec::new();
        let mut start = 0.;
        while start < length {
            dashes.push((start, (start + DASH).min(length)));
            start += DASH + GAP;
        }
        dashes
    }
}

/// The dashes of `outline` split where `burnt` of it (0 to 1) burnt. A
/// dash the burning end is in goes in part to each side.
#[must_use]
pub fn split(outline: &Outline, burnt: f32) -> Split {
    let at = outline.length() * burnt.clamp(0., 1.);
    let mut split = Split::default();
    for (start, end) in outline.dashes() {
        if end <= at {
            split.burnt.push((start, end));
        } else if start >= at {
            split.left.push((start, end));
        } else {
            split.burnt.push((start, at));
            split.left.push((at, end));
        }
    }
    split
}
