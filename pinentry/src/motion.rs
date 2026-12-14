//! How the popup moves: what changes between two screens and how far
//! along a motion is at a moment, free of any GUI code so it can be tested.
//! Every motion is a function of the time since the screen appeared.
//!
//! The headline, the command and the slot never move between screens: what
//! changed fades in where it is. Only the picture moves: the tile becomes
//! the touch's circle and back, and a security key picked out of a row
//! grows into the one picture.

use std::time::Duration;

use crate::fit::{SMALL_TILE, TILE, TILE_GAP};
use crate::screen::{Face, Frame, Picture, Screen};

/// How long a new screen fades in, and the tile takes to round.
pub const CROSSFADE: Duration = Duration::from_millis(180);

/// How long a row's tile takes to become the one picture.
const FROM_ROW: Duration = Duration::from_millis(240);

/// How the picture gets from the screen before to this one.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Tween {
    /// It fades in where it changed.
    Fade,
    /// The tile turns into the touch's circle, or back.
    Round {
        /// Towards the circle.
        to_circle: bool,
    },
    /// A tile of a row grows into the one picture while the others fade
    /// out: the security key plugged in, or the one touched.
    FromRow {
        /// Its place in the row.
        index: usize,
        /// The row's tiles, a `+N` tile included.
        tiles: usize,
        /// Whether the row was dashed (plug one in) rather than filled.
        dashed: bool,
    },
}

impl Tween {
    /// The tween from `before` to `screen`.
    #[must_use]
    pub fn between(before: Option<&Screen>, screen: &Screen) -> Self {
        let (Some(before), Picture::One(now)) = (before, &screen.picture) else {
            return Self::Fade;
        };
        let round = |frame: Frame| matches!(frame, Frame::Ring { .. });
        match &before.picture {
            Picture::One(was) if was.face == now.face => match (round(was.frame), round(now.frame))
            {
                (false, true) => Self::Round { to_circle: true },
                (true, false) => Self::Round { to_circle: false },
                _ => Self::Fade,
            },
            Picture::Several {
                faces,
                more,
                dashed,
            } => {
                // An emoji tells a security key apart; two drawings don't.
                let picked = |face: &Face| matches!(face, Face::Emoji(_)) && *face == now.face;
                faces
                    .iter()
                    .position(picked)
                    .map_or(Self::Fade, |index| Self::FromRow {
                        index,
                        tiles: faces.len().saturating_add(usize::from(*more > 0)),
                        dashed: *dashed,
                    })
            }
            Picture::One(_) => Self::Fade,
        }
    }

    /// How far along it is, from 0 to 1.
    #[must_use]
    pub fn progress(self, elapsed: Duration) -> f32 {
        match self {
            Self::Fade => 1.,
            Self::Round { .. } => ease_in_out(fraction(elapsed, CROSSFADE)),
            Self::FromRow { .. } => ease_in_out(fraction(elapsed, FROM_ROW)),
        }
    }
}

/// Where the middle of tile `index` of a row of `tiles` is, across, from
/// the middle of the picture's box.
#[must_use]
pub fn row_offset(index: usize, tiles: usize) -> f32 {
    let at = |count: usize| f32::from(u16::try_from(count).unwrap_or(u16::MAX));
    let width = at(tiles) * SMALL_TILE + (at(tiles) - 1.).max(0.) * TILE_GAP;
    -width / 2. + at(index) * (SMALL_TILE + TILE_GAP) + SMALL_TILE / 2.
}

/// How the one picture is drawn at a moment of its tween.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pose {
    /// 0 for the rounded tile, 1 for the circle.
    pub round: f32,
    /// The tile's width.
    pub width: f32,
    /// How far it is from where it ends up, across.
    pub offset: f32,
    /// How much has come in of what is new: the ring, the badge.
    pub shown: f32,
    /// How much is left of a dashed outline: a security key plugged in.
    pub dashes: f32,
}

impl Pose {
    /// The picture `progress` through `tween`, ending as `frame` frames it.
    #[must_use]
    pub fn of(frame: Frame, tween: Tween, progress: f32) -> Self {
        let circle = matches!(frame, Frame::Ring { .. });
        let still = Self {
            round: if circle { 1. } else { 0. },
            width: TILE,
            offset: 0.,
            shown: 1.,
            dashes: 0.,
        };
        match tween {
            Tween::Fade => still,
            Tween::Round { to_circle } => Self {
                round: if to_circle { progress } else { 1. - progress },
                shown: if to_circle { progress } else { 1. },
                ..still
            },
            Tween::FromRow {
                index,
                tiles,
                dashed,
            } => {
                let left = 1. - progress;
                Self {
                    round: if circle { progress } else { 0. },
                    width: SMALL_TILE + (TILE - SMALL_TILE) * progress,
                    offset: row_offset(index, tiles) * left,
                    shown: progress,
                    dashes: if dashed { left } else { 0. },
                }
            }
        }
    }
}

/// Progress of `elapsed` through `duration`, from 0 to 1.
#[must_use]
pub fn fraction(elapsed: Duration, duration: Duration) -> f32 {
    if duration.is_zero() {
        return 1.;
    }
    (elapsed.as_secs_f32() / duration.as_secs_f32()).clamp(0., 1.)
}

/// Phase of a repeating motion, from 0 to 1.
#[must_use]
pub fn phase(elapsed: Duration, period: Duration, offset: Duration) -> f32 {
    let period = period.as_secs_f32();
    if period <= 0. {
        return 0.;
    }
    ((elapsed.as_secs_f32() + offset.as_secs_f32()) % period) / period
}

/// Fast, then slow.
#[must_use]
pub fn ease_out(t: f32) -> f32 {
    1. - (1. - t).powi(3)
}

/// Slow, fast, slow.
#[must_use]
pub fn ease_in_out(t: f32) -> f32 {
    if t < 0.5 {
        4. * t * t * t
    } else {
        1. - (-2. * t + 2.).powi(3) / 2.
    }
}
