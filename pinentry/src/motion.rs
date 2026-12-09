//! How the popup moves: what changes between two screens and how far
//! along a motion is at a moment, free of any GUI code so it can be tested.
//! Every motion is a function of the time since the screen appeared.

use std::time::Duration;

use crate::fit::{BORDER, PAD_TOP, QUEUED_OFFSET, ROW_GAP, ROW_SLOT, ROW_TOP, SLOT_MARGIN, WIDTH};
use crate::screen::{Frame, Picture, RowMode, Screen, Tile};

/// How long a new screen fades in, and the square takes to round.
pub const CROSSFADE: Duration = Duration::from_millis(180);

/// How the picture gets from the screen before to this one.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Tween {
    /// It fades in where it changed.
    Fade,
    /// The large tile turns into the touch's circle, or back (design 19).
    Round {
        /// Towards the circle.
        to_circle: bool,
    },
    /// A tile of a row grows into the large picture while the others fade
    /// out (design 21): the security key plugged in, or the one touched.
    FromRow {
        /// Its slot in the row.
        index: usize,
        /// The row's slots, a `+N` tile included.
        slots: usize,
        /// The row's tiles' size.
        size: f32,
        /// Whether the row was dashed (plug one in) rather than filled.
        dashed: bool,
    },
}

/// How long a row's tile takes to become the large picture.
const FROM_ROW: Duration = Duration::from_millis(240);

impl Tween {
    /// The tween from `before` to `screen`.
    #[must_use]
    pub fn between(before: Option<&Screen>, screen: &Screen) -> Self {
        let (Some(before), Picture::One(now)) = (before, &screen.picture) else {
            return Self::Fade;
        };
        let round = |frame: Frame| matches!(frame, Frame::Ring { .. });
        match &before.picture {
            Picture::One(was)
                if was.face == now.face && was.name == now.name && was.serial == now.serial =>
            {
                match (was.frame, now.frame) {
                    (Frame::Solid, to) if round(to) => Self::Round { to_circle: true },
                    (from, Frame::Solid) if round(from) => Self::Round { to_circle: false },
                    _ => Self::Fade,
                }
            }
            Picture::Row { tiles, more, mode } => tiles
                .iter()
                .position(|tile| same_security_key(tile, now))
                .map_or(Self::Fade, |index| Self::FromRow {
                    index,
                    slots: tiles.len().saturating_add(usize::from(more.is_some())),
                    size: row_size(tiles.len(), more.is_some()),
                    dashed: *mode == RowMode::Plug,
                }),
            Picture::One(_) | Picture::Swap { .. } => Self::Fade,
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

/// Whether a row's tile and the large picture show the same security key:
/// a YubiKey by its serial, another by its name.
fn same_security_key(row: &Tile, anchor: &Tile) -> bool {
    row.face == anchor.face
        && match (&row.serial, &anchor.serial) {
            (Some(row), Some(anchor)) => row == anchor,
            (None, None) => row.name.is_some() && row.name == anchor.name,
            _ => false,
        }
}

/// The size of a row's tiles: 72 for two, 64 for three or a `+N`.
#[must_use]
pub fn row_size(tiles: usize, more: bool) -> f32 {
    if tiles > 2 || more { 64. } else { 72. }
}

/// Where and how the large picture is drawn at a moment of its tween.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pose {
    /// 0 for the rounded square, 1 for the circle.
    pub round: f32,
    /// The square's side.
    pub side: f32,
    /// How far it is from where it ends up, across and down.
    pub offset: (f32, f32),
    /// How much has come in of what is new: the ring, the pulses, the badge,
    /// the name.
    pub shown: f32,
    /// How much is left of a dashed outline: a security key plugged in.
    pub dashes: f32,
}

impl Pose {
    /// The large picture of `tile`, `size` wide when still, `progress`
    /// through `tween`.
    #[must_use]
    pub fn of(tile: &Tile, size: f32, tween: Tween, progress: f32, queued: bool) -> Self {
        let circle = matches!(tile.frame, Frame::Ring { .. });
        let still = Self {
            round: if circle { 1. } else { 0. },
            side: size,
            offset: (0., 0.),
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
                slots,
                size: from,
                dashed,
            } => {
                // Centres, from the top left of the card's inside.
                let middle = WIDTH / 2. - BORDER;
                let row = f32::from(u16::try_from(slots).unwrap_or(u16::MAX));
                let place = f32::from(u16::try_from(index).unwrap_or(u16::MAX));
                let width = row * ROW_SLOT + (row - 1.) * ROW_GAP;
                let was = (
                    middle - width / 2. + place * (ROW_SLOT + ROW_GAP) + ROW_SLOT / 2.,
                    PAD_TOP + if queued { QUEUED_OFFSET } else { 0. } + ROW_TOP + from / 2.,
                );
                let slot = size + SLOT_MARGIN;
                let now = (middle, PAD_TOP + slot / 2.);
                let left = 1. - progress;
                Self {
                    round: if circle { progress } else { 0. },
                    side: from + (size - from) * progress,
                    offset: ((was.0 - now.0) * left, (was.1 - now.1) * left),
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
