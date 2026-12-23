//! The colours, fonts and size the popup is drawn with: design v7.1's presets,
//! or what the agent's configuration made of them (`skagent_popup::style`).

use std::sync::Arc;

use gpui::{FontFeatures, Hsla, Pixels, Rgba, SharedString, px, rgba};
use skagent_popup::style::{Appearance, Color, Palette, Rule, SCALE_PERCENT, Style, Token};

/// The design's font for text, bundled with the package.
pub const DESIGN_FONT: &str = "Inter";

/// The design's font for commands and fingerprints, bundled with the package.
pub const DESIGN_MONO: &str = "JetBrains Mono";

/// A control under the pointer, or held down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shade {
    /// Under the pointer.
    Hovered,
    /// Pressed: a step further.
    Pressed,
}

/// Light or dark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The light theme.
    Light,
    /// The dark theme.
    Dark,
}

impl Mode {
    /// The mode `appearance` forces, if it does.
    #[must_use]
    pub const fn forced_by(appearance: Appearance) -> Option<Self> {
        match appearance {
            Appearance::System => None,
            Appearance::Light => Some(Self::Light),
            Appearance::Dark => Some(Self::Dark),
        }
    }
}

/// The font families to draw with: the configured ones where the system
/// has them, else the design's (see [`crate::fonts::available`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fonts {
    /// For text.
    pub text: SharedString,
    /// For commands and fingerprints.
    pub mono: SharedString,
}

impl Default for Fonts {
    fn default() -> Self {
        Self {
            text: DESIGN_FONT.into(),
            mono: DESIGN_MONO.into(),
        }
    }
}

/// Every colour the popup uses, its fonts and its size.
#[derive(Debug, Clone)]
pub struct Theme {
    /// Light or dark.
    pub mode: Mode,
    /// `surface`.
    pub surface: Hsla,
    /// `text`.
    pub text: Hsla,
    /// `accent`.
    pub accent: Hsla,
    /// `success`.
    pub success: Hsla,
    /// `warning`.
    pub warning: Hsla,
    /// `error`.
    pub error: Hsla,
    /// `secondary-text`.
    pub text_secondary: Hsla,
    /// `muted-text`.
    pub text_muted: Hsla,
    /// `faint-text`.
    pub text_faint: Hsla,
    /// `message-text`.
    pub message_text: Hsla,
    /// `placeholder`.
    pub placeholder: Hsla,
    /// `border`.
    pub border: Hsla,
    /// `field`.
    pub field: Hsla,
    /// `field-error`.
    pub field_error: Hsla,
    /// `field-warning`.
    pub field_warning: Hsla,
    /// `field-active`.
    pub field_active: Hsla,
    /// `field-border`.
    pub field_border: Hsla,
    /// `pressed`.
    pub pressed: Hsla,
    /// `on-accent`.
    pub on_accent: Hsla,
    /// `on-success`.
    pub on_success: Hsla,
    /// `on-warning`.
    pub on_warning: Hsla,
    /// Ink selected for the actual error fill, not for the accent.
    pub on_error: Hsla,
    /// `avatar`.
    pub avatar: Hsla,
    /// `avatar-missing`.
    pub avatar_missing: Hsla,
    /// `device`.
    pub device: Hsla,
    /// `ring-track`.
    pub ring_track: Hsla,
    /// `ring-close`.
    pub ring_close: Hsla,
    /// `ring-close-track`.
    pub ring_close_track: Hsla,
    /// `fuse`.
    pub fuse: Hsla,
    /// `fuse-track`.
    pub fuse_track: Hsla,
    /// `fuse-end`.
    pub fuse_end: Hsla,
    /// `chip`.
    pub chip: Hsla,
    /// `chip-warning`.
    pub chip_warning: Hsla,
    /// `card`.
    pub card: Hsla,
    /// `card-border`.
    pub card_border: Hsla,
    /// `card-line`.
    pub card_line: Hsla,
    /// `card-line-soft`.
    pub card_line_soft: Hsla,
    /// `mark`.
    pub mark: Hsla,
    /// `mark-text`.
    pub mark_text: Hsla,
    /// `accent-text`.
    pub accent_text: Hsla,
    /// `warning-text`.
    pub warning_text: Hsla,
    /// `error-text`.
    pub error_text: Hsla,
    /// `success-text`.
    pub success_text: Hsla,
    /// The font family for text.
    pub font: SharedString,
    /// Its OpenType features.
    pub font_features: FontFeatures,
    /// The font family for commands and fingerprints.
    pub mono: SharedString,
    /// Its OpenType features.
    pub mono_features: FontFeatures,
    /// The popup's size relative to the design's.
    pub scale: f32,
}

fn hsla(color: Color) -> Hsla {
    Hsla::from(rgba(u32::from_be_bytes([
        color.red,
        color.green,
        color.blue,
        color.alpha,
    ])))
}

fn features(configured: &std::collections::BTreeMap<String, u32>) -> FontFeatures {
    if configured.is_empty() {
        return FontFeatures::default();
    }
    FontFeatures(Arc::new(
        configured
            .iter()
            .map(|(tag, value)| (tag.clone(), *value))
            .collect(),
    ))
}

impl Theme {
    /// A filled control's `fill` under the pointer or pressed: 6 % darker
    /// a step in light mode, lighter in dark, as CSS's `brightness()`
    /// makes it (its hue stays).
    #[must_use]
    pub fn filled(&self, fill: Hsla, shade: Shade) -> Hsla {
        let step = match shade {
            Shade::Hovered => 0.06,
            Shade::Pressed => 0.12,
        };
        let factor = match self.mode {
            Mode::Light => 1. - step,
            Mode::Dark => 1. + step,
        };
        let rgb = Rgba::from(fill);
        Hsla::from(Rgba {
            r: (rgb.r * factor).clamp(0., 1.),
            g: (rgb.g * factor).clamp(0., 1.),
            b: (rgb.b * factor).clamp(0., 1.),
            a: rgb.a,
        })
    }

    /// A quiet control's `fill` (the Close button) under the pointer or
    /// pressed: a step darker in light mode, lighter in dark, or two.
    #[must_use]
    pub fn quiet(&self, fill: Hsla, shade: Shade) -> Hsla {
        let step = match shade {
            Shade::Hovered => 0.033,
            Shade::Pressed => 0.066,
        };
        let shift = match self.mode {
            Mode::Light => -step,
            Mode::Dark => step,
        };
        Hsla {
            l: (fill.l + shift).clamp(0., 1.),
            ..fill
        }
    }

    /// The design's theme for `mode`.
    #[must_use]
    pub fn new(mode: Mode) -> Self {
        Self::styled(&Style::default(), mode, &Fonts::default())
    }

    /// `style`'s theme for `mode`, drawn with `fonts`.
    #[must_use]
    pub fn styled(style: &Style, mode: Mode, fonts: &Fonts) -> Self {
        let palette: &Palette = match mode {
            Mode::Light => &style.light,
            Mode::Dark => &style.dark,
        };
        Self {
            mode,
            surface: hsla(palette.surface),
            text: hsla(palette.text),
            accent: hsla(palette.accent),
            success: hsla(palette.success),
            warning: hsla(palette.warning),
            error: hsla(palette.error),
            text_secondary: hsla(palette.secondary_text),
            text_muted: hsla(palette.muted_text),
            text_faint: hsla(palette.faint_text),
            message_text: hsla(palette.message_text),
            placeholder: hsla(palette.placeholder),
            border: hsla(palette.border),
            field: hsla(palette.field),
            field_error: hsla(palette.field_error),
            field_warning: hsla(palette.field_warning),
            field_active: hsla(palette.field_active),
            field_border: hsla(palette.field_border),
            pressed: hsla(palette.pressed),
            on_accent: hsla(palette.on_accent),
            on_success: hsla(palette.on_success),
            on_warning: hsla(palette.on_warning),
            on_error: hsla(Rule::On(Token::Error).apply(palette)),
            avatar: hsla(palette.avatar),
            avatar_missing: hsla(palette.avatar_missing),
            device: hsla(palette.device),
            ring_track: hsla(palette.ring_track),
            ring_close: hsla(palette.ring_close),
            ring_close_track: hsla(palette.ring_close_track),
            fuse: hsla(palette.fuse),
            fuse_track: hsla(palette.fuse_track),
            fuse_end: hsla(palette.fuse_end),
            chip: hsla(palette.chip),
            chip_warning: hsla(palette.chip_warning),
            card: hsla(palette.card),
            card_border: hsla(palette.card_border),
            card_line: hsla(palette.card_line),
            card_line_soft: hsla(palette.card_line_soft),
            mark: hsla(palette.mark),
            mark_text: hsla(palette.mark_text),
            accent_text: hsla(palette.accent_text),
            warning_text: hsla(palette.warning_text),
            error_text: hsla(palette.error_text),
            success_text: hsla(palette.success_text),
            font: fonts.text.clone(),
            font_features: features(&style.font_features),
            mono: fonts.mono.clone(),
            mono_features: features(&style.monospace_font_features),
            scale: scale(style),
        }
    }

    /// `value` design pixels at this theme's size.
    #[must_use]
    pub fn px(&self, value: f32) -> Pixels {
        px(value * self.scale)
    }
}

/// `style`'s size relative to the design's, kept within
/// [`SCALE_PERCENT`] whatever the agent sent.
#[must_use]
pub fn scale(style: &Style) -> f32 {
    let percent = style
        .scale_percent
        .clamp(*SCALE_PERCENT.start(), *SCALE_PERCENT.end());
    f32::from(percent) / 100.
}
