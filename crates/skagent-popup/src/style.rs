//! How the popup looks: colours for light and dark, fonts and size.
//!
//! The agent reads them from the `[popup]` table of its configuration and
//! sends them to the popup as a [`crate::Message::Style`] before anything
//! else. A popup that gets none uses the design's presets. What the popup
//! draws with ([`Renderer`]) is in that table too, and goes another way: the
//! popup has to know when it starts, so it is an argument of its. Its sounds
//! (`[popup.sounds]`) aren't read here: the agent plays them.
//!
//! Light and dark each start from the design's preset, and the configuration
//! overrides single colours. A colour the configuration doesn't set is the
//! preset's as long as the colours it's made from are unchanged. Once one of
//! those changes it is mixed anew (see [`Token::rule`]): changing the surface
//! alone still gives tints, borders and fields that go with it.
//!
//! Settings that can't be used are skipped with a warning, the rest apply.
//! The popup is cosmetic: a typo in a colour mustn't stop the agent.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Smallest and largest `scale`, in percent.
pub const SCALE_PERCENT: std::ops::RangeInclusive<u16> = 50..=300;

/// WCAG's minimum contrast for icons and other graphics.
pub const MIN_ICON_CONTRAST: f32 = 3.;

/// What text the popup colours itself reaches against the surface: WCAG's
/// minimum for text (4.5:1) and a fifth more, as the design's warning text
/// has.
pub const READABLE_CONTRAST: f32 = 5.4;

/// Longest font family name, in characters.
pub const MAX_FONT_CHARS: usize = 100;

/// An sRGB colour with alpha, `#rrggbb` or `#rrggbbaa` as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Color {
    /// Red, 0 to 255.
    pub red: u8,
    /// Green, 0 to 255.
    pub green: u8,
    /// Blue, 0 to 255.
    pub blue: u8,
    /// Opacity, 0 (transparent) to 255 (opaque).
    pub alpha: u8,
}

impl Color {
    /// The opaque colour `0xRRGGBB`.
    #[must_use]
    pub const fn rgb(hex: u32) -> Self {
        let [_, red, green, blue] = hex.to_be_bytes();
        Self {
            red,
            green,
            blue,
            alpha: u8::MAX,
        }
    }

    /// Parses `#rgb`, `#rrggbb` or `#rrggbbaa`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let digits: Vec<u8> = text
            .strip_prefix('#')?
            .chars()
            .map(|digit| {
                digit
                    .to_digit(16)
                    .and_then(|value| u8::try_from(value).ok())
            })
            .collect::<Option<_>>()?;
        let byte = |high: u8, low: u8| high.checked_mul(16)?.checked_add(low);
        let [red, green, blue, alpha] = match digits.as_slice() {
            [red, green, blue] => [
                byte(*red, *red)?,
                byte(*green, *green)?,
                byte(*blue, *blue)?,
                u8::MAX,
            ],
            [r1, r2, g1, g2, b1, b2] => {
                [byte(*r1, *r2)?, byte(*g1, *g2)?, byte(*b1, *b2)?, u8::MAX]
            }
            [r1, r2, g1, g2, b1, b2, a1, a2] => [
                byte(*r1, *r2)?,
                byte(*g1, *g2)?,
                byte(*b1, *b2)?,
                byte(*a1, *a2)?,
            ],
            _ => return None,
        };
        Some(Self {
            red,
            green,
            blue,
            alpha,
        })
    }

    /// `percent` of the way from `self` to `towards`, channel by channel.
    #[must_use]
    pub fn mix(self, towards: Self, percent: u8) -> Self {
        let percent = u16::from(percent.min(100));
        let channel = |from: u8, to: u8| {
            let sum = u16::from(from)
                .saturating_mul(100_u16.saturating_sub(percent))
                .saturating_add(u16::from(to).saturating_mul(percent))
                .saturating_add(50);
            u8::try_from(sum.checked_div(100).unwrap_or(0)).unwrap_or(u8::MAX)
        };
        Self {
            red: channel(self.red, towards.red),
            green: channel(self.green, towards.green),
            blue: channel(self.blue, towards.blue),
            alpha: channel(self.alpha, towards.alpha),
        }
    }

    /// Relative luminance (WCAG 2), ignoring alpha.
    #[must_use]
    pub fn luminance(self) -> f32 {
        let linear = |channel: u8| {
            let value = f32::from(channel) / 255.;
            if value <= 0.040_45 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(self.red) + 0.7152 * linear(self.green) + 0.0722 * linear(self.blue)
    }

    /// Contrast ratio with `other` (WCAG 2): 1 for equal colours, 21 for
    /// black on white.
    #[must_use]
    pub fn contrast(self, other: Self) -> f32 {
        let (one, two) = (self.luminance(), other.luminance());
        (one.max(two) + 0.05) / (one.min(two) + 0.05)
    }
}

impl fmt::Display for Color {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "#{:02x}{:02x}{:02x}",
            self.red, self.green, self.blue
        )?;
        if self.alpha != u8::MAX {
            write!(formatter, "{:02x}", self.alpha)?;
        }
        Ok(())
    }
}

impl Serialize for Color {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Color {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).ok_or_else(|| {
            serde::de::Error::custom(format!("{text:?} isn't a colour like #rrggbb"))
        })
    }
}

/// Every colour of the popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Palette {
    /// The popup.
    pub surface: Color,
    /// What a request is about: the host, the file, the commit.
    pub text: Color,
    /// The PIN field's ring, the submit button, Try again, the touch ring.
    pub accent: Color,
    /// The badge of a finished request.
    pub success: Color,
    /// What deserves a second look: its ring, field and badges.
    pub warning: Color,
    /// What failed: the wrong PIN's field, the failure badge.
    pub error: Color,
    /// The rest of the headline, and a command's arguments.
    pub secondary_text: Color,
    /// A plain second line, the footer, the labels of Details.
    pub muted_text: Color,
    /// A command's directory and what it was run with: dimmed.
    pub faint_text: Color,
    /// The line above the slot when it only informs: which security key is
    /// plugged in, which would do.
    pub message_text: Color,
    /// The security key's name in the empty PIN field.
    pub placeholder: Color,
    /// The popup's edge, and a key cap's.
    pub border: Color,
    /// The PIN field, the queue chip, a quiet button.
    pub field: Color,
    /// The PIN field after a wrong PIN.
    pub field_error: Color,
    /// The PIN field when the request deserves a second look.
    pub field_warning: Color,
    /// The PIN field while the popup has the keyboard: typing goes there.
    pub field_active: Color,
    /// The PIN field's ring while the popup hasn't the keyboard.
    pub field_border: Color,
    /// A footer legend's pill and a copy button's square while pressed.
    pub pressed: Color,
    /// Text and icons on accent and error.
    pub on_accent: Color,
    /// The icon on success.
    pub on_success: Color,
    /// Icons on warning.
    pub on_warning: Color,
    /// Behind the security key's emoji.
    pub avatar: Color,
    /// The dashed edge of a security key that isn't there, and of the
    /// slot that asks to plug it in.
    pub avatar_missing: Color,
    /// Behind the drawing of a security key, and the loaded keys.
    pub device: Color,
    /// The touch ring's track.
    pub ring_track: Color,
    /// The ring that counts down until a result closes.
    pub ring_close: Color,
    /// That ring's track.
    pub ring_close_track: Color,
    /// What is left of the wait for a security key: the dashes still to
    /// burn and the burning end.
    pub fuse: Color,
    /// The dashes that burnt.
    pub fuse_track: Color,
    /// What is left of the wait in its last ten seconds.
    pub fuse_end: Color,
    /// Behind a command's program and the touch.
    pub chip: Color,
    /// Behind the touch when the request deserves a second look.
    pub chip_warning: Color,
    /// The card under the popup with a host key's fingerprint.
    pub card: Color,
    /// That card's edge, and an attached card's in the warning tone.
    pub card_border: Color,
    /// An attached card's edge: what agreeing also grants, what to do
    /// after a failure.
    pub card_line: Color,
    /// The divider inside an attached card.
    pub card_line_soft: Color,
    /// Behind a key's marks in the footer: post-quantum, this machine
    /// only.
    pub mark: Color,
    /// A key's marks.
    pub mark_text: Color,
    /// The accent as text: a command's program, the touch.
    pub accent_text: Color,
    /// Warning text on the surface: the warning colour, dark enough to read.
    pub warning_text: Color,
    /// Error text on the surface: why it failed, a wrong PIN.
    pub error_text: Color,
    /// Success text on the surface: a known host in Details.
    pub success_text: Color,
}

impl Palette {
    /// The design's light colours.
    pub const LIGHT: Self = Self {
        surface: Color::rgb(0x00ff_ffff),
        text: Color::rgb(0x0011_1214),
        accent: Color::rgb(0x002f_6fe4),
        success: Color::rgb(0x001e_8e4e),
        warning: Color::rgb(0x00c9_8204),
        error: Color::rgb(0x00d0_342c),
        secondary_text: Color::rgb(0x004a_4e55),
        muted_text: Color::rgb(0x0062_666e),
        faint_text: Color::rgb(0x006e_737b),
        message_text: Color::rgb(0x003b_3e44),
        placeholder: Color::rgb(0x0076_7b83),
        border: Color::rgb(0x00e4_e6ea),
        field: Color::rgb(0x00f5_f7fa),
        field_error: Color::rgb(0x00fd_f3f2),
        field_warning: Color::rgb(0x00ff_fbf2),
        field_active: Color::rgb(0x00ff_ffff),
        field_border: Color::rgb(0x00d3_d6db),
        pressed: Color::rgb(0x00e4_e6ea),
        on_accent: Color::rgb(0x00ff_ffff),
        on_success: Color::rgb(0x00ff_ffff),
        on_warning: Color::rgb(0x00ff_ffff),
        avatar: Color::rgb(0x00fc_ebdd),
        avatar_missing: Color::rgb(0x00a9_aeb6),
        device: Color::rgb(0x00ee_f0f3),
        ring_track: Color::rgb(0x00e3_ebfa),
        ring_close: Color::rgb(0x00a3_a8b0),
        ring_close_track: Color::rgb(0x00ec_eef1),
        fuse: Color::rgb(0x0080_858d),
        fuse_track: Color::rgb(0x00d0_d3d8),
        fuse_end: Color::rgb(0x002b_2e33),
        chip: Color::rgb(0x00ea_f1fd),
        chip_warning: Color::rgb(0x00ff_f3da),
        card: Color::rgb(0x00ff_f8ea),
        card_border: Color::rgb(0x00f1_d9a6),
        card_line: Color::rgb(0x00e3_e5e9),
        card_line_soft: Color::rgb(0x00ec_eef1),
        mark: Color::rgb(0x00ee_f0f3),
        mark_text: Color::rgb(0x003b_3e44),
        accent_text: Color::rgb(0x001a_4fb5),
        warning_text: Color::rgb(0x009a_5800),
        error_text: Color::rgb(0x00c4_2a22),
        success_text: Color::rgb(0x001e_7a45),
    };

    /// The design's dark colours.
    pub const DARK: Self = Self {
        surface: Color::rgb(0x001d_1f24),
        text: Color::rgb(0x00f4_f5f6),
        accent: Color::rgb(0x005b_93f5),
        success: Color::rgb(0x002f_a866),
        warning: Color::rgb(0x00d9_9a2b),
        error: Color::rgb(0x00e5_534b),
        secondary_text: Color::rgb(0x00b9_bdc4),
        muted_text: Color::rgb(0x00a3_a7af),
        faint_text: Color::rgb(0x008d_929a),
        message_text: Color::rgb(0x00c9_ccd2),
        placeholder: Color::rgb(0x008d_929a),
        border: Color::rgb(0x002c_2f36),
        field: Color::rgb(0x0025_272d),
        field_error: Color::rgb(0x002f_2427),
        field_warning: Color::rgb(0x0025_272d),
        field_active: Color::rgb(0x002b_2e35),
        field_border: Color::rgb(0x003a_3d44),
        pressed: Color::rgb(0x0034_373e),
        on_accent: Color::rgb(0x00ff_ffff),
        on_success: Color::rgb(0x001d_1f24),
        on_warning: Color::rgb(0x001d_1f24),
        avatar: Color::rgb(0x003b_2a21),
        avatar_missing: Color::rgb(0x0063_666c),
        device: Color::rgb(0x002a_2c32),
        ring_track: Color::rgb(0x0024_3047),
        ring_close: Color::rgb(0x006e_737b),
        ring_close_track: Color::rgb(0x002a_2c32),
        fuse: Color::rgb(0x008d_929a),
        fuse_track: Color::rgb(0x0034_373e),
        fuse_end: Color::rgb(0x00e6_e8eb),
        chip: Color::rgb(0x001e_2a40),
        chip_warning: Color::rgb(0x003a_3020),
        card: Color::rgb(0x002c_2820),
        card_border: Color::rgb(0x0054_4223),
        card_line: Color::rgb(0x002c_2f36),
        card_line_soft: Color::rgb(0x002c_2f36),
        mark: Color::rgb(0x002a_2c32),
        mark_text: Color::rgb(0x00c9_ccd2),
        accent_text: Color::rgb(0x00a8_c6ff),
        warning_text: Color::rgb(0x00f2_b24c),
        error_text: Color::rgb(0x00ff_6b5e),
        success_text: Color::rgb(0x004f_cb85),
    };

    /// The colour `token` names.
    #[must_use]
    pub const fn get(&self, token: Token) -> Color {
        match token {
            Token::Surface => self.surface,
            Token::Text => self.text,
            Token::Accent => self.accent,
            Token::Success => self.success,
            Token::Warning => self.warning,
            Token::Error => self.error,
            Token::SecondaryText => self.secondary_text,
            Token::MutedText => self.muted_text,
            Token::FaintText => self.faint_text,
            Token::MessageText => self.message_text,
            Token::Placeholder => self.placeholder,
            Token::Border => self.border,
            Token::Field => self.field,
            Token::FieldError => self.field_error,
            Token::FieldWarning => self.field_warning,
            Token::FieldActive => self.field_active,
            Token::FieldBorder => self.field_border,
            Token::Pressed => self.pressed,
            Token::OnAccent => self.on_accent,
            Token::OnSuccess => self.on_success,
            Token::OnWarning => self.on_warning,
            Token::Avatar => self.avatar,
            Token::AvatarMissing => self.avatar_missing,
            Token::Device => self.device,
            Token::RingTrack => self.ring_track,
            Token::RingClose => self.ring_close,
            Token::RingCloseTrack => self.ring_close_track,
            Token::Fuse => self.fuse,
            Token::FuseTrack => self.fuse_track,
            Token::FuseEnd => self.fuse_end,
            Token::Chip => self.chip,
            Token::ChipWarning => self.chip_warning,
            Token::Card => self.card,
            Token::CardBorder => self.card_border,
            Token::CardLine => self.card_line,
            Token::CardLineSoft => self.card_line_soft,
            Token::Mark => self.mark,
            Token::MarkText => self.mark_text,
            Token::AccentText => self.accent_text,
            Token::WarningText => self.warning_text,
            Token::ErrorText => self.error_text,
            Token::SuccessText => self.success_text,
        }
    }

    const fn slot(&mut self, token: Token) -> &mut Color {
        match token {
            Token::Surface => &mut self.surface,
            Token::Text => &mut self.text,
            Token::Accent => &mut self.accent,
            Token::Success => &mut self.success,
            Token::Warning => &mut self.warning,
            Token::Error => &mut self.error,
            Token::SecondaryText => &mut self.secondary_text,
            Token::MutedText => &mut self.muted_text,
            Token::FaintText => &mut self.faint_text,
            Token::MessageText => &mut self.message_text,
            Token::Placeholder => &mut self.placeholder,
            Token::Border => &mut self.border,
            Token::Field => &mut self.field,
            Token::FieldError => &mut self.field_error,
            Token::FieldWarning => &mut self.field_warning,
            Token::FieldActive => &mut self.field_active,
            Token::FieldBorder => &mut self.field_border,
            Token::Pressed => &mut self.pressed,
            Token::OnAccent => &mut self.on_accent,
            Token::OnSuccess => &mut self.on_success,
            Token::OnWarning => &mut self.on_warning,
            Token::Avatar => &mut self.avatar,
            Token::AvatarMissing => &mut self.avatar_missing,
            Token::Device => &mut self.device,
            Token::RingTrack => &mut self.ring_track,
            Token::RingClose => &mut self.ring_close,
            Token::RingCloseTrack => &mut self.ring_close_track,
            Token::Fuse => &mut self.fuse,
            Token::FuseTrack => &mut self.fuse_track,
            Token::FuseEnd => &mut self.fuse_end,
            Token::Chip => &mut self.chip,
            Token::ChipWarning => &mut self.chip_warning,
            Token::Card => &mut self.card,
            Token::CardBorder => &mut self.card_border,
            Token::CardLine => &mut self.card_line,
            Token::CardLineSoft => &mut self.card_line_soft,
            Token::Mark => &mut self.mark,
            Token::MarkText => &mut self.mark_text,
            Token::AccentText => &mut self.accent_text,
            Token::WarningText => &mut self.warning_text,
            Token::ErrorText => &mut self.error_text,
            Token::SuccessText => &mut self.success_text,
        }
    }

    /// `preset` with `overrides`, and the colours made from changed ones
    /// mixed anew (see the module documentation).
    #[must_use]
    pub fn resolve(preset: &Self, overrides: &BTreeMap<Token, Color>) -> Self {
        let mut palette = *preset;
        // `Token::ALL` lists every colour after the ones it's made from.
        for token in Token::ALL {
            let color = if let Some(color) = overrides.get(&token) {
                *color
            } else {
                let rule = token.rule();
                let unchanged = rule
                    .inputs()
                    .iter()
                    .all(|input| palette.get(*input) == preset.get(*input));
                if unchanged {
                    preset.get(token)
                } else {
                    rule.apply(&palette)
                }
            };
            *palette.slot(token) = color;
        }
        palette
    }
}

/// A colour's name in the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Token {
    /// `surface`
    Surface,
    /// `text`
    Text,
    /// `accent`
    Accent,
    /// `success`
    Success,
    /// `warning`
    Warning,
    /// `error`
    Error,
    /// `secondary-text`
    SecondaryText,
    /// `muted-text`
    MutedText,
    /// `faint-text`
    FaintText,
    /// `message-text`
    MessageText,
    /// `placeholder`
    Placeholder,
    /// `border`
    Border,
    /// `field`
    Field,
    /// `field-error`
    FieldError,
    /// `field-warning`
    FieldWarning,
    /// `field-active`
    FieldActive,
    /// `field-border`
    FieldBorder,
    /// `pressed`
    Pressed,
    /// `on-accent`
    OnAccent,
    /// `on-success`
    OnSuccess,
    /// `on-warning`
    OnWarning,
    /// `avatar`
    Avatar,
    /// `avatar-missing`
    AvatarMissing,
    /// `device`
    Device,
    /// `ring-track`
    RingTrack,
    /// `ring-close`
    RingClose,
    /// `ring-close-track`
    RingCloseTrack,
    /// `fuse`
    Fuse,
    /// `fuse-track`
    FuseTrack,
    /// `fuse-end`
    FuseEnd,
    /// `chip`
    Chip,
    /// `chip-warning`
    ChipWarning,
    /// `card`
    Card,
    /// `card-border`
    CardBorder,
    /// `card-line`
    CardLine,
    /// `card-line-soft`
    CardLineSoft,
    /// `mark`
    Mark,
    /// `mark-text`
    MarkText,
    /// `accent-text`
    AccentText,
    /// `warning-text`
    WarningText,
    /// `error-text`
    ErrorText,
    /// `success-text`
    SuccessText,
}

/// How a colour the configuration doesn't set is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// It isn't: one of the six base colours.
    Base,
    /// The surface, `percent` of the way towards another colour.
    Tint {
        /// The colour mixed in.
        towards: Token,
        /// How much of it.
        percent: u8,
    },
    /// Ink on another colour: the lighter of text and surface where it
    /// reaches 3:1 (WCAG's minimum for icons), else the darker.
    On(Token),
    /// Another colour as text on the surface: darkened on a light surface,
    /// lightened on a dark one, until it reaches [`READABLE_CONTRAST`]. Its
    /// hue stays, as the design's dark warning text keeps the warning's.
    Readable(Token),
    /// Brighter than the fields in both themes: the surface itself on a
    /// light surface, `percent` of the way towards the text on a dark one.
    Raised {
        /// How far towards the text on a dark surface.
        percent: u8,
    },
}

impl Rule {
    /// The colours this one is made from.
    #[must_use]
    pub fn inputs(self) -> Vec<Token> {
        match self {
            Self::Base => Vec::new(),
            Self::Tint { towards, .. } => vec![Token::Surface, towards],
            Self::On(token) | Self::Readable(token) => vec![token, Token::Surface, Token::Text],
            Self::Raised { .. } => vec![Token::Surface, Token::Text],
        }
    }

    /// The colour, made from `palette`.
    #[must_use]
    pub fn apply(self, palette: &Palette) -> Color {
        match self {
            // Never asked for: base colours are always the preset's or set.
            Self::Base => palette.surface,
            Self::Tint { towards, percent } => palette.surface.mix(palette.get(towards), percent),
            Self::On(token) => {
                let fill = palette.get(token);
                let (light, dark) = if palette.text.luminance() > palette.surface.luminance() {
                    (palette.text, palette.surface)
                } else {
                    (palette.surface, palette.text)
                };
                if fill.contrast(light) >= MIN_ICON_CONTRAST {
                    light
                } else {
                    dark
                }
            }
            Self::Readable(token) => {
                let color = palette.get(token);
                let towards = if palette.surface.luminance() > 0.5 {
                    Color::rgb(0x0000_0000)
                } else {
                    Color::rgb(0x00ff_ffff)
                };
                (0..=20_u8)
                    .map(|step| color.mix(towards, step.saturating_mul(5)))
                    .find(|mixed| mixed.contrast(palette.surface) >= READABLE_CONTRAST)
                    .unwrap_or(palette.text)
            }
            Self::Raised { percent } => {
                if palette.surface.luminance() > palette.text.luminance() {
                    palette.surface
                } else {
                    palette.surface.mix(palette.text, percent)
                }
            }
        }
    }
}

impl Token {
    /// Every colour, each after the ones it's made from.
    pub const ALL: [Self; 42] = [
        Self::Surface,
        Self::Text,
        Self::Accent,
        Self::Success,
        Self::Warning,
        Self::Error,
        Self::SecondaryText,
        Self::MutedText,
        Self::FaintText,
        Self::MessageText,
        Self::Placeholder,
        Self::Border,
        Self::Field,
        Self::FieldError,
        Self::FieldWarning,
        Self::FieldActive,
        Self::FieldBorder,
        Self::Pressed,
        Self::OnAccent,
        Self::OnSuccess,
        Self::OnWarning,
        Self::Avatar,
        Self::AvatarMissing,
        Self::Device,
        Self::RingTrack,
        Self::RingClose,
        Self::RingCloseTrack,
        Self::Fuse,
        Self::FuseTrack,
        Self::FuseEnd,
        Self::Chip,
        Self::ChipWarning,
        Self::Card,
        Self::CardBorder,
        Self::CardLine,
        Self::CardLineSoft,
        Self::Mark,
        Self::MarkText,
        Self::AccentText,
        Self::WarningText,
        Self::ErrorText,
        Self::SuccessText,
    ];

    /// The name in the configuration.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Surface => "surface",
            Self::Text => "text",
            Self::Accent => "accent",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::SecondaryText => "secondary-text",
            Self::MutedText => "muted-text",
            Self::FaintText => "faint-text",
            Self::MessageText => "message-text",
            Self::Placeholder => "placeholder",
            Self::Border => "border",
            Self::Field => "field",
            Self::FieldError => "field-error",
            Self::FieldWarning => "field-warning",
            Self::FieldActive => "field-active",
            Self::FieldBorder => "field-border",
            Self::Pressed => "pressed",
            Self::OnAccent => "on-accent",
            Self::OnSuccess => "on-success",
            Self::OnWarning => "on-warning",
            Self::Avatar => "avatar",
            Self::AvatarMissing => "avatar-missing",
            Self::Device => "device",
            Self::RingTrack => "ring-track",
            Self::RingClose => "ring-close",
            Self::RingCloseTrack => "ring-close-track",
            Self::Fuse => "fuse",
            Self::FuseTrack => "fuse-track",
            Self::FuseEnd => "fuse-end",
            Self::Chip => "chip",
            Self::ChipWarning => "chip-warning",
            Self::Card => "card",
            Self::CardBorder => "card-border",
            Self::CardLine => "card-line",
            Self::CardLineSoft => "card-line-soft",
            Self::Mark => "mark",
            Self::MarkText => "mark-text",
            Self::AccentText => "accent-text",
            Self::WarningText => "warning-text",
            Self::ErrorText => "error-text",
            Self::SuccessText => "success-text",
        }
    }

    /// The colour called `name` in the configuration.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|token| token.name() == name)
    }

    /// How the colour is made when the configuration doesn't set it but
    /// changes what it's made from. The mixes are close to the design's
    /// values in both presets.
    #[must_use]
    pub fn rule(self) -> Rule {
        let tint = |towards, percent| Rule::Tint { towards, percent };
        match self {
            Self::Surface
            | Self::Text
            | Self::Accent
            | Self::Success
            | Self::Warning
            | Self::Error => Rule::Base,
            Self::SecondaryText => tint(Self::Text, 75),
            Self::MutedText => tint(Self::Text, 64),
            Self::FaintText => tint(Self::Text, 57),
            Self::MessageText | Self::MarkText => tint(Self::Text, 81),
            Self::Placeholder => tint(Self::Text, 55),
            Self::Border | Self::CardLine | Self::Pressed => tint(Self::Text, 11),
            Self::FieldBorder => tint(Self::Text, 16),
            Self::FieldActive => Rule::Raised { percent: 7 },
            Self::Field => tint(Self::Text, 4),
            Self::FieldError => tint(Self::Error, 6),
            Self::FieldWarning => tint(Self::Warning, 5),
            Self::OnAccent => Rule::On(Self::Accent),
            Self::OnSuccess => Rule::On(Self::Success),
            Self::OnWarning => Rule::On(Self::Warning),
            Self::Avatar => tint(Self::Warning, 11),
            Self::AvatarMissing => tint(Self::Text, 35),
            Self::Device | Self::RingCloseTrack | Self::CardLineSoft => tint(Self::Text, 7),
            Self::RingTrack => tint(Self::Accent, 14),
            Self::RingClose => tint(Self::Text, 38),
            Self::Fuse => tint(Self::Text, 53),
            Self::FuseTrack => tint(Self::Text, 15),
            Self::FuseEnd => tint(Self::Text, 90),
            Self::Chip => tint(Self::Accent, 10),
            Self::ChipWarning => tint(Self::Warning, 15),
            Self::Card => tint(Self::Warning, 8),
            Self::CardBorder => tint(Self::Warning, 33),
            Self::Mark => tint(Self::Text, 6),
            Self::AccentText => Rule::Readable(Self::Accent),
            Self::WarningText => Rule::Readable(Self::Warning),
            Self::ErrorText => Rule::Readable(Self::Error),
            Self::SuccessText => Rule::Readable(Self::Success),
        }
    }
}

/// The key that opens and closes Details, pressed alone: pressed and let go
/// with no other key in between.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DetailsKey {
    /// Alt.
    #[default]
    Alt,
    /// Control.
    Control,
    /// The Super (Windows, Command) key.
    Super,
    /// None: Details opens with a click only.
    None,
}

impl DetailsKey {
    /// Every key, by its names in the configuration.
    pub const ALL: [Self; 4] = [Self::Alt, Self::Control, Self::Super, Self::None];

    /// The name in the configuration.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Alt => "alt",
            Self::Control => "control",
            Self::Super => "super",
            Self::None => "none",
        }
    }

    /// What its key cap says.
    #[must_use]
    pub const fn cap(self) -> Option<&'static str> {
        match self {
            Self::Alt => Some("Alt"),
            Self::Control => Some("Ctrl"),
            Self::Super => Some("Super"),
            Self::None => None,
        }
    }

    /// The key called `name`.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.name() == name)
    }
}

/// Light, dark, or whichever the desktop prefers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Appearance {
    /// Follow the desktop.
    #[default]
    System,
    /// Always the light colours.
    Light,
    /// Always the dark colours.
    Dark,
}

/// What the popup draws its window with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Renderer {
    /// A GPU if one takes the window, else the CPU: what any program with
    /// a window does.
    #[default]
    Auto,
    /// A GPU, never the CPU: without a GPU that takes the window, the popup
    /// doesn't show.
    Gpu,
    /// The CPU, never a GPU: the popup loads no GPU driver, and doesn't
    /// show a window that a GPU draws all the same.
    Cpu,
}

impl Renderer {
    /// The name in the configuration and in the popup's `--renderer`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Gpu => "gpu",
            Self::Cpu => "cpu",
        }
    }

    /// The renderer called `name`.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        [Self::Auto, Self::Gpu, Self::Cpu]
            .into_iter()
            .find(|renderer| renderer.name() == name)
    }
}

/// How the popup looks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Style {
    /// What the popup draws with. Not part of the message: the popup can't
    /// change it once it runs, so the agent starts it with `--renderer`.
    #[serde(skip)]
    pub renderer: Renderer,
    /// Light, dark or the desktop's choice.
    pub appearance: Appearance,
    /// The font family for text; `None` is the bundled Inter.
    pub font: Option<String>,
    /// The font family for commands and fingerprints; `None` is the bundled
    /// JetBrains Mono.
    pub monospace_font: Option<String>,
    /// OpenType features of `font`, e.g. `cv11` = 1.
    pub font_features: BTreeMap<String, u32>,
    /// OpenType features of `monospace_font`.
    pub monospace_font_features: BTreeMap<String, u32>,
    /// The size of the whole popup, in percent of the design's.
    pub scale_percent: u16,
    /// The key that opens Details, pressed alone.
    #[serde(default)]
    pub details_key: DetailsKey,
    /// The light colours.
    pub light: Palette,
    /// The dark colours.
    pub dark: Palette,
}

impl Default for Style {
    fn default() -> Self {
        Self {
            renderer: Renderer::Auto,
            appearance: Appearance::System,
            font: None,
            monospace_font: None,
            font_features: BTreeMap::new(),
            monospace_font_features: BTreeMap::new(),
            scale_percent: 100,
            details_key: DetailsKey::Alt,
            light: Palette::LIGHT,
            dark: Palette::DARK,
        }
    }
}

impl Style {
    /// The style a configuration's `[popup]` table describes, and a warning
    /// for each setting that was skipped because it can't be used.
    #[must_use]
    pub fn from_table(table: &toml::Table) -> (Self, Vec<String>) {
        let mut style = Self::default();
        let mut warnings = Vec::new();
        for (key, value) in table {
            let setting = format!("popup.{key}");
            let applied = match key.as_str() {
                "renderer" => parse_renderer(value).map(|renderer| style.renderer = renderer),
                "appearance" => parse_appearance(value).map(|appearance| {
                    style.appearance = appearance;
                }),
                "font" => parse_font(value).map(|font| style.font = Some(font)),
                "monospace-font" => parse_font(value).map(|font| style.monospace_font = Some(font)),
                "font-features" => parse_features(value, &setting, &mut warnings)
                    .map(|features| style.font_features = features),
                "monospace-font-features" => parse_features(value, &setting, &mut warnings)
                    .map(|features| style.monospace_font_features = features),
                "scale" => parse_scale(value).map(|scale| style.scale_percent = scale),
                "details-key" => parse_details_key(value).map(|key| style.details_key = key),
                "light" => parse_colors(value, &setting, &mut warnings)
                    .map(|overrides| style.light = Palette::resolve(&Palette::LIGHT, &overrides)),
                "dark" => parse_colors(value, &setting, &mut warnings)
                    .map(|overrides| style.dark = Palette::resolve(&Palette::DARK, &overrides)),
                // The agent's, which reads and plays them.
                "sounds" => Ok(()),
                _ => Err(
                    "no such setting (known: renderer, appearance, font, monospace-font, \
                          font-features, monospace-font-features, scale, details-key, light, \
                          dark, sounds)"
                        .to_owned(),
                ),
            };
            if let Err(problem) = applied {
                warnings.push(format!("{setting}: {problem}"));
            }
        }
        (style, warnings)
    }
}

fn parse_renderer(value: &toml::Value) -> Result<Renderer, String> {
    value
        .as_str()
        .and_then(Renderer::named)
        .ok_or_else(|| format!("{} isn't \"auto\", \"gpu\" or \"cpu\"", shown(value)))
}

fn parse_details_key(value: &toml::Value) -> Result<DetailsKey, String> {
    value.as_str().and_then(DetailsKey::named).ok_or_else(|| {
        format!(
            "{} isn't \"alt\", \"control\", \"super\" or \"none\"",
            shown(value)
        )
    })
}

fn parse_appearance(value: &toml::Value) -> Result<Appearance, String> {
    match value.as_str() {
        Some("system") => Ok(Appearance::System),
        Some("light") => Ok(Appearance::Light),
        Some("dark") => Ok(Appearance::Dark),
        _ => Err(format!(
            "{} isn't \"system\", \"light\" or \"dark\"",
            shown(value)
        )),
    }
}

fn parse_font(value: &toml::Value) -> Result<String, String> {
    let name = value
        .as_str()
        .ok_or_else(|| format!("{} isn't a font family name", shown(value)))?
        .trim();
    if name.is_empty() {
        return Err("the font family name is empty".to_owned());
    }
    if name.chars().count() > MAX_FONT_CHARS || name.chars().any(char::is_control) {
        return Err(format!(
            "{} isn't a font family name (at most {MAX_FONT_CHARS} printable characters)",
            shown(value)
        ));
    }
    Ok(name.to_owned())
}

/// A table of OpenType feature tags and values: `{ cv11 = 1, liga = false }`.
/// Malformed entries are skipped with a warning.
fn parse_features(
    value: &toml::Value,
    setting: &str,
    warnings: &mut Vec<String>,
) -> Result<BTreeMap<String, u32>, String> {
    let table = value.as_table().ok_or_else(|| {
        format!(
            "{} isn't a table of features like {{ cv11 = 1 }}",
            shown(value)
        )
    })?;
    let mut features = BTreeMap::new();
    for (tag, value) in table {
        let valid_tag = tag.len() == 4 && tag.bytes().all(|byte| byte.is_ascii_graphic());
        let number = match value {
            toml::Value::Boolean(on) => Some(u32::from(*on)),
            toml::Value::Integer(number) => u32::try_from(*number).ok(),
            _ => None,
        };
        match (valid_tag, number) {
            (true, Some(number)) => {
                features.insert(tag.clone(), number);
            }
            (false, _) => warnings.push(format!(
                "{setting}.{tag}: not an OpenType feature tag (four letters or digits, like cv11)"
            )),
            (true, None) => warnings.push(format!(
                "{setting}.{tag}: {} isn't true, false or a number of 0 or more",
                shown(value)
            )),
        }
    }
    Ok(features)
}

/// `1.25` or `1` to percent, within [`SCALE_PERCENT`].
fn parse_scale(value: &toml::Value) -> Result<u16, String> {
    let factor = match value {
        toml::Value::Float(factor) => Some(*factor),
        toml::Value::Integer(factor) => i32::try_from(*factor).ok().map(f64::from),
        _ => None,
    };
    let range = f64::from(*SCALE_PERCENT.start()) / 100. ..=f64::from(*SCALE_PERCENT.end()) / 100.;
    let percent = factor
        .filter(|factor| range.contains(factor))
        .and_then(|factor| {
            // Compare with each half-percent boundary directly: exact ties round up.
            SCALE_PERCENT
                .clone()
                .find(|percent| factor < (f64::from(*percent) + 0.5) / 100.)
        });
    percent.ok_or_else(|| {
        format!(
            "{} isn't a size between {} and {} (1 is the design's)",
            shown(value),
            f64::from(*SCALE_PERCENT.start()) / 100.,
            f64::from(*SCALE_PERCENT.end()) / 100.
        )
    })
}

/// A table of colour names and colours. Unknown names and malformed colours
/// are skipped with a warning.
fn parse_colors(
    value: &toml::Value,
    setting: &str,
    warnings: &mut Vec<String>,
) -> Result<BTreeMap<Token, Color>, String> {
    let table = value.as_table().ok_or_else(|| {
        format!(
            "{} isn't a table of colours like {{ accent = \"#1c71d8\" }}",
            shown(value)
        )
    })?;
    let mut overrides = BTreeMap::new();
    for (name, value) in table {
        let Some(token) = Token::named(name) else {
            let known: Vec<&str> = Token::ALL.iter().map(|token| token.name()).collect();
            warnings.push(format!(
                "{setting}.{name}: no such colour (known: {})",
                known.join(", ")
            ));
            continue;
        };
        match value.as_str().and_then(Color::parse) {
            Some(color) => {
                overrides.insert(token, color);
            }
            None => warnings.push(format!(
                "{setting}.{name}: {} isn't a colour like \"#rrggbb\" (or #rgb, #rrggbbaa)",
                shown(value)
            )),
        }
    }
    Ok(overrides)
}

/// A configuration value in a warning. Strings are quoted and escaped:
/// they're shown as written, control characters included.
fn shown(value: &toml::Value) -> String {
    match value {
        toml::Value::String(text) => format!("{text:?}"),
        toml::Value::Integer(number) => number.to_string(),
        toml::Value::Float(number) => number.to_string(),
        toml::Value::Boolean(on) => on.to_string(),
        toml::Value::Datetime(_) => "a date".to_owned(),
        toml::Value::Array(_) => "a list".to_owned(),
        toml::Value::Table(_) => "a table".to_owned(),
    }
}
