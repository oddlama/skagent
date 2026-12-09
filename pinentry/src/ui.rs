//! The popup window: renders a [`Screen`] in design v6 and turns keys and
//! clicks into answers for the agent.
//!
//! What fits is decided once per screen ([`crate::fit`]), measured with the
//! fonts it is drawn with. Every motion is computed from the time since the
//! screen appeared, and the window asks for another frame while anything
//! moves.

use std::f32::consts::PI;
use std::time::{Duration, Instant};

use gpui::{
    AnyElement, Context, FocusHandle, Font, FontStyle, FontWeight, Hsla, IntoElement, KeyDownEvent,
    LineCap, LineJoin, PathBuilder, PathStyle, Pixels, Render, SharedString, StrokeOptions,
    StyledText, TextRun, Window, WindowAppearance, WindowTextSystem, canvas, div, point,
    prelude::*, px, relative, svg,
};
use skagent_popup::style::Style;
use skagent_popup::{Queued, State};

use crate::answers::Answers;
use crate::fit::{
    self, Fitted, GAP_BODY, GAP_EXTRA, GAP_FACT, GAP_FACTS, GAP_NAME, GAP_STATUS, GAP_TITLE,
    HEIGHT, LINE_NAME, LINE_SERIAL, LINE_STATUS, LINE_TITLE, Measure, PAD_BOTTOM, PAD_TOP, PAD_X,
    QUEUED_OFFSET, ROW_GAP, ROW_HEIGHT, ROW_SLOT, ROW_TOP, Run, SLOT_MARGIN, TILE, WIDTH,
};
use crate::motion::{CROSSFADE, Pose, Tween, ease_in_out, ease_out, fraction, phase, row_size};
use crate::pin::PinInput;
use crate::screen::{
    Badge, Body, Close, Extra, Face, Fact, FactKind, Frame, Glyph, Icon, Look, More, Picture,
    RowMode, Screen, TOTAL_TRIES, Tile, Tone, glyph,
};
use crate::theme::{Fonts, Mode, Theme};

/// Short motions (pop, shake, tiles) are over by then.
const INTRO: Duration = Duration::from_millis(1200);

/// The width of the names under the large picture.
const NAMES: f32 = 300.;

/// What is shown right now.
struct Shown {
    seq: u64,
    screen: Screen,
    since: Instant,
    /// The screen it replaced, if any: what looks the same stays as it is
    /// while the rest fades in, so states swap in place. A window's first
    /// screen fades in whole, card included.
    before: Option<Screen>,
    /// What fits of `screen`, and whether the queue pill showed when it
    /// was measured.
    fitted: Option<(Fitted, bool)>,
}

/// The popup's one view.
pub struct Popup {
    focus: FocusHandle,
    shown: Option<Shown>,
    waiting: Vec<Queued>,
    pin: Option<PinInput>,
    /// The error ring after a wrong PIN, until the user types.
    field_error: bool,
    /// Forced light or dark; else the style's or the system's.
    mode: Option<Mode>,
    /// Colours, fonts and size from the agent.
    style: Style,
    /// The fonts of `style` that are installed.
    fonts: Fonts,
    answers: Answers,
    /// A state that waits for a final screen to have had its moment.
    pending: Option<(u64, State)>,
    /// The agent closed the input: nothing follows.
    ended: bool,
    /// The state whose `SHOWN` is on its way: sent with the next frame.
    shown_due: Option<u64>,
    /// The state the agent was told is on the screen. Answers come after
    /// that: the agent takes none for a prompt it can't know is there.
    shown_said: Option<u64>,
}

impl Popup {
    /// An empty popup that answers through `answers`, drawn in `style` with
    /// `fonts`.
    pub fn new(
        answers: Answers,
        mode: Option<Mode>,
        style: Style,
        fonts: Fonts,
        cx: &mut Context<Self>,
    ) -> Self {
        let pin = match PinInput::new() {
            Ok(pin) => Some(pin),
            Err(error) => {
                tracing::error!(error = %format!("{error:#}"), "no locked memory for the PIN");
                None
            }
        };
        Self {
            focus: cx.focus_handle(),
            shown: None,
            waiting: Vec::new(),
            pin,
            field_error: false,
            mode,
            style,
            fonts,
            answers,
            pending: None,
            ended: false,
            shown_due: None,
            shown_said: None,
        }
    }

    /// The focus handle that takes the keyboard.
    #[must_use]
    pub fn focus_handle(&self) -> FocusHandle {
        self.focus.clone()
    }

    /// Whether a state was shown yet.
    #[must_use]
    pub fn showing(&self) -> bool {
        self.shown.is_some()
    }

    /// Shows `state`, unless a final screen still needs its moment: then it
    /// follows right after.
    pub fn show(&mut self, seq: u64, state: State, waiting: Vec<Queued>, cx: &mut Context<Self>) {
        self.waiting = waiting;
        match self.remaining_linger() {
            Some(remaining) => {
                let first = self.pending.is_none();
                self.pending = Some((seq, state));
                if first {
                    Self::after(remaining, cx, |this, cx| {
                        if let Some((seq, state)) = this.pending.take() {
                            this.apply(seq, &state);
                            cx.notify();
                        }
                    });
                }
            }
            None => self.apply(seq, &state),
        }
        cx.notify();
    }

    /// Draws in `style` with `fonts` from now on. The window keeps its size.
    pub fn restyle(&mut self, style: Style, fonts: Fonts, cx: &mut Context<Self>) {
        self.style = style;
        self.fonts = fonts;
        if let Some(shown) = self.shown.as_mut() {
            shown.fitted = None;
        }
        cx.notify();
    }

    /// The waiting requests changed.
    pub fn queue(&mut self, waiting: Vec<Queued>, cx: &mut Context<Self>) {
        self.waiting = waiting;
        cx.notify();
    }

    /// The agent closed the input. Final screens stay for their moment,
    /// dead ends until the user closes them; otherwise the popup goes.
    pub fn end(&mut self, cx: &mut Context<Self>) {
        self.ended = true;
        let stays = self.shown.as_ref().is_some_and(|shown| {
            shown.screen.lingers.is_none() && shown.screen.close == Close::Close
        });
        if stays || self.pending.is_some() {
            return;
        }
        match self.remaining_linger() {
            Some(remaining) => Self::after(remaining, cx, |_, cx| cx.quit()),
            None => cx.quit(),
        }
    }

    fn apply(&mut self, seq: u64, state: &State) {
        let screen = Screen::of(state);
        self.field_error = matches!(screen.body, Body::Pin { error: true, .. });
        if let Some(pin) = self.pin.as_mut() {
            pin.clear();
        }
        let before = self.shown.take().map(|shown| shown.screen);
        self.shown = Some(Shown {
            seq,
            screen,
            since: Instant::now(),
            before,
            fitted: None,
        });
    }

    /// How long the final screen shown still has to stay, if any.
    fn remaining_linger(&self) -> Option<Duration> {
        let shown = self.shown.as_ref()?;
        let lingers = shown.screen.lingers?;
        let remaining = lingers.saturating_sub(shown.since.elapsed());
        (!remaining.is_zero()).then_some(remaining)
    }

    fn after(
        delay: Duration,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, &mut Context<Self>) + 'static,
    ) {
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(delay).await;
            let _gone = this.update(cx, then);
        })
        .detach();
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        let Some(shown) = self.shown.as_ref() else {
            return;
        };
        // Not while the screen still fades in: see `shown_said`.
        if self.shown_said != Some(shown.seq) {
            return;
        }
        match shown.screen.body {
            Body::Pin { .. } => {
                let seq = shown.seq;
                let Some(pin) = self.pin.as_mut() else {
                    return;
                };
                if pin.is_empty() {
                    return;
                }
                match pin.take_line(seq) {
                    Ok(line) => {
                        self.answers.send(line.expose());
                        tracing::debug!(seq, "sent the PIN");
                    }
                    Err(error) => {
                        tracing::error!(error = %format!("{error:#}"), "can't hand over the PIN");
                    }
                }
            }
            Body::TryAgain => {
                self.answers
                    .send(skagent_popup::retry_line(shown.seq).as_bytes());
                tracing::debug!(seq = shown.seq, "asked to try again");
            }
            _ => return,
        }
        cx.notify();
    }

    fn close(&mut self, cx: &mut Context<Self>) {
        let Some(shown) = self.shown.as_ref() else {
            return;
        };
        match shown.screen.close {
            Close::None => {}
            Close::Cancel => {
                self.answers
                    .send(skagent_popup::cancel_line(shown.seq).as_bytes());
                tracing::debug!(seq = shown.seq, "cancelled");
            }
            Close::Close => {
                // A final screen: on to what's next, or gone.
                if let Some((seq, state)) = self.pending.take() {
                    self.apply(seq, &state);
                } else if self.ended {
                    cx.quit();
                } else {
                    self.answers
                        .send(skagent_popup::cancel_line(shown.seq).as_bytes());
                    tracing::debug!(seq = shown.seq, "closed");
                }
            }
        }
        cx.notify();
    }

    fn key_down(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) {
        let keystroke = &event.keystroke;
        match keystroke.key.as_str() {
            "escape" => self.close(cx),
            "enter" => self.submit(cx),
            "backspace" => {
                if let Some(pin) = self.pin.as_mut() {
                    pin.pop();
                }
                self.field_error = false;
                cx.notify();
            }
            _ => {
                let typing = self
                    .shown
                    .as_ref()
                    .is_some_and(|shown| matches!(shown.screen.body, Body::Pin { .. }));
                let modified = keystroke.modifiers.control
                    || keystroke.modifiers.alt
                    || keystroke.modifiers.platform;
                if let (true, false, Some(text), Some(pin)) = (
                    typing,
                    modified,
                    keystroke.key_char.as_deref(),
                    self.pin.as_mut(),
                ) && pin.push(text)
                {
                    self.field_error = false;
                    cx.notify();
                }
            }
        }
    }
}

impl Render for Popup {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mode = self
            .mode
            .or(Mode::forced_by(self.style.appearance))
            .unwrap_or(match window.appearance() {
                WindowAppearance::Dark | WindowAppearance::VibrantDark => Mode::Dark,
                WindowAppearance::Light | WindowAppearance::VibrantLight => Mode::Light,
            });
        let theme = Theme::styled(&self.style, mode, &self.fonts);
        let root = div()
            .id("popup")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| this.key_down(event, cx)))
            .w(theme.px(WIDTH))
            .h(theme.px(HEIGHT))
            .font_family(theme.font.clone())
            .font_features(theme.font_features.clone())
            .text_color(theme.text);
        self.tell_shown(window, cx);
        let queued = !self.waiting.is_empty();
        let Some(shown) = self.shown.as_mut() else {
            return root;
        };
        if shown.fitted.as_ref().is_none_or(|(_, was)| *was != queued) {
            let measure = Measured {
                text_system: window.text_system(),
                theme: &theme,
            };
            shown.fitted = Some((fit::fit(&shown.screen, &measure, queued), queued));
        }
        let Some((fitted, _)) = shown.fitted.as_ref() else {
            return root;
        };
        let elapsed = shown.since.elapsed();
        if moves(&fitted.screen) || elapsed < INTRO {
            window.request_animation_frame();
        }
        let screen = &fitted.screen;
        let typed = self.pin.as_ref().map_or(0, PinInput::chars);
        let fade = Fade {
            before: shown.before.as_ref(),
            elapsed,
        };
        let tween = Tween::between(fade.before, screen);
        let column = column(fitted, &fade, tween, &theme, queued);
        let bottom = match &screen.body {
            Body::Pin { error, .. } => Some(pin_field(
                &theme,
                elapsed,
                typed,
                *error && self.field_error,
                cx,
            )),
            Body::Command(command) => Some(command_box(&theme, command).into_any_element()),
            Body::TryAgain => Some(try_again(&theme, cx).into_any_element()),
            Body::Empty | Body::Tiles { .. } => None,
        };
        let content = div()
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .items_center()
            .bg(theme.surface)
            .border_1()
            .border_color(theme.border)
            .rounded(theme.px(24.))
            .opacity(fade.of(|_| true))
            .pt(theme.px(PAD_TOP))
            .px(theme.px(PAD_X))
            .pb(theme.px(PAD_BOTTOM))
            .child(column)
            // The free space stays above what is typed into.
            .child(div().flex_1())
            .children(bottom.map(|bottom| {
                part(fade.of(|before| before.body == screen.body), bottom).mt(theme.px(GAP_BODY))
            }))
            .children(close_button(
                screen,
                &theme,
                fade.of(|before| before.close == screen.close),
                cx,
            ))
            .children(departing(fade.before, tween, &theme, elapsed, queued))
            .children(queue_pill(&self.waiting, &theme));
        root.child(content)
    }
}

/// How far a screen's parts have faded in: what looks as it did on the
/// screen before stays, the rest fades in.
struct Fade<'screen> {
    before: Option<&'screen Screen>,
    elapsed: Duration,
}

impl Fade<'_> {
    /// The opacity of a part that is `same` as before or not.
    fn of(&self, same: impl Fn(&Screen) -> bool) -> f32 {
        if self.before.is_some_and(same) {
            1.
        } else {
            fraction(self.elapsed, CROSSFADE)
        }
    }
}

/// The column: the picture, the title, the loaded keys, the facts and the
/// status.
fn column(
    fitted: &Fitted,
    fade: &Fade<'_>,
    tween: Tween,
    theme: &Theme,
    queued: bool,
) -> gpui::Div {
    let screen = &fitted.screen;
    let elapsed = fade.elapsed;
    // A picture that moves from the one before doesn't fade in as well.
    let picture_fade = if tween == Tween::Fade {
        fade.of(|before| before.picture == screen.picture)
    } else {
        1.
    };
    let mut column = div()
        .w_full()
        .flex()
        .flex_col()
        .items_center()
        .child(part(
            picture_fade,
            picture(fitted, tween, theme, elapsed, queued),
        ))
        .child(part(
            fade.of(|before| before.title == screen.title),
            div()
                .mt(theme.px(GAP_TITLE))
                .w_full()
                .text_size(theme.px(19.))
                .line_height(theme.px(LINE_TITLE))
                .font_weight(FontWeight::SEMIBOLD)
                .text_center()
                .text_ellipsis()
                .line_clamp(fitted.title_lines)
                .child(screen.title.clone()),
        ));
    if let Body::Tiles { glyphs, more } = &screen.body {
        column = column.child(part(
            fade.of(|before| before.body == screen.body),
            tiles(theme, elapsed, glyphs, *more),
        ));
    }
    if !screen.facts.is_empty() {
        column = column.child(part(
            fade.of(|before| before.facts == screen.facts),
            div()
                .mt(theme.px(GAP_FACTS))
                .w_full()
                .flex()
                .flex_col()
                .gap(theme.px(GAP_FACT))
                .children(
                    screen
                        .facts
                        .iter()
                        .zip(&fitted.fact_lines)
                        .map(|(fact, lines)| chip(fact, *lines, theme)),
                ),
        ));
    }
    if let Some(status) = &screen.status {
        column = column.child(part(
            fade.of(|before| before.status == screen.status),
            status_line(status, theme, elapsed),
        ));
    }
    column
}

impl Popup {
    /// Tells the agent that the state is on the screen, once per state:
    /// when it has faded in (a screen starts transparent), and the frame
    /// drawn now was taken. The display server asks for the next frame only
    /// once it took this one, and never for a window it doesn't show.
    fn tell_shown(&mut self, window: &Window, cx: &mut Context<Self>) {
        let Some((seq, faded)) = self
            .shown
            .as_ref()
            .map(|shown| (shown.seq, shown.since.elapsed()))
            .filter(|(_, faded)| *faded >= CROSSFADE)
            .filter(|(seq, _)| self.shown_due != Some(*seq))
        else {
            return;
        };
        self.shown_due = Some(seq);
        let answers = self.answers;
        let this = cx.weak_entity();
        window.on_next_frame(move |_, cx| {
            answers.send(skagent_popup::shown_line(seq).as_bytes());
            tracing::debug!(seq, faded_ms = faded.as_millis(), "shown");
            // Gone with its window: nothing left to answer.
            let _gone = this.update(cx, |popup, _| popup.shown_said = Some(seq));
        });
    }
}

/// Measures text with the theme's fonts, as GPUI shapes it for the window.
pub struct Measured<'window> {
    /// The window's text system.
    pub text_system: &'window WindowTextSystem,
    /// The fonts and the scale.
    pub theme: &'window Theme,
}

impl Measure for Measured<'_> {
    fn lines(&self, runs: &[Run<'_>], width: f32) -> usize {
        let Some(first) = runs.first() else {
            return 0;
        };
        let text: String = runs.iter().map(|run| run.text).collect();
        if text.is_empty() {
            return 0;
        }
        let (size, _) = text_style(first.style, self.theme);
        let text_runs: Vec<TextRun> = runs
            .iter()
            .filter(|run| !run.text.is_empty())
            .map(|run| {
                let (_, font) = text_style(run.style, self.theme);
                TextRun {
                    len: run.text.len(),
                    font,
                    color: self.theme.text,
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                }
            })
            .collect();
        match self.text_system.shape_text(
            SharedString::from(text),
            self.theme.px(size),
            &text_runs,
            Some(self.theme.px(width)),
            None,
        ) {
            Ok(lines) => lines
                .iter()
                .map(|line| line.wrap_boundaries().len().saturating_add(1))
                .sum(),
            Err(error) => {
                tracing::debug!(%error, "measuring text failed");
                1
            }
        }
    }
}

/// The size and font of a run of `style`.
fn text_style(style: fit::Style, theme: &Theme) -> (f32, Font) {
    let font = |mono: bool, weight: FontWeight| Font {
        family: if mono {
            theme.mono.clone()
        } else {
            theme.font.clone()
        },
        features: if mono {
            theme.mono_features.clone()
        } else {
            theme.font_features.clone()
        },
        fallbacks: None,
        weight,
        style: FontStyle::Normal,
    };
    match style {
        fit::Style::Title => (19., font(false, FontWeight::SEMIBOLD)),
        fit::Style::Name => (12., font(false, FontWeight::MEDIUM)),
        fit::Style::RowName => (11., font(false, FontWeight::MEDIUM)),
        fit::Style::Status => (13., font(false, FontWeight::MEDIUM)),
        fit::Style::Chip { target, look } => {
            let size = if target { 15. } else { 13. };
            let plain = if target {
                FontWeight::SEMIBOLD
            } else {
                FontWeight::MEDIUM
            };
            let font = match look {
                Look::Plain => font(false, plain),
                Look::Soft => font(false, FontWeight::NORMAL),
                Look::Strong => font(false, FontWeight::SEMIBOLD),
                Look::Mono => font(true, FontWeight::MEDIUM),
            };
            (size, font)
        }
    }
}

/// One part of the card at `opacity`: as wide as the card's content, and
/// centred in it.
fn part(opacity: f32, element: impl IntoElement) -> gpui::Div {
    div()
        .w_full()
        .flex()
        .flex_col()
        .items_center()
        .opacity(opacity)
        .child(element)
}

/// Whether the screen keeps moving (not just an intro).
fn moves(screen: &Screen) -> bool {
    let frames: Vec<Frame> = match &screen.picture {
        Picture::One(tile) => vec![tile.frame],
        Picture::Row { tiles, .. } => tiles.iter().map(|tile| tile.frame).collect(),
        Picture::Swap { from, to } => vec![from.frame, to.frame],
    };
    let badges: Vec<Option<Badge>> = match &screen.picture {
        Picture::One(tile) => vec![tile.badge],
        Picture::Row { .. } | Picture::Swap { .. } => Vec::new(),
    };
    frames.iter().any(|frame| {
        matches!(
            frame,
            Frame::Ring { .. } | Frame::Looking { .. } | Frame::Missing | Frame::Blink
        )
    }) || badges.contains(&Some(Badge::Replug))
        || matches!(
            screen.status.as_ref().map(|status| status.extra),
            Some(Extra::Closing(_))
        )
}

/// From 1 to `low` and back over `period`, smoothly.
fn breathe(elapsed: Duration, period: Duration, low: f32) -> f32 {
    let wave = (2. * ease_in_out(phase(elapsed, period, Duration::ZERO)) - 1.).abs();
    low + (1. - low) * wave
}

/// Scale of a pop: 0 to 1.15 to 1 over 350 ms, starting after `delay`.
fn pop(elapsed: Duration, delay: Duration) -> f32 {
    let t = fraction(elapsed.saturating_sub(delay), Duration::from_millis(350));
    if t < 0.7 {
        1.15 * ease_out(t / 0.7)
    } else {
        1.15 - 0.15 * ease_out((t - 0.7) / 0.3)
    }
}

fn glyph_text(glyph: &Glyph) -> SharedString {
    match glyph {
        Glyph::Emoji(emoji) | Glyph::Initial(emoji) => SharedString::from(emoji.clone()),
    }
}

/// The picture at the top, with the names under it.
fn picture(
    fitted: &Fitted,
    tween: Tween,
    theme: &Theme,
    elapsed: Duration,
    queued: bool,
) -> AnyElement {
    let row_offset = if queued { QUEUED_OFFSET } else { 0. };
    match &fitted.screen.picture {
        Picture::One(tile) => {
            let pose = Pose::of(tile, fitted.tile, tween, tween.progress(elapsed), queued);
            div()
                .flex()
                .flex_col()
                .items_center()
                .child(anchor(tile, fitted.tile, pose, theme, elapsed))
                .child(names(tile, theme).opacity(pose.shown))
                .into_any_element()
        }
        Picture::Row { tiles, more, mode } => {
            let size = row_size(tiles.len(), more.is_some());
            div()
                .mt(theme.px(row_offset))
                .pt(theme.px(ROW_TOP))
                .h(theme.px(ROW_HEIGHT))
                .flex()
                .items_start()
                .gap(theme.px(ROW_GAP))
                .children(
                    tiles
                        .iter()
                        .map(|tile| row_slot(tile, size, *mode, theme, elapsed)),
                )
                .children(more.as_ref().map(|more| more_slot(more, size, theme)))
                .into_any_element()
        }
        Picture::Swap { from, to } => div()
            .mt(theme.px(row_offset))
            .pt(theme.px(ROW_TOP))
            .h(theme.px(ROW_HEIGHT))
            .flex()
            .items_start()
            .gap(theme.px(ROW_GAP))
            .child(row_slot(from, 72., RowMode::Plug, theme, elapsed))
            .child(
                div().h(theme.px(72.)).flex().items_center().child(
                    svg()
                        .path("icons/arrow.svg")
                        .size(theme.px(20.))
                        .text_color(theme.text_muted),
                ),
            )
            .child(row_slot(to, 72., RowMode::Plug, theme, elapsed))
            .into_any_element(),
    }
}

/// The name under the large picture, and an unnamed YubiKey's serial.
fn names(tile: &Tile, theme: &Theme) -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .items_center()
        .children(tile.name.as_ref().map(|name| {
            div()
                .mt(theme.px(GAP_NAME))
                .w(theme.px(NAMES))
                .text_size(theme.px(12.))
                .line_height(theme.px(LINE_NAME))
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.text_muted)
                .text_center()
                .text_ellipsis()
                .line_clamp(2)
                .child(name.clone())
        }))
        .children(tile.serial.as_ref().map(|serial| {
            div()
                .h(theme.px(LINE_SERIAL))
                .text_size(theme.px(11.))
                .line_height(theme.px(LINE_SERIAL))
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.text_muted)
                .whitespace_nowrap()
                .child(serial.clone())
        }))
}

/// The other tiles of the row a security key was taken from, fading out
/// where they were.
fn departing(
    before: Option<&Screen>,
    tween: Tween,
    theme: &Theme,
    elapsed: Duration,
    queued: bool,
) -> Option<AnyElement> {
    let Tween::FromRow { index, size, .. } = tween else {
        return None;
    };
    let left = 1. - tween.progress(elapsed);
    let Picture::Row { tiles, more, mode } = &before?.picture else {
        return None;
    };
    if left <= 0. {
        return None;
    }
    let slots = tiles.iter().enumerate().map(|(place, tile)| {
        if place == index {
            div().w(theme.px(ROW_SLOT)).into_any_element()
        } else {
            row_slot(tile, size, *mode, theme, elapsed)
        }
    });
    Some(
        div()
            .absolute()
            .left(theme.px(0.))
            .right(theme.px(0.))
            .top(theme.px(PAD_TOP + if queued { QUEUED_OFFSET } else { 0. }))
            .pt(theme.px(ROW_TOP))
            .flex()
            .justify_center()
            .items_start()
            .gap(theme.px(ROW_GAP))
            .opacity(left)
            .children(slots)
            .children(more.as_ref().map(|more| more_slot(more, size, theme)))
            .into_any_element(),
    )
}

/// A tile's fill.
fn tint(face: &Face, theme: &Theme) -> Hsla {
    match face {
        Face::Emoji(_) => theme.avatar_tint,
        Face::Device { .. } => theme.device_tint,
    }
}

/// A tile's face at `size`.
fn face_element(face: &Face, size: f32, theme: &Theme) -> AnyElement {
    match face {
        Face::Emoji(emoji) => div()
            .text_size(theme.px(size * 0.52))
            .child(SharedString::from(emoji.clone()))
            .into_any_element(),
        Face::Device { yubikey } => {
            device(size * 0.4, size * 0.62, *yubikey, theme).into_any_element()
        }
    }
}

/// The large picture in its slot, `size` wide when still, drawn in `pose`:
/// a rounded square, or a circle in the touch's ring.
fn anchor(tile: &Tile, size: f32, pose: Pose, theme: &Theme, elapsed: Duration) -> AnyElement {
    let scale = size / TILE;
    let slot = size + SLOT_MARGIN;
    // The circle is a little larger than the square it was.
    let circle = 92. * scale;
    let across = pose.side + (circle - pose.side) * pose.round;
    let square_radius = pose.side * 26. / 88.;
    let radius = square_radius + (across / 2. - square_radius) * pose.round;
    let mut element = div()
        .relative()
        .size(theme.px(slot))
        .flex()
        .items_center()
        .justify_center();
    if let Frame::Ring { duration } = tile.frame {
        let ring_size = 116. * scale;
        let remaining = 1. - fraction(elapsed, duration);
        for offset in [Duration::ZERO, Duration::from_millis(900)] {
            let t = ease_out(phase(elapsed, Duration::from_millis(1800), offset));
            let pulse = 104. * scale * (0.8 + 0.65 * t);
            element = element.child(
                div()
                    .absolute()
                    .left(theme.px((slot - pulse) / 2.))
                    .top(theme.px((slot - pulse) / 2.))
                    .size(theme.px(pulse))
                    .rounded_full()
                    .bg(theme.accent)
                    .opacity(theme.pulse_opacity * (1. - t) * pose.shown),
            );
        }
        element = element.child(div().absolute().size_full().opacity(pose.shown).child(ring(
            theme,
            (slot - ring_size) / 2.,
            ring_size,
            remaining,
        )));
    }
    let (dx, dy) = pose.offset;
    let shape = Shape {
        side: across,
        radius,
        fill: 1. - pose.dashes,
    };
    let inset = if matches!(tile.frame, Frame::Ring { .. }) {
        2.
    } else {
        4.
    } * scale;
    element
        .child(
            div()
                .relative()
                .left(theme.px(dx))
                .top(theme.px(dy))
                .child(square(tile, tile.frame, shape, theme, elapsed))
                .children((pose.dashes > 0.).then(|| {
                    div()
                        .absolute()
                        .left(theme.px(0.))
                        .top(theme.px(0.))
                        .size(theme.px(across))
                        .rounded(theme.px(radius))
                        .border_2()
                        .border_dashed()
                        .border_color(theme.avatar_missing_border)
                        .opacity(pose.dashes)
                })),
        )
        .children(tile.badge.map(|badge| {
            div()
                .absolute()
                .size_full()
                .opacity(pose.shown)
                .child(badge_element(badge, theme, elapsed, inset))
        }))
        .into_any_element()
}

/// The outline of a tile at a moment: its side, its corners, and how much
/// of its fill shows.
#[derive(Debug, Clone, Copy)]
struct Shape {
    side: f32,
    radius: f32,
    fill: f32,
}

impl Shape {
    /// A still rounded square `side` wide, as a row draws it.
    fn square(side: f32) -> Self {
        Self {
            side,
            radius: side * 0.3,
            fill: 1.,
        }
    }
}

/// A tile as a rounded square (or, rounder, a circle), framed by `frame`.
fn square(tile: &Tile, frame: Frame, shape: Shape, theme: &Theme, elapsed: Duration) -> AnyElement {
    let Shape { side, radius, fill } = shape;
    let base = div()
        .relative()
        .size(theme.px(side))
        .rounded(theme.px(radius))
        .flex()
        .items_center()
        .justify_center()
        .child(face_element(&tile.face, side, theme));
    let filled = tint(&tile.face, theme).opacity(fill);
    let dashed = |element: gpui::Div| {
        element
            .border_2()
            .border_dashed()
            .border_color(theme.avatar_missing_border)
    };
    match frame {
        // A faded tile is faded with its slot, name and all.
        Frame::Solid | Frame::Ring { .. } | Frame::Faded => base.bg(filled).into_any_element(),
        Frame::Missing => dashed(base)
            .opacity(breathe(elapsed, Duration::from_secs(2), 0.5))
            .into_any_element(),
        Frame::Looking { known } => {
            let element = if known { base.bg(filled) } else { dashed(base) };
            element
                .child(runner(theme, side, radius, elapsed))
                .into_any_element()
        }
        Frame::Blink => {
            let blink = breathe(elapsed, Duration::from_secs(1), 0.2);
            base.bg(filled)
                .child(
                    div()
                        .absolute()
                        .left(theme.px(-5.))
                        .top(theme.px(-5.))
                        .size(theme.px(side + 10.))
                        .rounded(theme.px(radius + 5.))
                        .border(theme.px(2.5))
                        .border_color(theme.accent)
                        .opacity(blink),
                )
                .into_any_element()
        }
    }
}

/// A segment of the accent running along a rounded square's outline, once
/// every 1.6 s: being looked for.
fn runner(theme: &Theme, size: f32, radius: f32, elapsed: Duration) -> impl IntoElement {
    let (accent, scale) = (theme.accent, theme.scale);
    let start = phase(elapsed, Duration::from_millis(1600), Duration::ZERO);
    div()
        .absolute()
        .left(theme.px(0.))
        .top(theme.px(0.))
        .size(theme.px(size))
        .child(
            canvas(
                |_, _, _| (),
                move |bounds, (), window, _| {
                    // On the middle of the 2 px outline.
                    let inset = scale;
                    let origin = (
                        f32::from(bounds.origin.x) + inset,
                        f32::from(bounds.origin.y) + inset,
                    );
                    let points = outline(
                        origin,
                        size * scale - 2. * inset,
                        radius * scale - inset,
                        start,
                        0.2,
                    );
                    let width = 3.5 * scale;
                    let mut builder = PathBuilder::stroke(px(width)).with_style(PathStyle::Stroke(
                        StrokeOptions {
                            line_width: width,
                            line_cap: LineCap::Round,
                            line_join: LineJoin::Round,
                            ..StrokeOptions::default()
                        },
                    ));
                    builder.add_polygon(&points, false);
                    match builder.build() {
                        Ok(path) => window.paint_path(path, accent),
                        Err(error) => tracing::debug!(%error, "drawing the runner failed"),
                    }
                },
            )
            .size_full(),
        )
}

/// Points along the outline of a rounded square at `origin`, `size` wide
/// with corners of `radius`, from `start` for `length` of its perimeter
/// (both in turns of the whole), clockwise from the top's middle.
fn outline(
    origin: (f32, f32),
    size: f32,
    radius: f32,
    start: f32,
    length: f32,
) -> Vec<gpui::Point<Pixels>> {
    /// Points along the segment.
    const STEPS: u8 = 48;
    let straight = (size - 2. * radius).max(0.);
    let corner = PI * radius / 2.;
    // From the top's middle: half a side, then corners and sides in turn.
    let pieces = [
        straight / 2.,
        corner,
        straight,
        corner,
        straight,
        corner,
        straight,
        corner,
        straight / 2.,
    ];
    let perimeter: f32 = pieces.iter().sum();
    if perimeter <= 0. {
        return Vec::new();
    }
    (0..=STEPS)
        .map(|step| {
            let distance = (start + length * f32::from(step) / f32::from(STEPS)) * perimeter;
            let mut left = distance.rem_euclid(perimeter);
            let mut at = (8, 1.);
            for (index, piece) in (0_u8..).zip(pieces) {
                if left <= piece {
                    at = (index, if piece > 0. { left / piece } else { 0. });
                    break;
                }
                left -= piece;
            }
            let (x, y) = piece_point(at.0, at.1, origin, size, radius, straight);
            point(px(x), px(y))
        })
        .collect()
}

/// A point `t` (0 to 1) along piece `index` of a rounded square's outline,
/// see [`outline`].
fn piece_point(
    index: u8,
    t: f32,
    (x0, y0): (f32, f32),
    size: f32,
    radius: f32,
    straight: f32,
) -> (f32, f32) {
    let corner = |cx: f32, cy: f32, from: f32| {
        let angle = (from + t * 90.).to_radians();
        (cx + radius * angle.cos(), cy + radius * angle.sin())
    };
    let (right, bottom) = (x0 + size, y0 + size);
    match index {
        0 => (x0 + size / 2. + t * straight / 2., y0),
        1 => corner(right - radius, y0 + radius, -90.),
        2 => (right, y0 + radius + t * straight),
        3 => corner(right - radius, bottom - radius, 0.),
        4 => (right - radius - t * straight, bottom),
        5 => corner(x0 + radius, bottom - radius, 90.),
        6 => (x0, bottom - radius - t * straight),
        7 => corner(x0 + radius, y0 + radius, 180.),
        _ => (x0 + radius + t * straight / 2., y0),
    }
}

/// A tile in a row, with its name or serial and the keys it holds under it.
fn row_slot(tile: &Tile, size: f32, mode: RowMode, theme: &Theme, elapsed: Duration) -> AnyElement {
    let frame = match mode {
        RowMode::Select => Frame::Blink,
        RowMode::Plug => tile.frame,
    };
    let small = |element: gpui::Div| {
        element
            .text_size(theme.px(11.))
            .line_height(theme.px(14.))
            .font_weight(FontWeight::MEDIUM)
    };
    let slot = div()
        .w(theme.px(ROW_SLOT))
        .flex()
        .flex_col()
        .items_center()
        .gap(theme.px(5.))
        .child(square(tile, frame, Shape::square(size), theme, elapsed))
        .children(tile.name.clone().map(|name| {
            small(div())
                .w_full()
                .text_color(theme.text_muted)
                .text_center()
                .text_ellipsis()
                .line_clamp(2)
                .child(name)
        }))
        .children(tile.serial.clone().map(|serial| {
            small(div())
                .text_color(theme.text_muted)
                .whitespace_nowrap()
                .child(serial)
        }))
        .children(tile.keys.iter().map(|(glyph, label)| {
            small(div())
                .mt(theme.px(-2.))
                .w_full()
                .flex()
                .justify_center()
                .gap(theme.px(3.))
                .text_color(theme.text)
                .child(div().flex_none().child(glyph_text(glyph)))
                .child(div().min_w(theme.px(0.)).truncate().child(label.clone()))
        }));
    // The wrong one is faded whole, its name too.
    if tile.frame == Frame::Faded {
        slot.opacity(0.45).into_any_element()
    } else {
        slot.into_any_element()
    }
}

/// The `+N` tile: the next two faces, small, and how many aren't shown.
fn more_slot(more: &More, size: f32, theme: &Theme) -> AnyElement {
    div()
        .w(theme.px(ROW_SLOT))
        .flex()
        .flex_col()
        .items_center()
        .gap(theme.px(5.))
        .child(
            div()
                .size(theme.px(size))
                .rounded(theme.px(Shape::square(size).radius))
                .border_2()
                .border_dashed()
                .border_color(theme.avatar_missing_border)
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(theme.px(2.))
                .child(div().flex().gap(theme.px(2.)).items_center().children(
                    more.faces.iter().map(|face| {
                        match face {
                            Face::Emoji(emoji) => div()
                                .text_size(theme.px(14.))
                                .child(SharedString::from(emoji.clone()))
                                .into_any_element(),
                            Face::Device { yubikey } => {
                                device(9., 14., *yubikey, theme).into_any_element()
                            }
                        }
                    }),
                ))
                .child(
                    div()
                        .text_size(theme.px(12.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.text_muted)
                        .child(format!("+{}", more.count)),
                ),
        )
        .child(
            div()
                .text_size(theme.px(11.))
                .line_height(theme.px(14.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.text_muted)
                .child("more"),
        )
        .into_any_element()
}

/// The countdown ring at `inset` in its slot, `size` wide: a track and an
/// arc from 12 o'clock that drains counter-clockwise as `remaining` goes
/// from 1 to 0.
fn ring(theme: &Theme, inset: f32, size: f32, remaining: f32) -> impl IntoElement {
    let (track, arc, scale) = (theme.ring_track, theme.accent, theme.scale);
    div()
        .absolute()
        .left(theme.px(inset))
        .top(theme.px(inset))
        .size(theme.px(size))
        .child(
            canvas(
                |_, _, _| (),
                move |bounds, (), window, _| {
                    let center = bounds.center();
                    let (radius, width) = ((size / 2. - 3.) * scale, 4. * scale);
                    paint_arc(window, center, radius, 0., 1., width, track);
                    if remaining > 0. {
                        paint_arc(window, center, radius, 0., remaining, width, arc);
                    }
                },
            )
            .size_full(),
        )
}

/// Strokes an arc around `center`, from `start` to `start + length` turns
/// (0 is 12 o'clock, clockwise).
fn paint_arc(
    window: &mut Window,
    center: gpui::Point<Pixels>,
    radius: f32,
    start: f32,
    length: f32,
    width: f32,
    color: Hsla,
) {
    /// Straight pieces in a whole circle.
    const STEPS: u8 = 96;
    let mut builder = PathBuilder::stroke(px(width)).with_style(PathStyle::Stroke(StrokeOptions {
        line_width: width,
        line_cap: LineCap::Round,
        line_join: LineJoin::Round,
        ..StrokeOptions::default()
    }));
    let (x, y) = (f32::from(center.x), f32::from(center.y));
    let points: Vec<_> = (0..=STEPS)
        .map(|step| {
            let turn = start + length * f32::from(step) / f32::from(STEPS);
            let angle = turn * 2. * PI - PI / 2.;
            point(px(x + radius * angle.cos()), px(y + radius * angle.sin()))
        })
        .collect();
    builder.add_polygon(&points, length >= 1.);
    match builder.build() {
        Ok(path) => window.paint_path(path, color),
        Err(error) => tracing::debug!(%error, "drawing an arc failed"),
    }
}

/// The drawing of a security key, `width` by `height`: a body with its key
/// ring hole and a contact, gold for a YubiKey, neutral for another make.
fn device(width: f32, height: f32, yubikey: bool, theme: &Theme) -> impl IntoElement {
    let diameter = width * 0.4;
    div()
        .relative()
        .w(theme.px(width))
        .h(theme.px(height))
        .rounded(theme.px(width * 0.26))
        .bg(theme.surface)
        .child(
            svg()
                .path("icons/device-frame.svg")
                .absolute()
                .left(theme.px(0.))
                .top(theme.px(0.))
                .w(theme.px(width))
                .h(theme.px(height))
                .text_color(theme.text),
        )
        .child(
            div()
                .absolute()
                .left(theme.px((width - diameter) / 2.))
                .top(theme.px(height * 0.6 - diameter / 2.))
                .size(theme.px(diameter))
                .rounded_full()
                .bg(if yubikey {
                    theme.warning
                } else {
                    theme.dot_hollow
                }),
        )
}

/// A status badge, `inset` from the slot's corner.
fn badge_element(badge: Badge, theme: &Theme, elapsed: Duration, inset: f32) -> impl IntoElement {
    let (fill, ink, icon) = match badge {
        Badge::Plug => (theme.accent, theme.on_accent, Some("icons/plug.svg")),
        Badge::Replug => (theme.warning, theme.on_warning, Some("icons/replug.svg")),
        Badge::Clock => (theme.warning, theme.on_warning, Some("icons/clock.svg")),
        Badge::Pencil => (theme.warning, theme.on_warning, Some("icons/pencil.svg")),
        Badge::Lock => (theme.error, theme.on_accent, Some("icons/lock.svg")),
        Badge::Failed => (theme.error, theme.on_accent, Some("icons/failed.svg")),
        Badge::Done => (theme.success, theme.on_success, Some("icons/done.svg")),
        Badge::Again => match theme.mode {
            Mode::Light => (theme.accent, theme.on_accent, None),
            Mode::Dark => (theme.text, theme.surface, None),
        },
    };
    let scale = if badge == Badge::Done {
        pop(elapsed, Duration::ZERO)
    } else {
        1.
    };
    let lift = if badge == Badge::Replug {
        -4. * (1.
            - (2. * ease_in_out(phase(elapsed, Duration::from_millis(1600), Duration::ZERO)) - 1.)
                .abs())
    } else {
        0.
    };
    // 32 px: a fill in a 3 px ring of the surface colour. The ring is a
    // second circle: as a border, the fill's edge would show through it.
    let size = 32. * scale;
    let shrink = (32. - size) / 2.;
    let ring = div()
        .absolute()
        .right(theme.px(inset + shrink))
        .bottom(theme.px(inset + shrink - lift))
        .flex()
        .rounded_full()
        .bg(theme.surface)
        .p(theme.px(3. * scale));
    let fill = div()
        .flex()
        .items_center()
        .justify_center()
        .rounded_full()
        .bg(fill)
        .text_color(ink);
    match icon {
        Some(path) => ring
            .size(theme.px(size))
            // Nothing to draw yet at the start of a pop.
            .child(
                fill.size_full().children(
                    (scale > 0.05)
                        .then(|| svg().path(path).size(theme.px(14. * scale)).text_color(ink)),
                ),
            )
            .into_any_element(),
        // The design's pill is 32 px high including its ring.
        None => ring
            .h(theme.px(32.))
            .child(
                fill.h_full()
                    .min_w(theme.px(26.))
                    .px(theme.px(6.))
                    .text_size(theme.px(13.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("2×"),
            )
            .into_any_element(),
    }
}

/// A fact as a chip of `lines` lines at most: its icon and its parts in
/// one text that wraps. The chip's size is its first part's: a command
/// alone is set a little smaller than the tinted chip's words.
fn chip(fact: &Fact, lines: usize, theme: &Theme) -> AnyElement {
    let target = matches!(fact.kind, FactKind::Target | FactKind::Warning);
    let claim = matches!(fact.kind, FactKind::Claim | FactKind::File);
    let line_height = if target { 20. } else { 18. };
    let style = |look: Look| fit::Style::Chip { target, look };
    let size = fact
        .parts
        .first()
        .map_or(13., |part| text_style(style(part.look), theme).0);
    // As fitted: a host's text already breaks where it should.
    let text: String = fact.parts.iter().map(|part| part.text.as_str()).collect();
    let runs: Vec<TextRun> = fact
        .parts
        .iter()
        .filter(|part| !part.text.is_empty())
        .map(|part| TextRun {
            len: part.text.len(),
            font: text_style(style(part.look), theme).1,
            // What a process says is muted but for its program.
            color: match (part.look, claim) {
                (Look::Soft, _) | (Look::Plain | Look::Mono, true) => theme.text_muted,
                _ => theme.text,
            },
            background_color: None,
            underline: None,
            strikethrough: None,
        })
        .collect();
    let icon_color = match fact.kind {
        FactKind::Target => theme.accent,
        FactKind::Warning => theme.warning_text,
        FactKind::Neutral | FactKind::Claim | FactKind::File => theme.text_muted,
    };
    // The icon sits on the first line.
    let icon_top = (line_height - 14.) / 2.;
    let icon: AnyElement = match &fact.icon {
        Icon::Key(Some(emoji)) => div()
            .flex_none()
            .mt(theme.px(icon_top))
            .w(theme.px(14.))
            .h(theme.px(14.))
            .flex()
            .items_center()
            .justify_center()
            .text_size(theme.px(13.))
            .line_height(theme.px(14.))
            .child(SharedString::from(emoji.clone()))
            .into_any_element(),
        icon => svg()
            .path(icon_path(icon))
            .flex_none()
            .mt(theme.px(icon_top))
            .size(theme.px(14.))
            .text_color(icon_color)
            .into_any_element(),
    };
    let base = div()
        .w_full()
        .rounded(theme.px(8.))
        .flex()
        .items_start()
        .gap(theme.px(8.))
        .text_size(theme.px(size))
        .line_height(theme.px(line_height));
    // A dashed chip's border takes a pixel of its padding.
    let framed = match fact.kind {
        FactKind::Target => base.bg(theme.chip).px(theme.px(10.)).py(theme.px(5.)),
        FactKind::Warning => base
            .bg(theme.chip_warning)
            .px(theme.px(10.))
            .py(theme.px(5.)),
        FactKind::Neutral => base.bg(theme.field).px(theme.px(10.)).py(theme.px(4.)),
        FactKind::Claim | FactKind::File => base
            .px(theme.px(9.))
            .py(theme.px(3.))
            .border_1()
            .border_dashed()
            .border_color(theme.avatar_missing_border),
    };
    framed
        .child(icon)
        .child(
            div()
                .flex_1()
                .min_w(theme.px(0.))
                .text_ellipsis()
                .line_clamp(lines.max(1))
                .child(StyledText::new(SharedString::from(text)).with_runs(runs)),
        )
        .into_any_element()
}

/// The asset of a fact's icon.
fn icon_path(icon: &Icon) -> &'static str {
    match icon {
        Icon::Globe => "icons/globe.svg",
        Icon::Alert => "icons/alert.svg",
        Icon::Route => "icons/route.svg",
        Icon::Key(_) => "icons/key.svg",
        Icon::Git => "icons/git.svg",
        Icon::Pen => "icons/pen.svg",
        Icon::File => "icons/file.svg",
        Icon::Terminal => "icons/terminal.svg",
        Icon::Clock => "icons/fact-clock.svg",
        Icon::Window => "icons/window.svg",
        Icon::Card => "icons/card.svg",
    }
}

/// The status line, and the dots or the closing line with it.
fn status_line(status: &crate::screen::Status, theme: &Theme, elapsed: Duration) -> AnyElement {
    let color = match status.tone {
        Tone::Error => theme.error,
        Tone::Warning => theme.warning_text,
    };
    div()
        .mt(theme.px(GAP_STATUS))
        .w_full()
        .flex()
        .flex_col()
        .items_center()
        .child(
            div()
                .w_full()
                .text_size(theme.px(13.))
                .line_height(theme.px(LINE_STATUS))
                .font_weight(FontWeight::MEDIUM)
                .text_color(color)
                .text_center()
                .text_ellipsis()
                .line_clamp(2)
                .child(status.text.clone()),
        )
        .children(match status.extra {
            Extra::None => None,
            Extra::Tries(left) => Some(tries(theme, left).into_any_element()),
            Extra::Closing(duration) => Some(closing(theme, elapsed, duration).into_any_element()),
        })
        .into_any_element()
}

fn try_again(theme: &Theme, cx: &mut Context<Popup>) -> impl IntoElement {
    div()
        .id("retry")
        .h(theme.px(44.))
        .px(theme.px(20.))
        .rounded(theme.px(12.))
        .bg(theme.accent)
        .text_color(theme.on_accent)
        .flex()
        .items_center()
        .gap(theme.px(10.))
        .text_size(theme.px(15.))
        .font_weight(FontWeight::SEMIBOLD)
        .on_click(cx.listener(|this, _, _, cx| this.submit(cx)))
        .child("Try again")
        .child(div().text_size(theme.px(12.)).opacity(0.85).child("↵"))
}

fn command_box(theme: &Theme, command: &'static str) -> impl IntoElement {
    div()
        .w_full()
        .h(theme.px(fit::COMMAND))
        .rounded(theme.px(12.))
        .bg(theme.field)
        .flex()
        .items_center()
        .justify_center()
        .font_family(theme.mono.clone())
        .font_features(theme.mono_features.clone())
        .text_size(theme.px(13.))
        .child(command)
}

/// The PIN tries left, as dots, and how many.
fn tries(theme: &Theme, left: u32) -> impl IntoElement {
    div()
        .mt(theme.px(GAP_EXTRA))
        .flex()
        .flex_col()
        .items_center()
        .child(
            div()
                .flex()
                .gap(theme.px(5.))
                .children((0..TOTAL_TRIES).map(|index| {
                    let dot = div().size(theme.px(7.)).rounded_full();
                    if index < left {
                        dot.bg(theme.dot_filled)
                    } else {
                        dot.border(theme.px(1.5)).border_color(theme.dot_hollow)
                    }
                })),
        )
        .child(
            div()
                .mt(theme.px(4.))
                .text_size(theme.px(12.))
                .line_height(theme.px(16.))
                .text_color(theme.text_muted)
                .child(crate::screen::tries_left(left)),
        )
}

/// The loaded keys, popping in one after another.
fn tiles(theme: &Theme, elapsed: Duration, glyphs: &[Glyph], more: usize) -> impl IntoElement {
    /// A loaded key's tile.
    const SIDE: f32 = 32.;
    div()
        .mt(theme.px(GAP_FACTS))
        .flex()
        .items_center()
        .gap(theme.px(6.))
        .children((0_u32..).zip(glyphs).map(|(index, tile)| {
            let delay = Duration::from_millis(100).saturating_mul(index);
            let size = SIDE * pop(elapsed, delay);
            let weight = match tile {
                Glyph::Emoji(_) => FontWeight::NORMAL,
                Glyph::Initial(_) => FontWeight::MEDIUM,
            };
            div()
                .size(theme.px(SIDE))
                .flex()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .size(theme.px(size))
                        .rounded(theme.px(10. * size / SIDE))
                        .bg(theme.avatar_tint)
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(theme.px(17. * size / SIDE))
                        .font_weight(weight)
                        .child(glyph_text(tile)),
                )
        }))
        .children((more > 0).then(|| {
            div()
                .text_size(theme.px(12.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme.text_muted)
                .child(format!("+{more}"))
        }))
}

/// The line that drains until a final screen closes.
fn closing(theme: &Theme, elapsed: Duration, duration: Duration) -> impl IntoElement {
    div()
        .mt(theme.px(8.))
        .w(theme.px(64.))
        .h(theme.px(3.))
        .rounded(theme.px(2.))
        .bg(theme.ring_track)
        .child(
            div()
                .h(theme.px(3.))
                .w(theme.px(64. * (1. - fraction(elapsed, duration))))
                .rounded(theme.px(2.))
                .bg(theme.dot_hollow),
        )
}

/// The PIN field's shake after a wrong PIN: (progress, offset in px).
const SHAKE: [(f32, f32); 6] = [
    (0., 0.),
    (0.2, -7.),
    (0.4, 7.),
    (0.6, -4.),
    (0.8, 4.),
    (1., 0.),
];

/// The PIN field's horizontal offset `t` (0 to 1) into its shake.
fn shake_offset(t: f32) -> f32 {
    SHAKE
        .windows(2)
        .find_map(|pair| match *pair {
            [(from_t, from), (to_t, to)] if (from_t..=to_t).contains(&t) && to_t > from_t => {
                Some(from + (to - from) * (t - from_t) / (to_t - from_t))
            }
            _ => None,
        })
        .unwrap_or(0.)
}

/// The 52 px field with its 2 px ring.
fn field_shell(theme: &Theme, error: bool) -> gpui::Div {
    div()
        .w_full()
        .h(theme.px(52.))
        .rounded(theme.px(14.))
        .bg(if error {
            theme.field_error
        } else {
            theme.field
        })
        .border_2()
        .border_color(if error { theme.error } else { theme.accent })
        .flex()
        .items_center()
        .gap(theme.px(10.))
        .pl(theme.px(14.))
        .pr(theme.px(4.))
}

/// The 40 px accent square with an icon, inside a field.
fn action_square(theme: &Theme, icon: &'static str, opacity: f32) -> impl IntoElement {
    div()
        .size(theme.px(40.))
        .rounded(theme.px(11.))
        .bg(theme.accent)
        .opacity(opacity)
        .flex()
        .items_center()
        .justify_center()
        .child(
            svg()
                .path(icon)
                .size(theme.px(18.))
                .text_color(theme.on_accent),
        )
}

fn pin_field(
    theme: &Theme,
    elapsed: Duration,
    typed: usize,
    error: bool,
    cx: &mut Context<Popup>,
) -> AnyElement {
    let shake = if error {
        shake_offset(fraction(elapsed, Duration::from_millis(400)))
    } else {
        0.
    };
    let text = if typed == 0 {
        div()
            .text_size(theme.px(15.))
            .text_color(theme.placeholder)
            .child("PIN")
    } else {
        div()
            .text_size(theme.px(20.))
            .text_color(theme.text)
            .child("•".repeat(typed))
    };
    field_shell(theme, error)
        .relative()
        .left(theme.px(shake))
        .child(div().flex_1().line_height(relative(1.21)).child(text))
        .child(
            div()
                .id("submit")
                .on_click(cx.listener(|this, _, _, cx| this.submit(cx)))
                .child(action_square(
                    theme,
                    "icons/submit.svg",
                    if typed == 0 { 0.45 } else { 1. },
                )),
        )
        .into_any_element()
}

fn close_button(
    screen: &Screen,
    theme: &Theme,
    opacity: f32,
    cx: &mut Context<Popup>,
) -> Option<AnyElement> {
    screen.close.label()?;
    Some(
        div()
            .id("close")
            .opacity(opacity)
            .absolute()
            .top(theme.px(10.))
            .right(theme.px(10.))
            .size(theme.px(44.))
            .rounded_full()
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _, _, cx| this.close(cx)))
            .child(
                svg()
                    .path("icons/close.svg")
                    .size(theme.px(16.))
                    .text_color(theme.text_muted),
            )
            .into_any_element(),
    )
}

/// The pill with the waiting requests' emoji and their number.
fn queue_pill(waiting: &[Queued], theme: &Theme) -> Option<AnyElement> {
    if waiting.is_empty() {
        return None;
    }
    let circles = waiting.iter().take(2).enumerate().map(|(index, queued)| {
        let circle = div()
            .size(theme.px(24.))
            .rounded_full()
            .bg(theme.device_tint)
            .border_2()
            .border_color(theme.field)
            .flex()
            .items_center()
            .justify_center()
            .text_size(theme.px(13.))
            .map(|circle| match &queued.key {
                Some(key) => circle.child(glyph_text(&glyph(key))),
                None => circle.child(
                    svg()
                        .path("icons/device-outline.svg")
                        .w(theme.px(8.))
                        .h(theme.px(12.))
                        .text_color(theme.text_muted),
                ),
            });
        if index > 0 {
            circle.ml(theme.px(-8.))
        } else {
            circle
        }
    });
    Some(
        div()
            .absolute()
            .top(theme.px(18.))
            .left(theme.px(16.))
            .h(theme.px(30.))
            .rounded(theme.px(15.))
            .bg(theme.field)
            .flex()
            .items_center()
            .pl(theme.px(3.))
            .pr(theme.px(10.))
            .gap(theme.px(6.))
            .child(div().flex().children(circles))
            .child(
                div()
                    .text_size(theme.px(12.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme.text_muted)
                    .child(format!("+{}", waiting.len())),
            )
            .into_any_element(),
    )
}
