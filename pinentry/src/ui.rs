//! The popup window: renders a [`Screen`] in design v7.1 and turns keys and
//! clicks into answers for the agent.
//!
//! Everything sits where the design puts it, on every screen: the picture,
//! the headline's top, the message, the slot and the footer. What fits is
//! decided once per screen ([`crate::fit`]), measured with the fonts it is
//! drawn with. Every motion is computed from the time since the screen
//! appeared, and the window asks for another frame while anything moves. A
//! wait's fuse moves a few pixels a second: it is drawn anew a few times a
//! second ([`fuse::TICK`]), not every frame.
//!
//! A screen with a card (a host key's fingerprint) makes the window taller
//! by the card and as much again above the popup: the window stays centred
//! where the compositor centres it, and so does the popup.

use std::f32::consts::PI;
use std::time::{Duration, Instant};

use gpui::{
    AnyElement, ClipboardItem, Context, FocusHandle, Font, FontStyle, FontWeight, Hsla,
    IntoElement, KeyDownEvent, LineCap, LineJoin, ModifiersChangedEvent, MouseButton, PathBuilder,
    PathStyle, Pixels, Render, SharedString, StrokeOptions, StyledText, Subscription, TextRun,
    Transformation, Window, WindowAppearance, WindowTextSystem, canvas, div, linear_color_stop,
    linear_gradient, point, prelude::*, px, radians, size, svg,
};
use skagent_popup::style::{DetailsKey, Style};
use skagent_popup::{Queued, State};

use crate::answers::Answers;
use crate::caret;
use crate::fit::{
    self, BADGE, CARD_PAD, COMMAND_GAP, CONTENT, FOOTER, FOOTER_TOP, Fitted, HEADLINE,
    HEADLINE_SMALL, HEADLINE_TOP, HEIGHT, Kind, LINE, LOADED, LOADED_GAP, Laid, MESSAGE_GAP,
    MESSAGE_LINE, Measure, PAD_X, PICTURE, PICTURE_TOP, PILL_PAD, PLAIN_GAP, RADIUS, RING_RADIUS,
    RING_STROKE, Row, Run, SLOT_HEIGHT, SLOT_TOP, SMALL_TILE, TILE, TILE_GAP, TILE_RADIUS, WIDTH,
};
use crate::fuse::{self, Outline};
use crate::motion::{CROSSFADE, Pose, Tween, ease_out, fraction, phase};
use crate::pin::PinInput;
use crate::screen::{
    Badge, Breaks, Close, Detail, Face, Field, Fingerprint, Frame, Fuse, Glyph, Hours, Identity,
    Line, Look, Mark, Note, NoteIcon, NoteRow, Picture, Plain, Ring, RowIcon, Screen, Slot, Span,
    Tone, Value, Words, card_hint, glyph, text_of,
};
use crate::theme::{Fonts, Mode, Shade, Theme};

/// Short motions (pops, shakes) are over by then.
const INTRO: Duration = Duration::from_millis(1200);

/// How long the window may take to grow for a card. A window manager that
/// doesn't let it grow gets the popup without the card (the fingerprint is
/// in Details all the same), rather than a popup that never says SHOWN.
const GROWING: Duration = Duration::from_millis(600);

/// How long a screen that closes by itself fades out.
const FADE_OUT: Duration = Duration::from_millis(120);

/// How long keys are ignored after the next request in line took the
/// window from one the user ended.
const KEYS_AFTER_SWAP: Duration = Duration::from_millis(300);

/// Details, open: the picture and the headline beside it.
const DETAILS_PAD: f32 = 22.;
/// The small picture of Details.
const DETAILS_PICTURE: f32 = 48.;
/// The labels' column of Details.
const DETAILS_LABEL: f32 = 88.;
/// Between the labels and the values.
const DETAILS_GAP: f32 = 12.;
/// Where the list of Details starts.
const DETAILS_TOP: f32 = DETAILS_PAD + DETAILS_PICTURE + 18.;
/// How far the list of Details fades out at its bottom.
const DETAILS_FADE: f32 = 18.;

/// Where the keyboard is, once Tab moved it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    /// The PIN field, or the slot's button.
    Slot,
    /// The PIN's submit button.
    Submit,
    /// Details.
    Details,
    /// Cancel, in the footer.
    Close,
}

/// Whether Details is open, and its key held.
#[derive(Debug, Clone, Copy, Default)]
struct Details {
    open: bool,
    /// The key that opens Details is down, and no other key came since.
    held: bool,
}

/// What is shown right now.
struct Shown {
    seq: u64,
    screen: Screen,
    since: Instant,
    /// When its state came from the agent: a wait counts down from there,
    /// also when a final screen before it kept it a moment.
    received: Instant,
    /// The screen it replaced, if any: what looks the same stays as it is
    /// while the rest fades in, so states swap in place. A window's first
    /// screen fades in whole.
    before: Option<Screen>,
    /// What fits of `screen`.
    fitted: Option<Fitted>,
    /// How long its countdown stood still while the pointer rested on its
    /// card, so far.
    paused: Duration,
    /// Since when it stands still, while it does.
    paused_since: Option<Instant>,
    /// Whether cancelling it ends its request
    /// ([`State::cancel_ends_request`]).
    cancel_ends: bool,
    /// It took the window from a request the user ended while it waited in
    /// line: drawn whole at once, no crossfade, and keys are ignored for
    /// [`KEYS_AFTER_SWAP`], so a repeated Esc or Enter can't land on it.
    swapped: bool,
}

impl Shown {
    /// How long it has been shown, less the time its countdown stood
    /// still: what the closing ring and a final screen's moment count.
    fn counted(&self) -> Duration {
        let standing = self
            .paused_since
            .map_or(Duration::ZERO, |since| since.elapsed());
        self.since
            .elapsed()
            .saturating_sub(self.paused)
            .saturating_sub(standing)
    }
}

/// What follows a final screen's moment.
#[derive(Debug, Clone, Copy)]
enum AfterLinger {
    /// The state that came meanwhile.
    Pending,
    /// The end: the agent closed the input.
    Quit,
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
    /// A state that waits for a final screen to have had its moment, and
    /// when it came.
    pending: Option<(u64, State, Instant)>,
    /// The agent closed the input: nothing follows.
    ended: bool,
    /// The state whose `SHOWN` is on its way: sent with the next frame.
    shown_due: Option<u64>,
    /// The state the agent was told is on the screen. Answers come after
    /// that: the agent takes none for a prompt it can't know is there.
    shown_said: Option<u64>,
    /// Details: open or not.
    details: Details,
    /// Where Tab moved the keyboard, if it did.
    focused: Option<Focus>,
    /// The window's height asked for, in design pixels, and when.
    height: (f32, Instant),
    /// When something was copied: the copy button says so for a moment.
    copied: Option<Instant>,
    /// A wait's fuse is to be drawn anew soon.
    ticking: bool,
    /// When states arrive, for a preview; else the time they do.
    clock: Option<jiff::Zoned>,
    /// How clock times are written: as the locale says.
    hours: Hours,
    /// The keyboard and the PIN field's caret.
    caret: Caret,
    /// When the popup began to fade out: a screen that closes by itself
    /// does, for [`FADE_OUT`]; Esc and Close leave at once.
    fading: Option<Instant>,
    /// The state whose request the user ended while others waited in
    /// line: the next state swaps in ([`Shown::swapped`]).
    ended_in_line: Option<u64>,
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
            details: Details::default(),
            focused: None,
            height: (HEIGHT, Instant::now()),
            copied: None,
            ticking: false,
            clock: None,
            hours: Hours::of_locale(|name| std::env::var(name).ok()),
            caret: Caret {
                keyboard: false,
                watch: None,
                since: Instant::now(),
                steady: false,
                blink: caret::Blink::default(),
                blinking: false,
            },
            fading: None,
            ended_in_line: None,
        }
    }

    /// Draws anew when `window` gets or loses the keyboard.
    pub fn watch_keyboard(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.caret.watch = Some(cx.observe_window_activation(window, |_, _, cx| {
            cx.notify();
        }));
    }

    /// The caret doesn't blink: for previews and screenshots.
    pub fn steady_caret(&mut self) {
        self.caret.steady = true;
    }

    /// Asks the desktop how its caret blinks, and blinks so once it
    /// answered: by default until then, and if it doesn't.
    pub fn follow_desktop(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let blink = cx
                .background_executor()
                .spawn(crate::desktop::caret_blink())
                .await;
            let _gone = this.update(cx, |popup, cx| {
                popup.caret.blink = blink;
                cx.notify();
            });
        })
        .detach();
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
        let received = Instant::now();
        match self.remaining_linger() {
            Some(remaining) => {
                tracing::debug!(
                    seq,
                    remaining_ms = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX),
                    "held back while the final screen has its moment"
                );
                let first = self.pending.is_none();
                self.pending = Some((seq, state, received));
                if first {
                    self.after_linger(AfterLinger::Pending, cx);
                }
            }
            None => self.apply(seq, &state, received),
        }
        cx.notify();
    }

    /// Draws in `style` with `fonts` from now on.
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
        // Held back for a request that is over: a prompt or a wait nobody
        // answers any more isn't shown, a final screen still is.
        if let Some((seq, state, _)) = &self.pending
            && !state.ends_request()
        {
            tracing::debug!(
                seq = *seq,
                "dropped: its request ended while it was held back"
            );
            self.pending = None;
        }
        let stays = self.shown.as_ref().is_some_and(|shown| {
            shown.screen.lingers.is_none() && shown.screen.close == Close::Close
        });
        if stays || self.pending.is_some() {
            return;
        }
        self.after_linger(AfterLinger::Quit, cx);
    }

    fn apply(&mut self, seq: u64, state: &State, received: Instant) {
        // When it came, for when a grant ends: the agent counts from when
        // it sent the state.
        let now = self.clock.clone().unwrap_or_else(jiff::Zoned::now);
        let arrived = jiff::SignedDuration::try_from(received.elapsed())
            .ok()
            .and_then(|ago| now.checked_sub(ago).ok())
            .unwrap_or(now);
        let screen = Screen::at_in(state, &arrived, self.hours);
        self.field_error = matches!(
            screen.slot,
            Slot::Pin {
                tone: Field::Error,
                ..
            }
        );
        if let Some(pin) = self.pin.as_mut() {
            pin.clear();
        }
        // Details stays open for the next screen of a request, if it has
        // them and nothing needs saying above the slot, which Details
        // covers: a wrong PIN closes them. The keyboard goes back to the
        // slot.
        self.details.open &= screen.has_details() && screen.message.is_none();
        self.focused = None;
        let swapped = self.ended_in_line.take().is_some_and(|ended| seq > ended);
        let before = self
            .shown
            .take()
            .map(|shown| shown.screen)
            .filter(|_| !swapped);
        self.shown = Some(Shown {
            seq,
            screen,
            since: Instant::now(),
            received,
            before,
            fitted: None,
            paused: Duration::ZERO,
            paused_since: None,
            cancel_ends: state.cancel_ends_request(),
            swapped,
        });
        self.caret.since = Instant::now();
    }

    /// Runs `then` once the final screen shown had its moment: again later
    /// if its countdown stood still meanwhile.
    fn after_linger(&mut self, then: AfterLinger, cx: &mut Context<Self>) {
        match self.remaining_linger() {
            Some(remaining) => Self::after(remaining, cx, move |this, cx| {
                this.after_linger(then, cx);
            }),
            None => match then {
                AfterLinger::Pending => {
                    if let Some((seq, state, received)) = self.pending.take() {
                        self.apply(seq, &state, received);
                        // Its own moment, then gone, where nothing follows.
                        if self.ended {
                            self.end(cx);
                        }
                        cx.notify();
                    }
                }
                AfterLinger::Quit => self.fade_out(cx),
            },
        }
    }

    /// Fades out, then quits: a screen that closes by itself.
    fn fade_out(&mut self, cx: &mut Context<Self>) {
        if self.fading.is_some() {
            return;
        }
        self.fading = Some(Instant::now());
        cx.notify();
        Self::after(FADE_OUT, cx, |_, cx| cx.quit());
    }

    /// The pointer rests on the card under the popup (`over`), or left it:
    /// a final screen's countdown stands still meanwhile, so its card can
    /// be read to the end.
    fn hover_card(&mut self, over: bool, cx: &mut Context<Self>) {
        let Some(shown) = self.shown.as_mut() else {
            return;
        };
        if shown.screen.lingers.is_none() {
            return;
        }
        match (over, shown.paused_since) {
            (true, None) => shown.paused_since = Some(Instant::now()),
            (false, Some(since)) => {
                shown.paused = shown.paused.saturating_add(since.elapsed());
                shown.paused_since = None;
            }
            _ => {}
        }
        cx.notify();
    }

    /// How long the final screen shown still has to stay, if any.
    fn remaining_linger(&self) -> Option<Duration> {
        let shown = self.shown.as_ref()?;
        let lingers = shown.screen.lingers?;
        let remaining = lingers.saturating_sub(shown.counted());
        // While it stands still, look again a moment later.
        if shown.paused_since.is_some() {
            return Some(remaining.max(Duration::from_millis(100)));
        }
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

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(shown) = self.shown.as_ref() else {
            return;
        };
        // Not while the screen still fades in: see `shown_said`.
        if self.shown_said != Some(shown.seq) {
            return;
        }
        match shown.screen.slot {
            Slot::Pin { .. } => {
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
            Slot::TryAgain => {
                self.answers
                    .send(skagent_popup::retry_line(shown.seq).as_bytes());
                tracing::debug!(seq = shown.seq, "asked to try again");
            }
            Slot::Close => return self.close(window, cx),
            Slot::None | Slot::Touch { .. } | Slot::Plug { .. } | Slot::Looking { .. } => {
                return;
            }
        }
        cx.notify();
    }

    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(shown) = self.shown.as_ref() else {
            return;
        };
        match shown.screen.close {
            Close::Cancel => {
                let seq = shown.seq;
                // Nothing more is shown for the request and nothing waits
                // in line: gone at once, not once the agent closes the
                // popup, which hands it to no other request. With requests
                // in line the window stays for the next: a new one might
                // open without the keyboard.
                if shown.cancel_ends && (self.ended || self.waiting.is_empty()) {
                    self.answers.send(skagent_popup::leave_line(seq).as_bytes());
                    tracing::debug!(seq, "cancelled");
                    tracing::debug!("the request ended: leaving");
                    // Off the screen now: quitting takes GPUI a moment.
                    window.remove_window();
                    cx.quit();
                    return;
                }
                self.answers
                    .send(skagent_popup::cancel_line(seq).as_bytes());
                tracing::debug!(seq, "cancelled");
                if shown.cancel_ends {
                    tracing::debug!("the request ended: staying for the requests in line");
                    self.ended_in_line = Some(seq);
                }
            }
            Close::Close => {
                // A final screen: on to what's next, or gone. The agent
                // hears of it: it may keep the popup for a failure that
                // stays until closed.
                if let Some((seq, state, received)) = self.pending.take() {
                    self.apply(seq, &state, received);
                    if self.ended {
                        self.end(cx);
                    }
                } else if !self.ended && !self.waiting.is_empty() {
                    // The next request in line takes the window.
                    self.answers
                        .send(skagent_popup::cancel_line(shown.seq).as_bytes());
                    tracing::debug!(seq = shown.seq, "closed, staying for the requests in line");
                    self.ended_in_line = Some(shown.seq);
                } else {
                    if !self.ended {
                        self.answers
                            .send(skagent_popup::leave_line(shown.seq).as_bytes());
                    }
                    tracing::debug!(seq = shown.seq, "closed");
                    cx.quit();
                }
            }
        }
        cx.notify();
    }

    /// Takes every state as arriving at `now`: for previews, whose grants
    /// end at the design's times.
    pub fn stop_clock(&mut self, now: jiff::Zoned) {
        self.clock = Some(now);
    }

    /// Opens Details, if the screen has them: for previews.
    pub fn open_details(&mut self, cx: &mut Context<Self>) {
        if !self.details.open {
            self.toggle_details(cx);
        }
    }

    fn toggle_details(&mut self, cx: &mut Context<Self>) {
        if self
            .shown
            .as_ref()
            .is_some_and(|shown| shown.screen.has_details())
        {
            self.details.open = !self.details.open;
            cx.notify();
        }
    }

    fn copy(&mut self, text: &str, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text.to_owned()));
        self.copied = Some(Instant::now());
        cx.notify();
    }

    /// What Tab moves through on this screen, in order.
    fn focus_order(&self) -> Vec<Focus> {
        let Some(shown) = self.shown.as_ref() else {
            return Vec::new();
        };
        let mut order = Vec::new();
        match shown.screen.slot {
            // The empty PIN's submit does nothing: Tab passes it.
            Slot::Pin { .. } if self.pin.as_ref().is_some_and(|pin| pin.chars() > 0) => {
                order.extend([Focus::Slot, Focus::Submit]);
            }
            Slot::Pin { .. } | Slot::TryAgain | Slot::Close => order.push(Focus::Slot),
            Slot::None | Slot::Touch { .. } | Slot::Plug { .. } | Slot::Looking { .. } => {}
        }
        if shown.screen.has_details() {
            order.push(Focus::Details);
        }
        // A final screen has no Cancel: Esc closes it, or its Close does.
        if shown.screen.close == Close::Cancel {
            order.push(Focus::Close);
        }
        order
    }

    fn move_focus(&mut self, forward: bool, cx: &mut Context<Self>) {
        let order = self.focus_order();
        let now = self
            .focused
            .and_then(|focused| order.iter().position(|focus| *focus == focused));
        let next = match (now, forward) {
            (None, true) => order.get(1).or_else(|| order.first()),
            (None | Some(0), false) => order.last(),
            (Some(at), true) => order.get(at.saturating_add(1)).or_else(|| order.first()),
            (Some(at), false) => order.get(at.saturating_sub(1)),
        };
        self.focused = next.copied();
        cx.notify();
    }

    /// Enter: what the keyboard is on.
    fn activate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.focused {
            None | Some(Focus::Slot | Focus::Submit) => self.submit(window, cx),
            Some(Focus::Details) => self.toggle_details(cx),
            Some(Focus::Close) => self.close(window, cx),
        }
    }

    fn key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        // Meant for the request the user just ended, not the one that took
        // its window.
        if self
            .shown
            .as_ref()
            .is_some_and(|shown| shown.swapped && shown.since.elapsed() < KEYS_AFTER_SWAP)
        {
            tracing::debug!("a key right after the swap: ignored");
            return;
        }
        // Another key: the one for Details wasn't pressed alone.
        self.details.held = false;
        self.caret.since = Instant::now();
        let keystroke = &event.keystroke;
        match keystroke.key.as_str() {
            "escape" => self.close(window, cx),
            "enter" => self.activate(window, cx),
            "tab" => self.move_focus(!keystroke.modifiers.shift, cx),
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
                    .is_some_and(|shown| matches!(shown.screen.slot, Slot::Pin { .. }));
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

    /// The key for Details opens or closes it when it is let go with no
    /// other key in between.
    fn modifiers_changed(&mut self, event: &ModifiersChangedEvent, cx: &mut Context<Self>) {
        let held = event.modifiers;
        let alone = match self.style.details_key {
            DetailsKey::Alt => held.alt && !held.control && !held.shift && !held.platform,
            DetailsKey::Control => held.control && !held.alt && !held.shift && !held.platform,
            DetailsKey::Super => held.platform && !held.alt && !held.shift && !held.control,
            DetailsKey::None => false,
        };
        let none = !(held.alt || held.control || held.shift || held.platform);
        if alone {
            self.details.held = true;
        } else {
            if none && self.details.held {
                self.toggle_details(cx);
            }
            self.details.held = false;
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
        let viewport = f32::from(window.viewport_size().height) / theme.scale;
        let caret = self.caret_now(window, cx);
        let faded = self.fading.map_or(1., |since| {
            window.request_animation_frame();
            1. - fraction(since.elapsed(), FADE_OUT)
        });
        let root = self.root(&theme, (viewport, faded), cx);
        let Some(shown) = self.shown.as_mut() else {
            return root;
        };
        if shown.fitted.is_none() {
            let measure = Measured {
                text_system: window.text_system(),
                theme: &theme,
            };
            shown.fitted = Some(fit::fit(&shown.screen, &measure));
        }
        let Some(fitted) = shown.fitted.as_ref() else {
            return root;
        };
        let wanted = fitted.window_height();
        grow(&mut self.height, (wanted, theme.scale), window, cx);
        let grown = viewport + 0.5 >= wanted;
        let gave_up = self.height.1.elapsed() >= GROWING;
        let elapsed = shown.since.elapsed();
        let counted = shown.counted();
        if moves(&fitted.screen) || elapsed < INTRO || !(grown || gave_up) {
            window.request_animation_frame();
        }
        let received = shown.received.elapsed();
        let burns = burning(&fitted.screen, received);
        let fade = Fade {
            before: shown.before.as_ref(),
            elapsed,
            whole: shown.swapped,
        };
        let tween = Tween::between(fade.before, &fitted.screen);
        let state = Drawn {
            fitted,
            fade: &fade,
            tween,
            theme: &theme,
            typed: self.pin.as_ref().map_or(0, PinInput::chars),
            field_error: self.field_error,
            caret,
            focused: self.focused,
            details_key: self.style.details_key,
            details_open: self.details.open,
            copied: self
                .copied
                .is_some_and(|copied| copied.elapsed() < Duration::from_millis(1500)),
            waiting: &self.waiting,
            received,
            counted,
        };
        let details_rows = if self.details.open {
            let measure = Measured {
                text_system: window.text_system(),
                theme: &theme,
            };
            Some(details_layout(&fitted.screen.details, &measure))
        } else {
            None
        };
        let card_shown = fitted.card > 0. && grown;
        let agreed = agreed_below(fitted);
        let above = if grown {
            ((viewport - HEIGHT) / 2.).max(0.)
        } else {
            0.
        };
        let popup = match details_rows {
            Some(rows) => state.details_view(&rows, cx),
            None => state.asking_view(cx),
        };
        let card = card_shown.then(|| state.card(cx));
        let root = root
            .child(div().flex_none().h(theme.px(above)))
            .child(popup)
            .children(card);
        self.tell_shown_or_not(window, (grown, gave_up, agreed), cx);
        self.keep_burning(burns, cx);
        root
    }
}

impl Popup {
    /// The window's content: the keyboard's and the pointer's handlers,
    /// the design's size, the theme's font, faded as far as `faded`.
    fn root(
        &self,
        theme: &Theme,
        (viewport, faded): (f32, f32),
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        div()
            .id("popup")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::key_down))
            // A click anywhere gives the PIN field the keyboard: what the
            // field says to do while the window hasn't it.
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.focus.focus(window, cx);
                    cx.notify();
                }),
            )
            .on_modifiers_changed(cx.listener(|this, event: &ModifiersChangedEvent, _, cx| {
                this.modifiers_changed(event, cx);
            }))
            .w(theme.px(WIDTH))
            .h(theme.px(viewport.max(HEIGHT)))
            .flex()
            .flex_col()
            .font_family(theme.font.clone())
            .font_features(theme.font_features.clone())
            .text_color(theme.text)
            .opacity(faded)
    }
}

impl Popup {
    /// The PIN field's caret now, where the screen asks for the PIN and
    /// `window` has the keyboard: whether it is drawn, and its next blink
    /// drawn when it is due. `None` elsewhere.
    fn caret_now(&mut self, window: &Window, cx: &mut Context<Self>) -> Option<bool> {
        let keyboard = self.has_keyboard(window);
        let asks_pin = self
            .shown
            .as_ref()
            .is_some_and(|shown| matches!(shown.screen.slot, Slot::Pin { .. }));
        if !(keyboard && asks_pin) {
            return None;
        }
        let blink = if self.caret.steady {
            caret::Blink::STEADY
        } else {
            self.caret.blink
        };
        let (drawn, due) = caret::caret(self.caret.since.elapsed(), blink);
        if let Some(due) = due
            && !self.caret.blinking
        {
            self.caret.blinking = true;
            Self::after(due, cx, |this, cx| {
                this.caret.blinking = false;
                cx.notify();
            });
        }
        Some(drawn)
    }

    /// Whether `window` has the keyboard, and notes and logs when that
    /// changed: the caret starts a blink shown when it comes back.
    fn has_keyboard(&mut self, window: &Window) -> bool {
        let keyboard = window.is_window_active() && self.focus.is_focused(window);
        if keyboard != self.caret.keyboard {
            self.caret.keyboard = keyboard;
            self.caret.since = Instant::now();
            if keyboard {
                tracing::debug!("has the keyboard");
            } else {
                tracing::debug!("lost the keyboard");
            }
        }
        keyboard
    }

    /// Draws a burning fuse anew in a moment.
    fn keep_burning(&mut self, burns: bool, cx: &mut Context<Self>) {
        if burns && !self.ticking {
            self.ticking = true;
            Self::after(fuse::TICK, cx, |this, cx| {
                this.ticking = false;
                cx.notify();
            });
        }
    }
}

/// The window's keyboard and the PIN field's caret, which is drawn only
/// while the window has the keyboard: what typed goes to the PIN only then.
struct Caret {
    /// Whether the window had the keyboard when it was drawn last.
    keyboard: bool,
    /// Follows the window getting and losing the keyboard.
    watch: Option<Subscription>,
    /// When the caret last started a blink shown: a new screen, a key, the
    /// keyboard coming.
    since: Instant,
    /// The caret doesn't blink (`--steady-caret`, previews), whatever the
    /// desktop says.
    steady: bool,
    /// How it blinks otherwise: as the desktop says, once it said.
    blink: caret::Blink,
    /// The caret's next blink is to be drawn soon.
    blinking: bool,
}

/// How far a screen's parts have faded in: what looks as it did on the
/// screen before stays, the rest fades in.
struct Fade<'screen> {
    before: Option<&'screen Screen>,
    elapsed: Duration,
    /// Drawn whole at once: it swapped in.
    whole: bool,
}

impl Fade<'_> {
    /// The opacity of a part that is `same` as before or not.
    fn of(&self, same: impl Fn(&Screen) -> bool) -> f32 {
        if self.whole || self.before.is_some_and(same) {
            1.
        } else {
            fraction(self.elapsed, CROSSFADE)
        }
    }
}

/// Everything a frame is drawn from.
struct Drawn<'frame> {
    fitted: &'frame Fitted,
    fade: &'frame Fade<'frame>,
    tween: Tween,
    theme: &'frame Theme,
    typed: usize,
    field_error: bool,
    /// Whether the window has the keyboard, and then whether the caret is
    /// drawn: `None` without the keyboard.
    caret: Option<bool>,
    focused: Option<Focus>,
    details_key: DetailsKey,
    details_open: bool,
    copied: bool,
    waiting: &'frame [Queued],
    /// Since the state came: what a wait has left counts from there.
    received: Duration,
    /// How long it was shown, less the time its countdown stood still.
    counted: Duration,
}

impl Drawn<'_> {
    fn screen(&self) -> &Screen {
        &self.fitted.screen
    }

    /// The popup's card: 360 × 400, the zones at their places.
    fn frame(&self) -> gpui::Div {
        let theme = self.theme;
        div()
            .flex_none()
            .relative()
            .w(theme.px(WIDTH))
            .h(theme.px(HEIGHT))
            .bg(theme.surface)
            .border_1()
            .border_color(theme.border)
            .rounded(theme.px(RADIUS))
            .opacity(self.fade.of(|_| true))
    }

    /// What is asked, who asked, and the user's move.
    fn asking_view(&self, cx: &mut Context<Popup>) -> gpui::Div {
        let theme = self.theme;
        let screen = self.screen();
        let picture_fade = if self.tween == Tween::Fade {
            self.fade.of(|before| before.picture == screen.picture)
        } else {
            1.
        };
        self.frame()
            .child(
                div()
                    .absolute()
                    .top(theme.px(PICTURE_TOP))
                    .left(theme.px(0.))
                    .w(theme.px(WIDTH - 2. * fit::BORDER))
                    .h(theme.px(PICTURE))
                    .flex()
                    .justify_center()
                    .opacity(picture_fade)
                    .child(self.picture()),
            )
            .children(self.departing())
            .child(
                div()
                    .absolute()
                    .top(theme.px(HEADLINE_TOP))
                    .left(theme.px(PAD_X))
                    .w(theme.px(CONTENT))
                    .flex()
                    .flex_col()
                    .items_center()
                    .child(part(
                        self.fade.of(|before| before.headline == screen.headline),
                        self.headline(false),
                    ))
                    .children(self.line())
                    .children(self.via())
                    .children(self.loaded()),
            )
            .children(self.message())
            .child(self.slot(cx))
            .child(self.footer(cx))
            .children(self.queue_chip())
    }

    /// Details, open in place: the picture small beside the headline, the
    /// facts under them; the slot and the footer where they were.
    fn details_view(&self, rows: &[DetailRow], cx: &mut Context<Popup>) -> gpui::Div {
        let theme = self.theme;
        let screen = self.screen();
        let face = match &screen.picture {
            Picture::One(tile) => tile.face.clone(),
            Picture::Several { faces, .. } => faces
                .first()
                .cloned()
                .unwrap_or(Face::Device { yubikey: false }),
        };
        let list_height = SLOT_TOP - MESSAGE_GAP - DETAILS_TOP;
        self.frame()
            .child(
                div()
                    .absolute()
                    .top(theme.px(DETAILS_PAD))
                    .left(theme.px(DETAILS_PAD))
                    .right(theme.px(DETAILS_PAD))
                    .flex()
                    .items_center()
                    .gap(theme.px(14.))
                    .child(
                        tile_shape(&face, DETAILS_PICTURE, DETAILS_PICTURE, 15., theme).flex_none(),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(theme.px(0.))
                            .child(self.headline(true)),
                    ),
            )
            .child(
                div()
                    .id("details")
                    .absolute()
                    .top(theme.px(DETAILS_TOP))
                    .left(theme.px(DETAILS_PAD))
                    .right(theme.px(DETAILS_PAD))
                    .h(theme.px(list_height))
                    .overflow_y_scroll()
                    .child(details_list(rows, theme)),
            )
            // A list longer than its room fades out where it is cut: there
            // is more to scroll to. Over a short one it is the surface on
            // the surface.
            .child(
                div()
                    .absolute()
                    .top(theme.px(DETAILS_TOP + list_height - DETAILS_FADE))
                    .left(theme.px(DETAILS_PAD))
                    .right(theme.px(DETAILS_PAD))
                    .h(theme.px(DETAILS_FADE))
                    .bg(linear_gradient(
                        180.,
                        linear_color_stop(theme.surface.opacity(0.), 0.),
                        linear_color_stop(theme.surface, 1.),
                    )),
            )
            .child(self.slot(cx))
            .child(self.footer(cx))
    }

    /// The picture in its box: one security key in its pose, or several.
    fn picture(&self) -> AnyElement {
        let theme = self.theme;
        let elapsed = self.fade.elapsed;
        match &self.screen().picture {
            Picture::One(tile) => {
                let pose = Pose::of(tile.frame, self.tween, self.tween.progress(elapsed));
                let mut picture = div()
                    .relative()
                    .size(theme.px(PICTURE))
                    .flex()
                    .items_center()
                    .justify_center();
                match tile.frame {
                    Frame::Ring { ring, duration } => {
                        let (track, arc) = ring_colors(ring, theme);
                        // A result's ring stands still while its card is
                        // read; a touch's runs on.
                        let counted = if ring == Ring::Closing {
                            self.counted
                        } else {
                            elapsed
                        };
                        let remaining = 1. - fraction(counted, duration);
                        picture = picture.child(
                            div()
                                .absolute()
                                .size_full()
                                .opacity(pose.shown)
                                .child(arc_canvas(theme, track, arc, 0., remaining)),
                        );
                    }
                    Frame::Looking { .. } => {
                        let start = phase(elapsed, Duration::from_millis(1200), Duration::ZERO);
                        picture = picture.child(div().absolute().size_full().child(arc_canvas(
                            theme,
                            theme.ring_track,
                            theme.accent,
                            start,
                            0.18,
                        )));
                    }
                    Frame::Tile | Frame::Dashed => {}
                }
                let radius = TILE_RADIUS + (TILE / 2. - TILE_RADIUS) * pose.round;
                let shape = tile_element(&tile.face, tile.frame, pose, radius, theme);
                picture
                    .child(div().relative().left(theme.px(pose.offset)).child(shape))
                    .children(tile.badge.map(|badge| {
                        div()
                            .absolute()
                            .size_full()
                            .opacity(pose.shown)
                            .child(badge_element(badge, theme, elapsed))
                    }))
                    .into_any_element()
            }
            Picture::Several {
                faces,
                more,
                dashed,
            } => several(faces, *more, *dashed, None, theme).into_any_element(),
        }
    }

    /// The other tiles of the row a security key was picked from, fading
    /// out where they were.
    fn departing(&self) -> Option<AnyElement> {
        let Tween::FromRow { index, .. } = self.tween else {
            return None;
        };
        let left = 1. - self.tween.progress(self.fade.elapsed);
        let Picture::Several {
            faces,
            more,
            dashed,
        } = &self.fade.before?.picture
        else {
            return None;
        };
        if left <= 0. {
            return None;
        }
        let theme = self.theme;
        Some(
            div()
                .absolute()
                .top(theme.px(PICTURE_TOP))
                .left(theme.px(0.))
                .w(theme.px(WIDTH - 2. * fit::BORDER))
                .h(theme.px(PICTURE))
                .flex()
                .justify_center()
                .opacity(left)
                .child(several(faces, *more, *dashed, Some(index), theme))
                .into_any_element(),
        )
    }

    /// The headline: centred under the picture, or beside it in Details.
    fn headline(&self, beside: bool) -> gpui::Div {
        let theme = self.theme;
        let fitted = self.fitted;
        let (size, line_height) = match (beside, fitted.small) {
            (true, _) => (17., 23.),
            (false, true) => HEADLINE_SMALL,
            (false, false) => HEADLINE,
        };
        let words = &fitted.screen.headline;
        let text: String = words.iter().map(|words| words.text.as_str()).collect();
        let runs: Vec<TextRun> = words
            .iter()
            .filter(|words| !words.text.is_empty())
            .map(|words| {
                let (color, weight) = match words.look {
                    Look::Plain => (theme.text_secondary, FontWeight::NORMAL),
                    Look::Target => (theme.text, FontWeight::SEMIBOLD),
                    Look::Warning => (theme.warning_text, FontWeight::SEMIBOLD),
                };
                run(words.text.len(), font(theme, false, weight), color)
            })
            .collect();
        let element = div()
            .w_full()
            .text_size(theme.px(size))
            .line_height(theme.px(line_height))
            .text_ellipsis()
            .child(StyledText::new(SharedString::from(text)).with_runs(runs));
        if beside {
            // Details has the host whole in its first row.
            element.line_clamp(2)
        } else {
            element
                .text_center()
                .line_clamp(fitted.headline_lines.max(1))
        }
    }

    /// Who asked, under the headline.
    fn line(&self) -> Option<gpui::Div> {
        let theme = self.theme;
        let screen = self.screen();
        let opacity = self.fade.of(|before| before.line == screen.line);
        let element = match (&self.fitted.line, &screen.line) {
            (Some(Laid::Command { rows, space }), Some(Line::Command(_))) => div()
                .mt(theme.px(COMMAND_GAP))
                .child(command_element(rows, *space, 13., LINE, true, theme)),
            (Some(Laid::Plain(lines)), Some(Line::Plain(plain))) => div()
                .mt(theme.px(PLAIN_GAP))
                .w_full()
                .child(plain_element(plain, *lines, theme)),
            _ => return None,
        };
        Some(part(opacity, element))
    }

    /// The hop, under the line.
    fn via(&self) -> Option<gpui::Div> {
        let theme = self.theme;
        let screen = self.screen();
        let via = screen.via.as_ref()?;
        Some(part(
            self.fade.of(|before| before.via == screen.via),
            div().mt(theme.px(PLAIN_GAP)).w_full().child(plain_element(
                via,
                self.fitted.via_lines,
                theme,
            )),
        ))
    }

    /// The keys loaded, popping in one after another.
    fn loaded(&self) -> Option<gpui::Div> {
        let theme = self.theme;
        let loaded = self.screen().loaded.as_ref()?;
        let elapsed = self.fade.elapsed;
        let tiles = (0_u32..).zip(&loaded.glyphs).map(|(index, glyph)| {
            let delay = Duration::from_millis(80).saturating_mul(index);
            let scale = pop(elapsed, delay);
            let side = LOADED * scale;
            div()
                .size(theme.px(LOADED))
                .flex()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .size(theme.px(side))
                        .rounded(theme.px(11. * scale))
                        .bg(theme.device)
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(theme.px(20. * scale))
                        .font_weight(match glyph {
                            Glyph::Emoji(_) => FontWeight::NORMAL,
                            Glyph::Initial(_) => FontWeight::SEMIBOLD,
                        })
                        .children((scale > 0.05).then(|| glyph_text(glyph))),
                )
        });
        Some(
            div()
                .mt(theme.px(LOADED_GAP))
                .flex()
                .items_center()
                .gap(theme.px(8.))
                .children(tiles)
                .children((loaded.more > 0).then(|| {
                    div()
                        .text_size(theme.px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.text_muted)
                        .child(format!("+{}", loaded.more))
                })),
        )
    }

    /// The line above the slot.
    /// The message line, or two while the popup hasn't the keyboard for
    /// the PIN ([`Screen::messages`]), just above the slot.
    fn message(&self) -> Option<gpui::Div> {
        let theme = self.theme;
        let screen = self.screen();
        let messages = screen.messages(self.caret.is_some());
        if messages.is_empty() {
            return None;
        }
        let rows = u16::try_from(messages.len()).map_or(2., f32::from);
        let lines = messages.into_iter().map(|message| {
            let color = match message.tone {
                Tone::Error => theme.error_text,
                Tone::Warning => theme.warning_text,
                Tone::Neutral => theme.message_text,
                Tone::Muted => theme.text_muted,
            };
            div()
                .h(theme.px(MESSAGE_LINE))
                .text_color(color)
                .truncate()
                .child(message.text)
        });
        Some(
            div()
                .absolute()
                .top(theme.px(SLOT_TOP - MESSAGE_GAP - MESSAGE_LINE * rows))
                .left(theme.px(PAD_X))
                .w(theme.px(CONTENT))
                .text_size(theme.px(13.5))
                .line_height(theme.px(MESSAGE_LINE))
                .font_weight(FontWeight::MEDIUM)
                .text_center()
                .opacity(self.fade.of(|before| before.message == screen.message))
                .children(lines),
        )
    }

    /// The user's move, at the bottom.
    fn slot(&self, cx: &mut Context<Popup>) -> gpui::Div {
        let theme = self.theme;
        let screen = self.screen();
        let place = div()
            .absolute()
            .top(theme.px(SLOT_TOP))
            .left(theme.px(PAD_X))
            .w(theme.px(CONTENT))
            .h(theme.px(SLOT_HEIGHT))
            // A wait that goes on burns on where it was.
            .opacity(self.fade.of(|before| before.slot.looks_like(&screen.slot)));
        let focused = self.focused == Some(Focus::Slot);
        let element: AnyElement = match &screen.slot {
            Slot::None => return place,
            Slot::Pin { tone, placeholder } => self.pin_field(*tone, placeholder, cx),
            Slot::Touch { warning, text } => {
                let (fill, ink) = if *warning {
                    (theme.chip_warning, theme.warning_text)
                } else {
                    (theme.chip, theme.accent_text)
                };
                let glyph = svg().path("icons/touch.svg");
                move_slot(theme, self.fitted.slot_small, glyph, ink, text)
                    .bg(fill)
                    .into_any_element()
            }
            Slot::Plug {
                text,
                fuse: Some(fuse),
                unplug,
            } => self.fuse_slot(text, *fuse, *unplug),
            // A re-plug, or an agent that doesn't say how long it waits:
            // still dashes.
            Slot::Plug {
                text,
                fuse: None,
                unplug,
            } => {
                let glyph = svg().path(plug_icon(*unplug));
                dashed_slot(
                    move_slot(theme, self.fitted.slot_small, glyph, theme.text, text),
                    theme,
                )
                .into_any_element()
            }
            Slot::Looking { text } => {
                let turn = phase(
                    self.fade.elapsed,
                    Duration::from_millis(900),
                    Duration::ZERO,
                );
                let glyph = svg()
                    .path("icons/spinner.svg")
                    .with_transformation(Transformation::rotate(radians(turn * 2. * PI)));
                dashed_slot(
                    move_slot(theme, self.fitted.slot_small, glyph, theme.accent, text),
                    theme,
                )
                .text_color(theme.text)
                .into_any_element()
            }
            Slot::TryAgain => focus_ring(
                button(
                    "retry",
                    (theme.accent, theme.on_accent),
                    Fill::Filled,
                    theme,
                )
                .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx)))
                .child("Try again")
                .child(key_cap("Enter", true, theme)),
                (focused, 15.),
                theme,
            ),
            Slot::Close => focus_ring(
                button("quiet-close", (theme.field, theme.text), Fill::Quiet, theme)
                    .on_click(cx.listener(|this, _, window, cx| this.close(window, cx)))
                    .child("Close")
                    .child(key_cap("Esc", false, theme)),
                (focused, 15.),
                theme,
            ),
        };
        place.child(element)
    }

    /// The Plug slot of a wait: its dashed outline burns down like a fuse
    /// from the top centre, clockwise, the time written on it at the top
    /// right. In the last seconds fuse, end and time turn to the end colour.
    fn fuse_slot(&self, text: &str, fuse: Fuse, unplug: bool) -> AnyElement {
        let theme = self.theme;
        let left = fuse::left(fuse.left, self.received);
        let burnt = fuse::burnt(fuse.total, left);
        let ending = fuse::ending(left);
        let (ink, track, scale) = (
            if ending { theme.fuse_end } else { theme.fuse },
            theme.fuse_track,
            theme.scale,
        );
        let outline = canvas(
            |_, _, _| (),
            move |bounds, (), window, _| {
                paint_fuse(window, bounds.origin, scale, (burnt, ending), (track, ink));
            },
        )
        .absolute()
        .left(px(0.))
        .top(px(0.))
        .size_full();
        let (time_ink, time_weight) = if ending {
            (theme.text, FontWeight::SEMIBOLD)
        } else {
            (theme.text_muted, FontWeight::MEDIUM)
        };
        // On the outline, hiding the dashes beneath it.
        let time = div()
            .absolute()
            .top(theme.px(-10.))
            .right(theme.px(18.))
            .h(theme.px(18.))
            .px(theme.px(6.))
            .bg(theme.surface)
            .font_family(theme.mono.clone())
            .font_features(theme.mono_features.clone())
            .text_size(theme.px(11.5))
            .line_height(theme.px(18.))
            .font_weight(time_weight)
            .text_color(time_ink)
            .whitespace_nowrap()
            .child(fuse::label(left));
        let glyph = svg().path(plug_icon(unplug));
        div()
            .relative()
            .size_full()
            .child(outline)
            .child(move_slot(
                theme,
                self.fitted.slot_small,
                glyph,
                theme.text,
                text,
            ))
            .child(time)
            .into_any_element()
    }

    /// The PIN field's text, a dot for each character typed, else
    /// `placeholder`; with the caret, in `ink`, after what was typed or
    /// before the placeholder, where the window has the keyboard.
    fn typed_text(&self, placeholder: &str, ink: Hsla) -> gpui::Div {
        let theme = self.theme;
        let caret = self.caret.map(|drawn| {
            div()
                .flex_none()
                .w(theme.px(fit::CARET.0))
                .h(theme.px(fit::CARET.1))
                .rounded(theme.px(fit::CARET.0 / 2.))
                .bg(ink)
                .opacity(if drawn { 1. } else { 0. })
        });
        let row = div().flex().items_center().min_w(theme.px(0.));
        if self.typed == 0 {
            row.gap(theme.px(2.)).children(caret).child(
                div()
                    .min_w(theme.px(0.))
                    .truncate()
                    .text_size(theme.px(16.))
                    .text_color(theme.placeholder)
                    .child(placeholder.to_owned()),
            )
        } else {
            let (diameter, apart) = fit::PIN_DOT;
            let dots = (0..fit::pin_dots(self.typed)).map(|_| {
                div()
                    .flex_none()
                    .size(theme.px(diameter))
                    .rounded_full()
                    .bg(theme.text)
            });
            row.gap(theme.px(fit::CARET_AFTER))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(theme.px(apart))
                        .children(dots),
                )
                .children(caret)
        }
    }

    fn pin_field(&self, tone: Field, placeholder: &str, cx: &mut Context<Popup>) -> AnyElement {
        let theme = self.theme;
        let error = tone == Field::Error && self.field_error;
        let tone = if tone == Field::Error && !error {
            Field::Normal
        } else {
            tone
        };
        let (ring, fill, button) = match tone {
            Field::Normal => (theme.accent, theme.field, theme.accent),
            Field::Warning => (theme.warning, theme.field_warning, theme.warning),
            Field::Error => (theme.error, theme.field_error, theme.error),
        };
        let ink = match tone {
            Field::Warning => theme.on_warning,
            Field::Normal | Field::Error => theme.on_accent,
        };
        // The field says where typing goes: white with the ring while the
        // window has the keyboard; without it in its tone's fill with a
        // plain ring, but a wrong PIN's or a warning's ring stays, for what
        // it says.
        let keyboard = self.caret.is_some();
        let fill = if keyboard { theme.field_active } else { fill };
        let ring = match (keyboard, tone) {
            (false, Field::Normal) => theme.field_border,
            _ => ring,
        };

        let shake = if error {
            shake_offset(fraction(self.fade.elapsed, Duration::from_millis(400)))
        } else {
            0.
        };
        let text = self.typed_text(placeholder, ring);
        let submit_focused = self.focused == Some(Focus::Submit) && self.typed > 0;
        let enabled = self.typed > 0;
        let (hovered, pressed) = (
            theme.filled(button, Shade::Hovered),
            theme.filled(button, Shade::Pressed),
        );
        div()
            .relative()
            .left(theme.px(shake))
            .size_full()
            .rounded(theme.px(15.))
            .bg(fill)
            .border_2()
            .border_color(ring)
            .cursor_text()
            .flex()
            .items_center()
            .gap(theme.px(fit::PIN_GAP))
            .pl(theme.px(fit::PIN_PAD.0))
            .pr(theme.px(fit::PIN_PAD.1))
            .child(div().flex_1().min_w(theme.px(0.)).child(text))
            .child(
                div()
                    .id("submit")
                    .flex_none()
                    .size(theme.px(fit::SUBMIT))
                    .rounded(theme.px(11.))
                    .bg(button)
                    .opacity(if enabled { 1. } else { 0.38 })
                    .relative()
                    .when(enabled, |button| {
                        button
                            .cursor_pointer()
                            .hover(move |style| style.bg(hovered))
                            .active(move |style| style.bg(pressed))
                    })
                    .when(submit_focused, |button| {
                        button.child(ring_outside(11., theme))
                    })
                    .flex()
                    .items_center()
                    .justify_center()
                    .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx)))
                    .child(
                        svg()
                            .path("icons/submit.svg")
                            .size(theme.px(18.))
                            .text_color(ink),
                    ),
            )
            .into_any_element()
    }

    /// The identity, and while the request asks, its keys like a legend:
    /// `[Alt] Details` and `[Esc] Cancel`, each a button. A final screen has
    /// the identity alone, open Details the keys alone.
    fn footer(&self, cx: &mut Context<Popup>) -> gpui::Div {
        let theme = self.theme;
        let screen = self.screen();
        let details = screen.has_details().then(|| {
            let words = if self.details_open {
                "Hide details"
            } else {
                "Details"
            };
            legend(
                "details-toggle",
                self.details_key.cap(),
                words,
                matches!(self.focused, Some(Focus::Details)),
                theme,
            )
            .on_click(cx.listener(|this, _, _, cx| this.toggle_details(cx)))
        });
        let cancel = (screen.close == Close::Cancel).then(|| {
            legend(
                "cancel",
                Some("Esc"),
                "Cancel",
                self.focused == Some(Focus::Close),
                theme,
            )
            .on_click(cx.listener(|this, _, window, cx| this.close(window, cx)))
        });
        div()
            .absolute()
            .top(theme.px(FOOTER_TOP))
            .left(theme.px(PAD_X))
            .w(theme.px(CONTENT))
            .h(theme.px(FOOTER))
            .flex()
            .items_center()
            .gap(theme.px(12.))
            .text_size(theme.px(12.5))
            .text_color(theme.text_muted)
            .whitespace_nowrap()
            .opacity(self.fade.of(|before| {
                before.identity == screen.identity
                    && before.has_details() == screen.has_details()
                    && before.close == screen.close
            }))
            // Open Details list the identity: the footer leaves it to them.
            .children(
                screen
                    .identity
                    .as_ref()
                    .filter(|_| !self.details_open)
                    .map(|identity| identity_element(identity, theme)),
            )
            // The legends are pills, 6 wide on each side: their row reaches 6
            // past the content, so that the last word ends at its edge.
            .child(
                div()
                    .ml_auto()
                    .mr(theme.px(-6.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(theme.px(6.))
                    .children(details)
                    .children(cancel),
            )
    }

    /// The chip with the waiting requests' emoji and their number.
    fn queue_chip(&self) -> Option<AnyElement> {
        let theme = self.theme;
        if self.waiting.is_empty() {
            return None;
        }
        let glyphs = self.waiting.iter().take(2).map(|queued| match &queued.key {
            Some(key) => div()
                .text_size(theme.px(12.))
                .child(glyph_text(&glyph(key)))
                .into_any_element(),
            None => svg()
                .path("icons/device-outline.svg")
                .w(theme.px(8.))
                .h(theme.px(12.))
                .text_color(theme.text_muted)
                .into_any_element(),
        });
        Some(
            div()
                .absolute()
                .top(theme.px(16.))
                .left(theme.px(16.))
                .h(theme.px(28.))
                .rounded(theme.px(14.))
                .bg(theme.field)
                .flex()
                .items_center()
                .px(theme.px(10.))
                .gap(theme.px(6.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(theme.px(1.))
                        .children(glyphs),
                )
                .child(
                    div()
                        .text_size(theme.px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.text_muted)
                        .child(format!("{} more waiting", self.waiting.len())),
                )
                .into_any_element(),
        )
    }

    /// The card under the popup: the note, or the fingerprints, whole.
    fn card(&self, cx: &mut Context<Popup>) -> AnyElement {
        let theme = self.theme;
        let screen = self.screen();
        if let Some(note) = &screen.note {
            return self.note_card(note, cx);
        }
        let (top, side, bottom) = CARD_PAD;
        let blocks = screen.card.iter().enumerate().map(|(index, fingerprint)| {
            fingerprint_block(fingerprint, index, self.copied, theme, cx)
        });
        div()
            .flex_none()
            .mt(theme.px(fit::CARD_GAP))
            .w(theme.px(WIDTH))
            .rounded(theme.px(18.))
            .bg(theme.card)
            .border_1()
            .border_color(theme.card_border)
            .pt(theme.px(top))
            .px(theme.px(side))
            .pb(theme.px(bottom))
            .flex()
            .flex_col()
            .gap(theme.px(fit::CARD_ROW_GAP))
            .opacity(self.fade.of(|before| before.card == screen.card))
            .children(blocks)
            .child(
                div()
                    .text_size(theme.px(12.))
                    .line_height(theme.px(fit::CARD_HINT))
                    .text_color(theme.warning_text)
                    .child(card_hint(screen.card.len(), screen.card_more)),
            )
            .into_any_element()
    }
}

impl Drawn<'_> {
    /// Design v7.2's card: an icon and a title, lines, the command to
    /// copy, rows of their own, a divider and the foot.
    fn note_card(&self, note: &Note, cx: &mut Context<Popup>) -> AnyElement {
        let theme = self.theme;
        let screen = self.screen();
        let (top, right, bottom, left) = fit::NOTE_PAD;
        let (fill, edge) = if note.warning {
            (theme.card, theme.card_border)
        } else {
            (theme.surface, theme.card_line)
        };
        let indent = fit::NOTE_ICON + fit::NOTE_COLUMN_GAP;
        let lines = note.lines.iter().map(|line| {
            div()
                .ml(theme.px(indent))
                .w(theme.px(fit::NOTE_TEXT))
                .text_size(theme.px(13.))
                .line_height(theme.px(fit::NOTE_LINE))
                .child(note_line(line, theme))
        });
        let copy = note.copy.clone().map(|command| self.note_copy(command, cx));
        let rows = note.rows.iter().map(|row| note_row(row, theme));
        let foot = (!note.foot.is_empty()).then(|| note_foot(&note.foot, theme));
        div()
            .id("note")
            // A receipt's countdown stands still while it is read.
            .on_hover(cx.listener(|this, over: &bool, _, cx| this.hover_card(*over, cx)))
            .flex_none()
            .mt(theme.px(fit::CARD_GAP))
            .w(theme.px(WIDTH))
            .rounded(theme.px(18.))
            .bg(fill)
            .border_1()
            .border_color(edge)
            .pt(theme.px(top - 1.))
            .pr(theme.px(right - 1.))
            .pb(theme.px(bottom - 1.))
            .pl(theme.px(left - 1.))
            .flex()
            .flex_col()
            .gap(theme.px(fit::NOTE_ROW_GAP))
            .opacity(self.fade.of(|before| before.note == screen.note))
            .child(note_title(note, theme))
            .children(lines)
            .children(copy)
            .children(rows)
            .children(foot)
            .into_any_element()
    }

    /// A note's command, on a chip, and the button that copies it.
    fn note_copy(&self, command: String, cx: &mut Context<Popup>) -> gpui::Div {
        let theme = self.theme;
        let (field, pressed) = (theme.field, theme.pressed);
        div()
            .ml(theme.px(fit::NOTE_ICON + fit::NOTE_COLUMN_GAP))
            .mt(theme.px(fit::NOTE_COPY_TOP))
            .h(theme.px(fit::NOTE_COPY))
            .flex()
            .items_center()
            .gap(theme.px(6.))
            .child(
                div()
                    .px(theme.px(4.))
                    .rounded(theme.px(4.))
                    .bg(theme.mark)
                    .font_family(theme.mono.clone())
                    .font_features(theme.mono_features.clone())
                    .text_size(theme.px(11.5))
                    .line_height(theme.px(17.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(theme.text)
                    .child(command.clone()),
            )
            .child(
                div()
                    .id("copy-command")
                    .size(theme.px(fit::NOTE_COPY))
                    .rounded(theme.px(8.))
                    .cursor_pointer()
                    .hover(move |style| style.bg(field))
                    .active(move |style| style.bg(pressed))
                    .flex()
                    .items_center()
                    .justify_center()
                    .on_click(cx.listener(move |this, _, _, cx| this.copy(&command, cx)))
                    .child(copy_icon(self.copied, theme.text_muted, theme)),
            )
    }
}

/// A note's icon and title: the scope or what to do in bold.
fn note_title(note: &Note, theme: &Theme) -> gpui::Div {
    let ink = if note.warning {
        theme.warning_text
    } else {
        theme.message_text
    };
    let runs: Vec<TextRun> = note
        .title
        .iter()
        .map(|words| {
            let (weight, color) = match words.look {
                Look::Plain => (FontWeight::NORMAL, theme.text_secondary),
                Look::Target => (FontWeight::SEMIBOLD, theme.text),
                Look::Warning => (FontWeight::SEMIBOLD, theme.warning_text),
            };
            run(words.text.len(), font(theme, false, weight), color)
        })
        .collect();
    div()
        .flex()
        .gap(theme.px(fit::NOTE_COLUMN_GAP))
        .child(
            div()
                .flex_none()
                .w(theme.px(fit::NOTE_ICON))
                .h(theme.px(fit::NOTE_TITLE))
                .flex()
                .items_center()
                .child(
                    svg()
                        .path(note_icon(note.icon))
                        .size(theme.px(18.))
                        .text_color(ink),
                ),
        )
        .child(
            div()
                .w(theme.px(fit::NOTE_TEXT))
                .text_size(theme.px(15.))
                .line_height(theme.px(fit::NOTE_TITLE))
                .child(StyledText::new(SharedString::from(text_of(&note.title))).with_runs(runs)),
        )
}

/// A row across a note: its icon, and what it says, bold where it says
/// what it is about; a cause's further words in the secondary text, and
/// commands on a chip.
fn note_row(row: &NoteRow, theme: &Theme) -> gpui::Div {
    let color = if row.warning {
        theme.warning_text
    } else {
        theme.text
    };
    let path = match row.icon {
        RowIcon::Warning => "icons/warning.svg",
        RowIcon::Unplugged => "icons/unplugged.svg",
        RowIcon::Info => "icons/info.svg",
    };
    let icon_color = if row.warning {
        theme.warning_text
    } else if row.icon == RowIcon::Info {
        theme.text_secondary
    } else {
        theme.text
    };
    let text: String = row.spans.iter().map(|span| span.text.as_str()).collect();
    let runs = row
        .spans
        .iter()
        .map(|span| {
            if span.code {
                TextRun {
                    background_color: Some(theme.mark),
                    ..run(
                        span.text.len(),
                        font(theme, true, FontWeight::MEDIUM),
                        theme.text,
                    )
                }
            } else if span.strong {
                run(
                    span.text.len(),
                    font(theme, false, FontWeight::SEMIBOLD),
                    color,
                )
            } else {
                run(
                    span.text.len(),
                    font(theme, false, FontWeight::NORMAL),
                    theme.text_secondary,
                )
            }
        })
        .collect();
    div()
        .mt(theme.px(fit::NOTE_ROW_TOP))
        .flex()
        .gap(theme.px(fit::NOTE_COLUMN_GAP))
        .text_size(theme.px(13.))
        .line_height(theme.px(fit::NOTE_LINE))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .child(
            div()
                .flex_none()
                .w(theme.px(fit::NOTE_ICON))
                .h(theme.px(fit::NOTE_LINE))
                .flex()
                .items_center()
                .child(svg().path(path).size(theme.px(18.)).text_color(icon_color)),
        )
        .child(
            div()
                .w(theme.px(fit::NOTE_TEXT))
                .child(StyledText::new(SharedString::from(text)).with_runs(runs)),
        )
}

/// A note's divider and the lines under it.
fn note_foot(foot: &[String], theme: &Theme) -> gpui::Div {
    let indent = fit::NOTE_ICON + fit::NOTE_COLUMN_GAP;
    let (above, divider, under) = fit::NOTE_DIVIDER;
    div()
        .flex()
        .flex_col()
        .gap(theme.px(fit::NOTE_ROW_GAP))
        .child(
            div()
                .ml(theme.px(indent))
                .mt(theme.px(above))
                .mb(theme.px(under))
                .h(theme.px(divider))
                .bg(theme.card_line_soft),
        )
        .children(foot.iter().map(|line| {
            div()
                .ml(theme.px(indent))
                .w(theme.px(fit::NOTE_TEXT))
                .text_size(theme.px(12.5))
                .line_height(theme.px(fit::NOTE_FOOT))
                .text_color(theme.text_muted)
                .child(line.clone())
        }))
}

/// Grows the window by the card below and as much above, or back, to
/// `wanted` at `scale`, unless it has that height already. `height`: the
/// one asked for last, and since when.
fn grow(
    height: &mut (f32, Instant),
    (wanted, scale): (f32, f32),
    window: &mut Window,
    cx: &mut Context<Popup>,
) {
    if (wanted - height.0).abs() > 0.5 {
        *height = (wanted, Instant::now());
        cx.defer_in(window, move |_, window, _| {
            window.resize(size(px(WIDTH * scale), px(wanted * scale)));
        });
    }
}

/// Whether the card under the popup says what the PIN or the touch on it
/// agrees to.
fn agreed_below(fitted: &fit::Fitted) -> bool {
    fitted.screen.note.as_ref().is_some_and(|note| note.agreed)
}

/// The icon of a note.
const fn note_icon(icon: NoteIcon) -> &'static str {
    match icon {
        NoteIcon::Unlocked => "icons/unlocked.svg",
        NoteIcon::Info => "icons/info.svg",
        NoteIcon::Shield => "icons/shield.svg",
        NoteIcon::Link => "icons/link.svg",
    }
}

/// A note's line: muted words, and commands monospaced on a chip.
fn note_line(spans: &[Span], theme: &Theme) -> StyledText {
    let text: String = spans.iter().map(|span| span.text.as_str()).collect();
    let runs = spans
        .iter()
        .map(|span| {
            if span.code {
                TextRun {
                    background_color: Some(theme.mark),
                    ..run(
                        span.text.len(),
                        font(theme, true, FontWeight::MEDIUM),
                        theme.text,
                    )
                }
            } else {
                run(
                    span.text.len(),
                    font(theme, false, FontWeight::NORMAL),
                    theme.text_muted,
                )
            }
        })
        .collect();
    StyledText::new(SharedString::from(text)).with_runs(runs)
}

/// A key's mark after its label: PQ, or a computer.
fn mark_element(mark: Mark, theme: &Theme) -> gpui::Div {
    let mark_div = div()
        .flex_none()
        .h(theme.px(18.))
        .px(theme.px(5.))
        .rounded(theme.px(5.))
        .bg(theme.mark)
        .flex()
        .items_center()
        .text_size(theme.px(10.5))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.mark_text);
    match mark {
        Mark::PostQuantum => mark_div.child("PQ"),
        Mark::ThisMachine => mark_div.child(
            svg()
                .path("icons/computer.svg")
                .size(theme.px(12.))
                .text_color(theme.mark_text),
        ),
    }
}

/// A fingerprint on the card: what it is, a copy button, and the hash.
fn fingerprint_block(
    fingerprint: &Fingerprint,
    index: usize,
    copied: bool,
    theme: &Theme,
    cx: &mut Context<Popup>,
) -> gpui::Div {
    let label = match &fingerprint.whose {
        Some(whose) => format!("{whose} key fingerprint ({})", fingerprint.algorithm),
        None => format!("Host key fingerprint ({})", fingerprint.algorithm),
    };
    let whole = format!("{}:{}", fingerprint.algorithm, fingerprint.hash);
    let (field, pressed) = (theme.field, theme.pressed);
    div()
        .flex()
        .flex_col()
        .gap(theme.px(fit::CARD_ROW_GAP))
        .child(
            div()
                .h(theme.px(fit::CARD_LABEL))
                .flex()
                .items_center()
                .justify_between()
                .text_size(theme.px(12.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme.warning_text)
                .child(label)
                .child(
                    div()
                        .id(("copy-fingerprint", index))
                        .size(theme.px(28.))
                        .mr(theme.px(-6.))
                        .rounded(theme.px(8.))
                        .cursor_pointer()
                        .hover(move |style| style.bg(field))
                        .active(move |style| style.bg(pressed))
                        .flex()
                        .items_center()
                        .justify_center()
                        .on_click(cx.listener(move |this, _, _, cx| this.copy(&whole, cx)))
                        .child(copy_icon(copied, theme.warning_text, theme)),
                ),
        )
        .child(
            div()
                .font_family(theme.mono.clone())
                .font_features(theme.mono_features.clone())
                .text_size(theme.px(12.5))
                .line_height(theme.px(fit::CARD_VALUE))
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.text)
                .child(fingerprint.hash.clone()),
        )
}

/// One part of the text column at `opacity`, centred.
fn part(opacity: f32, element: impl IntoElement) -> gpui::Div {
    div()
        .w_full()
        .flex()
        .flex_col()
        .items_center()
        .opacity(opacity)
        .child(element)
}

/// A slot that says what to do with the security key, its `glyph` in
/// front: a touch, a plug-in. Its words are set `small`, on two lines if
/// they must, where they don't fit on one line as they are, and cut at the
/// end if not even then: a key's name.
fn move_slot(theme: &Theme, small: bool, glyph: gpui::Svg, ink: Hsla, text: &str) -> gpui::Div {
    let words = div().min_w(theme.px(0.));
    let words = if small {
        words
            .line_height(theme.px(16.))
            .text_center()
            .text_ellipsis()
            .line_clamp(2)
    } else {
        words.whitespace_nowrap().truncate()
    };
    div()
        .size_full()
        .rounded(theme.px(15.))
        .flex()
        .items_center()
        .justify_center()
        .gap(theme.px(10.))
        .px(theme.px(12.))
        .text_size(theme.px(if small { 13. } else { 15. }))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(ink)
        .child(glyph.flex_none().size(theme.px(18.)).text_color(ink))
        .child(words.child(text.to_owned()))
}

/// A slot without fill, in a dashed outline: something to plug in.
fn dashed_slot(slot: gpui::Div, theme: &Theme) -> gpui::Div {
    slot.border_2()
        .border_dashed()
        .border_color(theme.avatar_missing)
}

/// How a button's fill reacts to the pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fill {
    /// The accent: 6 % and 12 % darker (lighter in dark).
    Filled,
    /// Close: a step and two.
    Quiet,
}

/// A button filling the slot, `fill` with `ink`: hovered and pressed as
/// `kind` says.
fn button(
    id: &'static str,
    (fill, ink): (Hsla, Hsla),
    kind: Fill,
    theme: &Theme,
) -> gpui::Stateful<gpui::Div> {
    let shade = |shade| match kind {
        Fill::Filled => theme.filled(fill, shade),
        Fill::Quiet => theme.quiet(fill, shade),
    };
    let (hovered, pressed) = (shade(Shade::Hovered), shade(Shade::Pressed));
    div()
        .id(id)
        .relative()
        .size_full()
        .rounded(theme.px(15.))
        .bg(fill)
        .cursor_pointer()
        .hover(move |style| style.bg(hovered))
        .active(move |style| style.bg(pressed))
        .text_color(ink)
        .flex()
        .items_center()
        .justify_center()
        .gap(theme.px(10.))
        .text_size(theme.px(15.))
        .font_weight(FontWeight::SEMIBOLD)
}

/// `element`, whose corners are `radius`, with a ring when Tab put the
/// keyboard on it.
fn focus_ring(
    element: gpui::Stateful<gpui::Div>,
    (focused, radius): (bool, f32),
    theme: &Theme,
) -> AnyElement {
    element
        .when(focused, |element| {
            element.child(ring_outside(radius, theme))
        })
        .into_any_element()
}

/// Tab's ring around a control whose corners are `radius`: 2 px in the
/// text colour, 2 px outside its shape, so it reads apart from the PIN
/// field's accent ring. Its parent is `relative`.
fn ring_outside(radius: f32, theme: &Theme) -> gpui::Div {
    let out = -(RING_GAP + RING_WIDTH);
    div()
        .absolute()
        .top(theme.px(out))
        .left(theme.px(out))
        .right(theme.px(out))
        .bottom(theme.px(out))
        .rounded(theme.px(radius + RING_GAP + RING_WIDTH))
        .border_2()
        .border_color(theme.text)
}

/// Tab's ring: its width, and how far outside the control.
const RING_WIDTH: f32 = 2.;
const RING_GAP: f32 = 2.;

/// A copy button's icon: the check in green for a moment once it copied.
fn copy_icon(copied: bool, ink: Hsla, theme: &Theme) -> gpui::Svg {
    let (path, ink) = if copied {
        ("icons/done.svg", theme.success_text)
    } else {
        ("icons/copy.svg", ink)
    };
    svg().path(path).size(theme.px(15.)).text_color(ink)
}

/// A key and what it does, in the footer: the cap first, like a legend.
fn legend(
    id: &'static str,
    cap: Option<&'static str>,
    words: &'static str,
    focused: bool,
    theme: &Theme,
) -> gpui::Stateful<gpui::Div> {
    let (text, field, pressed) = (theme.text, theme.field, theme.pressed);
    div()
        .id(id)
        .relative()
        .flex_none()
        .flex()
        .items_center()
        .gap(theme.px(6.))
        .h(theme.px(22.))
        .px(theme.px(6.))
        .rounded(theme.px(7.))
        .cursor_pointer()
        .hover(move |style| style.text_color(text).bg(field))
        .active(move |style| style.text_color(text).bg(pressed))
        .when(focused, |legend| legend.child(ring_outside(7., theme)))
        .text_color(theme.text_secondary)
        .children(cap.map(|cap| key_cap(cap, false, theme)))
        .child(words)
}

/// A key cap: `Alt`, `Enter`.
fn key_cap(text: &'static str, on_accent: bool, theme: &Theme) -> gpui::Div {
    let (border, ink, fill) = if on_accent {
        (theme.on_accent.opacity(0.45), theme.on_accent, None)
    } else {
        (theme.border, theme.text_muted, Some(theme.surface))
    };
    div()
        .flex_none()
        .h(theme.px(18.))
        .px(theme.px(5.))
        .rounded(theme.px(4.))
        .border_1()
        .border_b_2()
        .border_color(border)
        .map(|cap| match fill {
            Some(fill) => cap.bg(fill),
            None => cap,
        })
        .flex()
        .items_center()
        .font_family(theme.mono.clone())
        .font_features(theme.mono_features.clone())
        .text_size(theme.px(10.5))
        .font_weight(FontWeight::MEDIUM)
        .text_color(ink)
        .child(text)
}

fn identity_element(identity: &Identity, theme: &Theme) -> gpui::Div {
    div()
        .min_w(theme.px(0.))
        .flex()
        .items_center()
        .gap(theme.px(5.))
        .child(
            div()
                .flex_none()
                .flex()
                .children(identity.glyphs.iter().map(glyph_text)),
        )
        .child(
            div()
                .min_w(theme.px(0.))
                .truncate()
                .child(identity.label.clone()),
        )
        // The marks never shorten: the label does.
        .when(!identity.marks.is_empty(), |element| {
            element.child(
                div()
                    .flex_none()
                    .ml(theme.px(7.))
                    .flex()
                    .gap(theme.px(4.))
                    .children(identity.marks.iter().map(|mark| mark_element(*mark, theme))),
            )
        })
}

/// The ring's track and arc for what it counts down.
fn ring_colors(ring: Ring, theme: &Theme) -> (Hsla, Hsla) {
    match ring {
        Ring::Touch => (theme.ring_track, theme.accent),
        Ring::Warning => (theme.chip_warning, theme.warning),
        Ring::Closing => (theme.ring_close_track, theme.ring_close),
    }
}

/// The ring in the picture's box: its track, and an arc from `start` for
/// `length` turns (0 is 12 o'clock, clockwise).
fn arc_canvas(theme: &Theme, track: Hsla, arc: Hsla, start: f32, length: f32) -> impl IntoElement {
    let scale = theme.scale;
    canvas(
        |_, _, _| (),
        move |bounds, (), window, _| {
            let center = bounds.center();
            let (radius, width) = (RING_RADIUS * scale, RING_STROKE * scale);
            paint_arc(window, center, radius, 0., 1., width, track);
            if length > 0. {
                paint_arc(window, center, radius, start, length, width, arc);
            }
        },
    )
    .size_full()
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

/// Paints a wait's fuse in the slot at `origin`, `burnt` of it (0 to 1):
/// the dashes that burnt in `track`, those still to burn in `ink`, and the
/// burning end, a dot in a halo, larger in the last seconds (`ending`).
fn paint_fuse(
    window: &mut Window,
    origin: gpui::Point<Pixels>,
    scale: f32,
    (burnt, ending): (f32, bool),
    (track, ink): (Hsla, Hsla),
) {
    let outline = Outline::default();
    let (left, top) = (f32::from(origin.x), f32::from(origin.y));
    let on_screen = |(x, y): fuse::Point| (left + x * scale, top + y * scale);
    let at = |place: fuse::Point| {
        let (x, y) = on_screen(place);
        point(px(x), px(y))
    };
    let split = fuse::split(&outline, burnt);
    let width = fuse::STROKE * scale;
    for (dashes, color) in [(split.burnt, track), (split.left, ink)] {
        if dashes.is_empty() {
            continue;
        }
        let mut builder =
            PathBuilder::stroke(px(width)).with_style(PathStyle::Stroke(StrokeOptions {
                line_width: width,
                line_cap: LineCap::Butt,
                line_join: LineJoin::Round,
                ..StrokeOptions::default()
            }));
        for (from, to) in dashes {
            let points: Vec<_> = outline.polyline(from, to).into_iter().map(at).collect();
            builder.add_polygon(&points, false);
        }
        match builder.build() {
            Ok(path) => window.paint_path(path, color),
            Err(error) => tracing::debug!(%error, "drawing the fuse failed"),
        }
    }
    let (x, y) = on_screen(outline.point(outline.length() * burnt));
    let (dot, halo) = if ending { (3.5, 9.) } else { (3., 7.) };
    for (radius, color) in [(halo, ink.opacity(0.18)), (dot, ink)] {
        let radius = radius * scale;
        let bounds = gpui::Bounds::new(
            point(px(x - radius), px(y - radius)),
            size(px(2. * radius), px(2. * radius)),
        );
        window.paint_quad(gpui::fill(bounds, color).corner_radii(px(radius)));
    }
}

/// The Plug slot's glyph: a plug, or one struck through to unplug.
const fn plug_icon(unplug: bool) -> &'static str {
    if unplug {
        "icons/unplugged.svg"
    } else {
        "icons/plug.svg"
    }
}

/// A tile's fill.
fn tint(face: &Face, theme: &Theme) -> Hsla {
    match face {
        Face::Emoji(_) => theme.avatar,
        Face::Device { .. } | Face::Machine => theme.device,
    }
}

/// A face, at a tile `side` high.
fn face_element(face: &Face, side: f32, theme: &Theme) -> AnyElement {
    match face {
        Face::Emoji(emoji) => div()
            .text_size(theme.px(side * 0.55))
            .line_height(theme.px(side * 0.6))
            .child(SharedString::from(emoji.clone()))
            .into_any_element(),
        Face::Device { yubikey } => {
            device(side * 0.4, side * 0.62, *yubikey, theme).into_any_element()
        }
        Face::Machine => div()
            .text_size(theme.px(side * 0.55))
            .line_height(theme.px(side * 0.6))
            .child("💻")
            .into_any_element(),
    }
}

/// A filled tile of `face`, `width` by `height`.
fn tile_shape(face: &Face, width: f32, height: f32, radius: f32, theme: &Theme) -> gpui::Div {
    div()
        .w(theme.px(width))
        .h(theme.px(height))
        .rounded(theme.px(radius))
        .bg(tint(face, theme))
        .flex()
        .items_center()
        .justify_center()
        .child(face_element(face, height, theme))
}

/// The one picture's tile, in its pose: filled, dashed while the key isn't
/// there, round in the ring.
fn tile_element(face: &Face, frame: Frame, pose: Pose, radius: f32, theme: &Theme) -> gpui::Div {
    let base = div()
        .relative()
        .w(theme.px(pose.width))
        .h(theme.px(TILE))
        .rounded(theme.px(radius))
        .flex()
        .items_center()
        .justify_center()
        .child(face_element(face, TILE, theme));
    let dashed = |element: gpui::Div| {
        element
            .border_2()
            .border_dashed()
            .border_color(theme.avatar_missing)
    };
    let filled = tint(face, theme).opacity(1. - pose.dashes);
    let shape = match frame {
        Frame::Tile | Frame::Ring { .. } | Frame::Looking { known: true } => base.bg(filled),
        // Still: on a Plug screen the fuse is what moves.
        Frame::Dashed | Frame::Looking { known: false } => dashed(base),
    };
    // What is left of the row's dashes while a plugged-in key grows.
    if pose.dashes > 0. {
        shape.child(
            dashed(div())
                .absolute()
                .left(theme.px(0.))
                .top(theme.px(0.))
                .size_full()
                .rounded(theme.px(radius))
                .opacity(pose.dashes),
        )
    } else {
        shape
    }
}

/// Several security keys in a row; `hidden`: the place of one that left.
fn several(
    faces: &[Face],
    more: usize,
    dashed: bool,
    hidden: Option<usize>,
    theme: &Theme,
) -> gpui::Div {
    let tile = |face: Option<&Face>, index: usize| {
        let base = div()
            .w(theme.px(SMALL_TILE))
            .h(theme.px(TILE))
            .rounded(theme.px(20.))
            .flex()
            .items_center()
            .justify_center();
        if Some(index) == hidden {
            return base;
        }
        let base = match face {
            Some(face) => base.child(face_element(face, SMALL_TILE, theme)),
            None => base.child(
                div()
                    .text_size(theme.px(20.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme.text_muted)
                    .child(format!("+{more}")),
            ),
        };
        match (face, dashed) {
            (_, true) => base
                .border_2()
                .border_dashed()
                .border_color(theme.avatar_missing),
            (Some(face), false) => base.bg(tint(face, theme)),
            (None, false) => base.bg(theme.field),
        }
    };
    div()
        .h(theme.px(PICTURE))
        .flex()
        .items_center()
        .gap(theme.px(TILE_GAP))
        .children(
            faces
                .iter()
                .enumerate()
                .map(|(index, face)| tile(Some(face), index)),
        )
        .children((more > 0).then(|| tile(None, faces.len())))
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
                    theme.ring_close
                }),
        )
}

/// A badge at the picture's bottom right: a 26 px circle in a ring of the
/// surface colour.
fn badge_element(badge: Badge, theme: &Theme, elapsed: Duration) -> impl IntoElement {
    let (fill, ink, icon) = match badge {
        Badge::Done => (theme.success, theme.on_success, Some("icons/done.svg")),
        Badge::Failed => (theme.error, theme.on_accent, Some("icons/failed.svg")),
        Badge::Lock => (theme.error, theme.on_accent, Some("icons/lock.svg")),
        Badge::Clock => (theme.warning, theme.on_warning, Some("icons/clock.svg")),
        Badge::Replug => (theme.warning, theme.on_warning, Some("icons/replug.svg")),
        Badge::Pencil => (theme.warning, theme.on_warning, Some("icons/pencil.svg")),
        Badge::Again => (theme.accent, theme.on_accent, None),
    };
    let scale = if badge == Badge::Done {
        pop(elapsed, Duration::from_millis(120))
    } else {
        1.
    };
    // The badge's outer edge 5 px beyond the tile's corner.
    let inset = (PICTURE - TILE) / 2. - 5.;
    let shrink = BADGE * (1. - scale) / 2.;
    let ring = div()
        .absolute()
        .right(theme.px(inset + shrink))
        .bottom(theme.px(inset + shrink))
        .h(theme.px(BADGE * scale))
        .min_w(theme.px(BADGE * scale))
        .flex()
        .rounded_full()
        .bg(theme.surface)
        .p(theme.px(3. * scale));
    let fill = div()
        .flex_1()
        .flex()
        .items_center()
        .justify_center()
        .rounded_full()
        .bg(fill)
        .text_color(ink);
    match icon {
        Some(path) => ring.child(fill.children(
            (scale > 0.05).then(|| svg().path(path).size(theme.px(12. * scale)).text_color(ink)),
        )),
        None => ring.child(
            fill.px(theme.px(4.))
                .text_size(theme.px(11.))
                .font_weight(FontWeight::SEMIBOLD)
                .child("2×"),
        ),
    }
}

/// The command's rows, each centred (or on the left), the program a pill.
fn command_element(
    rows: &[Row],
    space: f32,
    size: f32,
    line: f32,
    centred: bool,
    theme: &Theme,
) -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .when(centred, Styled::items_center)
        .font_family(theme.mono.clone())
        .font_features(theme.mono_features.clone())
        .text_size(theme.px(size))
        .line_height(theme.px(line))
        .children(rows.iter().map(|row| {
            div()
                .h(theme.px(line))
                .flex()
                .items_center()
                .gap(theme.px(space))
                .whitespace_nowrap()
                .children(row.pieces.iter().map(|piece| {
                    match piece.kind {
                        Kind::Faint => div().text_color(theme.text_faint).child(piece.text.clone()),
                        Kind::Argument => div()
                            .text_color(theme.text_secondary)
                            .child(piece.text.clone()),
                        Kind::Program => div()
                            .h(theme.px(line - 2.))
                            .px(theme.px(PILL_PAD))
                            .rounded(theme.px(5.))
                            .bg(theme.chip)
                            .flex()
                            .items_center()
                            .text_color(theme.accent_text)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(piece.text.clone()),
                    }
                }))
        }))
}

/// A plain sentence of `lines` lines at most, centred.
fn plain_element(plain: &Plain, lines: usize, theme: &Theme) -> gpui::Div {
    let (color, weight) = match plain.tone {
        Tone::Muted => (theme.text_muted, FontWeight::NORMAL),
        Tone::Warning => (theme.warning_text, FontWeight::MEDIUM),
        Tone::Error => (theme.error_text, FontWeight::MEDIUM),
        Tone::Neutral => (theme.message_text, FontWeight::MEDIUM),
    };
    let text: String = plain
        .words
        .iter()
        .map(|words| words.text.as_str())
        .collect();
    let runs: Vec<TextRun> = plain
        .words
        .iter()
        .filter(|words| !words.text.is_empty())
        .map(|words| {
            let (color, weight) = if words.look == Look::Warning {
                (theme.warning_text, FontWeight::SEMIBOLD)
            } else {
                (color, weight)
            };
            run(words.text.len(), font(theme, false, weight), color)
        })
        .collect();
    div()
        .w_full()
        .text_size(theme.px(14.))
        .line_height(theme.px(LINE))
        .text_center()
        .text_ellipsis()
        .line_clamp(lines.max(1))
        .child(StyledText::new(SharedString::from(text)).with_runs(runs))
}

/// A row of Details, laid out.
enum DetailRow {
    /// A label and a value of text.
    Text(&'static str, Detail),
    /// A label and a command's rows.
    Command(&'static str, Vec<Row>, f32),
}

/// Details with their commands laid out at the values' width.
fn details_layout(details: &[Detail], measure: &impl Measure) -> Vec<DetailRow> {
    let width = WIDTH - 2. * DETAILS_PAD - DETAILS_LABEL - DETAILS_GAP;
    details
        .iter()
        .map(|detail| match &detail.value {
            Value::Command(command) => DetailRow::Command(
                detail.label,
                fit::command_rows(command, measure, width, 0),
                fit::space(measure),
            ),
            _ => DetailRow::Text(detail.label, detail.clone()),
        })
        .collect()
}

fn details_list(rows: &[DetailRow], theme: &Theme) -> gpui::Div {
    let row = |label: &'static str, value: AnyElement| {
        div()
            .flex()
            .gap(theme.px(DETAILS_GAP))
            .child(
                div()
                    .flex_none()
                    .w(theme.px(DETAILS_LABEL))
                    .text_color(theme.text_muted)
                    .child(label),
            )
            .child(div().flex_1().min_w(theme.px(0.)).child(value))
    };
    div()
        .flex()
        .flex_col()
        .gap(theme.px(9.))
        .text_size(theme.px(13.5))
        .line_height(theme.px(19.))
        .children(rows.iter().map(|detail| match detail {
            DetailRow::Command(label, rows, space) => row(
                label,
                command_element(rows, *space, 12.5, 19., false, theme).into_any_element(),
            ),
            DetailRow::Text(label, detail) => row(label, detail_value(&detail.value, theme)),
        }))
}

fn detail_value(value: &Value, theme: &Theme) -> AnyElement {
    match value {
        Value::Text(text) => div()
            .text_color(theme.text)
            .child(text.clone())
            .into_any_element(),
        Value::Noted { text, note, good } => {
            // A host: its lines break after its dots, as in the headline.
            let text = fit::breakable(&Words {
                text: text.clone(),
                look: Look::Plain,
                breaks: Breaks::Host,
            });
            let whole = format!("{text} {note}");
            let note_color = if *good {
                theme.success_text
            } else {
                theme.warning_text
            };
            let runs = vec![
                run(
                    text.len().saturating_add(1),
                    font(theme, false, FontWeight::NORMAL),
                    theme.text,
                ),
                run(
                    note.len(),
                    font(theme, false, FontWeight::NORMAL),
                    note_color,
                ),
            ];
            div()
                .child(StyledText::new(SharedString::from(whole)).with_runs(runs))
                .into_any_element()
        }
        Value::Glyphed(glyph, text) => div()
            .flex()
            .gap(theme.px(5.))
            .text_color(theme.text)
            .child(div().flex_none().child(glyph_text(glyph)))
            .child(div().min_w(theme.px(0.)).child(text.clone()))
            .into_any_element(),
        // Laid out apart.
        Value::Command(command) => div().child(command.text()).into_any_element(),
        // The text wraps; the mark follows it, on the next line if it must.
        Value::Marked(text, mark) => div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(theme.px(4.))
            .text_color(theme.text)
            .child(div().max_w_full().child(text.clone()))
            .child(mark_element(*mark, theme))
            .into_any_element(),
    }
}

fn glyph_text(glyph: &Glyph) -> SharedString {
    match glyph {
        Glyph::Emoji(text) | Glyph::Initial(text) => SharedString::from(text.clone()),
    }
}

fn run(len: usize, font: Font, color: Hsla) -> TextRun {
    TextRun {
        len,
        font,
        color,
        background_color: None,
        underline: None,
        strikethrough: None,
    }
}

/// The theme's text or monospaced font at `weight`.
fn font(theme: &Theme, mono: bool, weight: FontWeight) -> Font {
    Font {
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
    }
}

impl Popup {
    /// Tells the agent that the state is on the screen, once per state:
    /// when it has faded in (a screen starts transparent), the window is
    /// `sized` as the screen needs (a card under it is on the screen too,
    /// unless the window manager kept the window from growing), and the
    /// frame drawn now was taken. The display server asks for the next frame
    /// only once it took this one, and never for a window it doesn't show.
    /// Tells the agent that the state shown is on the screen, once it
    /// grew for its card (`grown`) or stopped trying (`gave_up`). What the
    /// user agrees to on this screen (`agreed`) has to be on it: a window
    /// that couldn't grow for that card never says it is shown, and the
    /// agent hears that there was no room, and says why the request ends.
    fn tell_shown_or_not(
        &mut self,
        window: &Window,
        (grown, gave_up, agreed): (bool, bool, bool),
        cx: &mut Context<Self>,
    ) {
        if gave_up && !grown && agreed {
            self.tell_no_room();
        } else {
            self.tell_shown(window, grown || gave_up, cx);
        }
    }

    /// Tells the agent, once, that the state shown had no room for the card
    /// that says what agreeing also does: it is never said to be shown, and
    /// the agent ends the request saying why.
    fn tell_no_room(&mut self) {
        let Some(seq) = self.shown.as_ref().map(|shown| shown.seq) else {
            return;
        };
        if self.shown_due == Some(seq) {
            return;
        }
        self.shown_due = Some(seq);
        self.answers
            .send(skagent_popup::no_room_line(seq).as_bytes());
        tracing::warn!(
            seq,
            "the window couldn't grow for the card: no room to show it"
        );
    }

    fn tell_shown(&mut self, window: &Window, sized: bool, cx: &mut Context<Self>) {
        let Some((seq, faded)) = self
            .shown
            .as_ref()
            .filter(|shown| shown.swapped || shown.since.elapsed() >= CROSSFADE)
            .map(|shown| (shown.seq, shown.since.elapsed()))
            .filter(|_| sized)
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

impl Measured<'_> {
    fn runs(&self, runs: &[Run<'_>]) -> (String, f32, Vec<TextRun>) {
        let text: String = runs.iter().map(|run| run.text).collect();
        let size = runs
            .first()
            .map_or(14., |first| text_style(first.style, self.theme).0);
        let text_runs = runs
            .iter()
            .filter(|run| !run.text.is_empty())
            .map(|piece| {
                let (_, font) = text_style(piece.style, self.theme);
                run(piece.text.len(), font, self.theme.text)
            })
            .collect();
        (text, size, text_runs)
    }
}

impl Measure for Measured<'_> {
    fn lines(&self, runs: &[Run<'_>], width: f32) -> usize {
        let (text, size, text_runs) = self.runs(runs);
        if text.is_empty() {
            return 0;
        }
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

    fn width(&self, piece: Run<'_>) -> f32 {
        let (text, size, text_runs) = self.runs(&[piece]);
        if text.is_empty() {
            return 0.;
        }
        let line = self.text_system.shape_line(
            SharedString::from(text),
            self.theme.px(size),
            &text_runs,
            None,
        );
        f32::from(line.width()) / self.theme.scale
    }
}

/// The size and font of a run of `style`.
fn text_style(style: fit::Style, theme: &Theme) -> (f32, Font) {
    match style {
        fit::Style::Headline { small, strong } => (
            if small { HEADLINE_SMALL.0 } else { HEADLINE.0 },
            font(
                theme,
                false,
                if strong {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                },
            ),
        ),
        fit::Style::Command { program } => (
            13.,
            font(
                theme,
                true,
                if program {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                },
            ),
        ),
        fit::Style::Plain => (14., font(theme, false, FontWeight::NORMAL)),
        fit::Style::Fingerprint => (12.5, font(theme, true, FontWeight::MEDIUM)),
        fit::Style::Hint => (12., font(theme, false, FontWeight::NORMAL)),
        fit::Style::NoteTitle { strong } => (
            15.,
            font(
                theme,
                false,
                if strong {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::NORMAL
                },
            ),
        ),
        fit::Style::NoteLine => (13., font(theme, false, FontWeight::NORMAL)),
        fit::Style::NoteCode => (11.5, font(theme, true, FontWeight::MEDIUM)),
        fit::Style::NoteRow => (13., font(theme, false, FontWeight::SEMIBOLD)),
        fit::Style::NoteFoot => (12.5, font(theme, false, FontWeight::NORMAL)),
        fit::Style::Slot { small } => (
            if small { 13. } else { 15. },
            font(theme, false, FontWeight::SEMIBOLD),
        ),
    }
}

/// Whether the screen keeps moving (not just an intro).
fn moves(screen: &Screen) -> bool {
    let picture = match &screen.picture {
        Picture::One(tile) => matches!(tile.frame, Frame::Ring { .. } | Frame::Looking { .. }),
        Picture::Several { .. } => false,
    };
    picture || matches!(screen.slot, Slot::Looking { .. })
}

/// Whether a wait's fuse still burns on `screen`, `received` after its
/// state came.
fn burning(screen: &Screen, received: Duration) -> bool {
    matches!(
        screen.slot,
        Slot::Plug { fuse: Some(Fuse { left, .. }), .. } if left > received
    )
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
