//! skagent's popup: one window that takes the user through a request of the
//! agent (selection, PIN, touch, result), speaking the protocol in
//! `skagent-popup`. Design v7: what is asked, who asked and the user's
//! move, always in the same places.
//!
//! # Modules
//!
//! - `screen` turns a protocol state into what a screen says: the headline
//!   with its one bold target, the command, the slot, the footer with the
//!   key's marks, Details, and the card under the popup (a host key's
//!   fingerprint, or a `Note`: what agreeing also grants, what to do after
//!   a failure that stays, what pairing means), each value whole with where
//!   it may break. No GUI, tested (the cards in `tests/cards.rs`). A note the
//!   PIN or the touch agrees to (`Note::agreed`) is on the screen before the
//!   popup says `SHOWN`, so a window that can't grow for it never says it.
//! - `fit` decides where it sits and what fits the 360 × 400 window (the
//!   slot never moves; the window grows for the card, as much above as
//!   below), measured through a trait: the popup measures with its fonts,
//!   the tests with fixed widths (`tests/support`).
//! - `motion` is how the picture moves from one screen to the next; `fuse`
//!   the countdown of a wait for a security key, burning down the Plug
//!   slot's outline (no GUI, tested); `ui` draws it all.
//! - `pin` keeps the typed PIN in a `SecretBuffer`; `caret` is when the
//!   caret is drawn, blinking as the desktop says through its portal
//!   (`desktop`: GNOME's caret settings, no blinking without animations).
//! - `fixtures` are what `--preview SCREEN --theme light|dark` renders;
//!   `fonts` loads the fonts the package bundles, `assets` the icons;
//!   `theme` is the colours.
//! - `rendering` is what the popup draws with (`[popup] renderer`): `auto`,
//!   a GPU if one takes the window, else the CPU, as GPUI chooses; `gpu`,
//!   never the CPU; `cpu`, Mesa's lavapipe and no GPU driver loaded.
//! - `answers` writes to the agent through the descriptor, not `Stdout`'s
//!   buffer; `logging` keeps other crates at `info` at most.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod answers;
pub mod assets;
pub mod caret;
pub mod desktop;
pub mod fit;
pub mod fixtures;
pub mod fonts;
pub mod fuse;
pub mod interaction;
pub mod logging;
pub mod motion;
pub mod pin;
pub mod rendering;
pub mod screen;
pub mod theme;
pub mod ui;
