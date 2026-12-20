//! What the popup logs. Its stderr is the agent's, which usually ends in the
//! journal, and a PIN is typed into it: the keys pass through the toolkit,
//! its platform layer and the libraries under them (Wayland, xkbcommon).
//! GPUI 0.3 and its Wayland backend log no key at any level, but a later
//! release could, at debug or trace level, where the agent's log would keep
//! it. So whatever `SKAGENT_PINENTRY_LOG` says, other crates than skagent's
//! own log `info` at most.

use tracing::Level;

/// Whether an event of `target` at `level` may be logged at all: any of
/// skagent's own, others' up to `info`.
#[must_use]
pub fn allowed(target: &str, level: Level) -> bool {
    let own = target
        .split("::")
        .next()
        .is_some_and(|krate| krate == "skagent" || krate.starts_with("skagent_"));
    // `tracing` orders levels by verbosity: TRACE > DEBUG > INFO.
    own || level <= Level::INFO
}
