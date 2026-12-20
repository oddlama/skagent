//! What the popup logs whatever `SKAGENT_PINENTRY_LOG` says.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use skagent_pinentry::logging::allowed;
use tracing::Level;

#[test]
fn skagents_own_crates_log_at_any_level() {
    for target in [
        "skagent_pinentry",
        "skagent_pinentry::ui",
        "skagent_popup",
        "skagent_secret",
    ] {
        assert!(allowed(target, Level::TRACE), "{target}");
    }
}

#[test]
fn other_crates_log_info_at_most() {
    for target in [
        "gpui",
        "gpui_platform_linux::linux::wayland::client",
        "wayland_backend",
        "xkbcommon",
        "zbus",
        // Only a crate's own name counts, not a prefix of it.
        "skagentish",
    ] {
        assert!(allowed(target, Level::INFO), "{target}");
        assert!(allowed(target, Level::ERROR), "{target}");
        assert!(!allowed(target, Level::DEBUG), "{target}");
        assert!(!allowed(target, Level::TRACE), "{target}");
    }
}
