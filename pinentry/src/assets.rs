//! The icons, embedded. GPUI draws an SVG as a mask in one colour, so the
//! strokes' own colour doesn't matter, only how opaque they are.

use std::borrow::Cow;

use anyhow::Result;
use gpui::{AssetSource, SharedString};

/// The icons of design v7.1, by asset path: the buttons' and slots' first,
/// then the badges' (drawn at 12 px), then the security key's drawing.
const ICONS: [(&str, &str); 20] = [
    (
        "icons/submit.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18" fill="none" stroke="#000" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 9h11M10 4.5L14.5 9 10 13.5"/></svg>"##,
    ),
    (
        "icons/touch.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18"><circle cx="9" cy="9" r="2.6" fill="#000"/><circle cx="9" cy="9" r="6.2" fill="none" stroke="#000" stroke-width="1.5" stroke-opacity=".45"/></svg>"##,
    ),
    (
        "icons/plug.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18" fill="none" stroke="#000" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M6.5 2v3.5M11.5 2v3.5M4.5 5.5h9V8a4.5 4.5 0 0 1-9 0zM9 12.5V16"/></svg>"##,
    ),
    (
        "icons/copy.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 15 15" fill="none" stroke="#000" stroke-width="1.4"><rect x="5" y="5" width="8" height="8" rx="2"/><path d="M10 3.2V3a1.5 1.5 0 0 0-1.5-1.5h-5A1.5 1.5 0 0 0 2 3v5a1.5 1.5 0 0 0 1.5 1.5h.3"/></svg>"##,
    ),
    (
        "icons/done.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" fill="none" stroke="#000" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 6.2l2.4 2.4 4.6-5"/></svg>"##,
    ),
    (
        "icons/failed.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12"><path d="M6 2.5v4.2" stroke="#000" stroke-width="2" stroke-linecap="round"/><circle cx="6" cy="9.4" r="1.1" fill="#000"/></svg>"##,
    ),
    (
        "icons/lock.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12"><rect x="2.5" y="5.2" width="7" height="5" rx="1" fill="#000"/><path d="M4 5.2V4a2 2 0 0 1 4 0v1.2" fill="none" stroke="#000" stroke-width="1.4"/></svg>"##,
    ),
    (
        "icons/clock.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" fill="none" stroke="#000" stroke-width="1.5" stroke-linecap="round"><circle cx="6" cy="6" r="4.2"/><path d="M6 3.8V6l1.5 1"/></svg>"##,
    ),
    (
        "icons/replug.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" fill="none" stroke="#000" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M9.6 6a3.6 3.6 0 1 1-1.1-2.6M9.8 1.8v2.2H7.6"/></svg>"##,
    ),
    (
        "icons/pencil.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12" fill="none" stroke="#000" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 9.5h2l5-5-2-2-5 5z"/></svg>"##,
    ),
    (
        "icons/device-frame.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 31" fill="none" stroke="#000"><rect x="1" y="1" width="18" height="29" rx="5.2" stroke-width="1.8"/><circle cx="10" cy="4.3" r="1.4" stroke-width="1.4"/></svg>"##,
    ),
    (
        "icons/device-outline.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 30" fill="none" stroke="#000"><rect x="1" y="1" width="18" height="28" rx="5" stroke-width="2"/></svg>"##,
    ),
    (
        "icons/spinner.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18" fill="none" stroke="#000" stroke-width="1.8" stroke-linecap="round"><path d="M9 2.5a6.5 6.5 0 1 1-6.5 6.5"/></svg>"##,
    ),
    (
        "icons/unlocked.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18"><rect x="3.5" y="8" width="11" height="8" rx="2" fill="none" stroke="#000" stroke-width="1.6"/><path d="M6 8V5.6a3 3 0 0 1 5.8-1.1" fill="none" stroke="#000" stroke-width="1.6" stroke-linecap="round"/></svg>"##,
    ),
    (
        "icons/info.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18"><circle cx="9" cy="9" r="6.8" fill="none" stroke="#000" stroke-width="1.5"/><path d="M9 8.2v4.2" stroke="#000" stroke-width="1.6" stroke-linecap="round"/><circle cx="9" cy="5.6" r=".95" fill="#000"/></svg>"##,
    ),
    (
        "icons/shield.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18"><path d="M9 1.8l5.8 2.2v4.4c0 3.8-2.5 6.6-5.8 7.8C5.7 15 3.2 12.2 3.2 8.4V4z" fill="none" stroke="#000" stroke-width="1.5" stroke-linejoin="round"/><path d="M9 5.6v3.8" stroke="#000" stroke-width="1.6" stroke-linecap="round"/><circle cx="9" cy="11.8" r=".9" fill="#000"/></svg>"##,
    ),
    (
        "icons/link.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18"><path d="M7.6 10.4a3 3 0 0 0 4.2 0l2.3-2.3a3 3 0 0 0-4.2-4.2l-1 1M10.4 7.6a3 3 0 0 0-4.2 0L3.9 9.9a3 3 0 0 0 4.2 4.2l1-1" fill="none" stroke="#000" stroke-width="1.6" stroke-linecap="round"/></svg>"##,
    ),
    (
        "icons/computer.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 12 12"><rect x="1.6" y="2" width="8.8" height="6" rx="1" fill="none" stroke="#000" stroke-width="1.3"/><path d="M.6 10.2h10.8" stroke="#000" stroke-width="1.3" stroke-linecap="round"/></svg>"##,
    ),
    (
        "icons/warning.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18"><path d="M9 2.6L16 15H2z" fill="none" stroke="#000" stroke-width="1.5" stroke-linejoin="round"/><path d="M9 7.2v3.6" stroke="#000" stroke-width="1.6" stroke-linecap="round"/><circle cx="9" cy="12.9" r=".9" fill="#000"/></svg>"##,
    ),
    (
        "icons/unplugged.svg",
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18"><path d="M6.5 2v3.5M11.5 2v3.5M4.5 5.5h9V8a4.5 4.5 0 0 1-9 0zM9 12.5V16M2.5 15.5l13-13" fill="none" stroke="#000" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>"##,
    ),
];

/// The embedded icons.
#[derive(Debug, Clone, Copy, Default)]
pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        Ok(ICONS
            .iter()
            .find(|(name, _)| *name == path)
            .map(|(_, svg)| Cow::Borrowed(svg.as_bytes())))
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        Ok(ICONS
            .iter()
            .filter(|(name, _)| name.starts_with(path))
            .map(|(name, _)| SharedString::from(*name))
            .collect())
    }
}
