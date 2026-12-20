//! What the desktop says about how the popup should behave, through the
//! desktop portal (`org.freedesktop.portal.Settings`): how its text caret
//! blinks. GNOME answers with its own settings; a desktop without the
//! portal, or without the keys, leaves the popup as it is by default.

use ashpd::desktop::settings::Settings;

use crate::caret::Blink;

/// GNOME's interface settings, where its caret's are.
const INTERFACE: &str = "org.gnome.desktop.interface";

/// How the desktop's text caret blinks, as far as it says: the default
/// where it says nothing, has no portal, or it can't be asked.
pub async fn caret_blink() -> Blink {
    let settings = match Settings::new().await {
        Ok(settings) => settings,
        Err(error) => {
            tracing::debug!(%error, "no desktop portal to ask how the caret blinks");
            return Blink::default();
        }
    };
    let blink = Blink::of_desktop(
        settings.read::<bool>(INTERFACE, "cursor-blink").await.ok(),
        settings
            .read::<i32>(INTERFACE, "cursor-blink-time")
            .await
            .ok(),
        settings
            .read::<i32>(INTERFACE, "cursor-blink-timeout")
            .await
            .ok(),
        settings
            .read::<bool>(INTERFACE, "enable-animations")
            .await
            .ok(),
    );
    tracing::debug!(?blink, "the caret blinks as the desktop says");
    blink
}
