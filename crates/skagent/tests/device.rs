//! Telling whether a plug-in is still there, and saying so when it isn't.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Context as _, Result, ensure};
use skagent::device::Present as _;
use skagent::device::{DeviceGone, identity_of};
use skagent_core::device::DeviceIdentity;

/// Whether `identity` counts as gone, with a [`DeviceGone`] in the chain.
fn gone(identity: &DeviceIdentity) -> bool {
    identity.ensure_present().is_err_and(|error| {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<DeviceGone>())
            .is_some()
    })
}

#[test]
fn a_device_still_plugged_in_is_present() -> Result<()> {
    // A character device that exists everywhere, the build sandbox included.
    skagent::device::identity_of("/dev/null")?.ensure_present()
}

#[test]
fn unplugged_or_replaced_devices_are_gone() -> Result<()> {
    ensure!(
        gone(&DeviceIdentity::new(
            "/dev/does-not-exist",
            0xf302,
            1234,
            (1, 2)
        )),
        "a missing node counts as present"
    );
    // Same path, but another device and inode: something else took it.
    ensure!(
        gone(&DeviceIdentity::new("/dev/null", 0xf302, 1234, (1, 2))),
        "a replaced node counts as present"
    );
    Ok(())
}

#[test]
fn a_gone_device_is_named_in_the_error() -> Result<()> {
    let missing = DeviceIdentity::new("/dev/does-not-exist", 0xf302, 1234, (1, 2));
    let message = match missing.ensure_present() {
        Ok(()) => String::new(),
        Err(error) => format!("{error:#}"),
    };
    ensure!(
        message.starts_with("the security key at /dev/does-not-exist was unplugged or replaced"),
        "{message}"
    );
    Ok(())
}

#[test]
fn device_identity_of_a_non_device_fails() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let file = dir.path().join("not-a-device");
    std::fs::write(&file, "x").context("writing file")?;
    let path = file.to_str().context("temp path is not UTF-8")?;
    ensure!(
        identity_of(path).is_err(),
        "regular file accepted as device"
    );
    ensure!(identity_of("/dev/does-not-exist").is_err());
    Ok(())
}
