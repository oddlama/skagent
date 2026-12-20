//! Telling security keys apart across replugs: the identity of a device
//! node as its metadata says (`skagent_core::device`), read here.

use std::fmt;
use std::fs;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

use anyhow::{Context as _, Result, bail};
pub use skagent_core::device::DeviceIdentity;

/// The identity of the device node at `path` right now.
///
/// # Errors
///
/// Returns an error if `path` doesn't exist or isn't a character device.
pub fn identity_of(path: &str) -> Result<DeviceIdentity> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("inspecting device node {path}"))?;
    if !metadata.file_type().is_char_device() {
        bail!("{path} is not a character device");
    }
    Ok(DeviceIdentity::new(
        path,
        metadata.rdev(),
        metadata.ino(),
        (metadata.ctime(), metadata.ctime_nsec()),
    ))
}

/// Whether a plug-in is still there.
pub trait Present {
    /// Checks that this plug-in is still there: the node at its path exists
    /// and is still the same device.
    ///
    /// # Errors
    ///
    /// Returns [`DeviceGone`] if the security key was unplugged, or something
    /// else took its path.
    fn ensure_present(&self) -> Result<()>;
}

impl Present for DeviceIdentity {
    fn ensure_present(&self) -> Result<()> {
        match identity_of(self.path()) {
            Ok(now) if now == *self => Ok(()),
            Ok(_) => Err(DeviceGone::new(self.path(), None).into()),
            Err(error) => Err(DeviceGone::new(self.path(), Some(&error)).into()),
        }
    }
}

/// A security key that was unplugged, or replaced by another device at its
/// path, while a request used it.
#[derive(Debug)]
pub struct DeviceGone {
    path: String,
    /// Why the node couldn't be inspected, if that's how it showed.
    detail: Option<String>,
}

impl DeviceGone {
    fn new(path: &str, detail: Option<&anyhow::Error>) -> Self {
        Self {
            path: path.to_owned(),
            detail: detail.map(|error| format!("{error:#}")),
        }
    }
}

impl fmt::Display for DeviceGone {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the security key at {} was unplugged or replaced",
            self.path
        )?;
        match &self.detail {
            Some(detail) => write!(formatter, " ({detail})"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for DeviceGone {}
