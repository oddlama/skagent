//! Telling security keys apart across replugs.
//!
//! FIDO has no portable device serial. What does change on every plug-in is
//! the device node: devtmpfs creates `/dev/hidrawN` anew, with a fresh inode
//! and change time, even if the number `N` is reused. So "same path, same
//! device number, same inode, same change time" means "still the same
//! plug-in of the same device". The agent reads them from the node
//! (`device.rs` there); here they are only compared.

/// One plug-in of one device.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceIdentity {
    path: String,
    device_number: u64,
    inode: u64,
    change_time: (i64, i64),
}

impl DeviceIdentity {
    /// The identity of the node at `path` with this device number, inode
    /// and change time (seconds and nanoseconds), as its metadata says.
    #[must_use]
    pub fn new(path: &str, device_number: u64, inode: u64, change_time: (i64, i64)) -> Self {
        Self {
            path: path.to_owned(),
            device_number,
            inode,
            change_time,
        }
    }

    /// The device path, e.g. `/dev/hidraw3`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}
