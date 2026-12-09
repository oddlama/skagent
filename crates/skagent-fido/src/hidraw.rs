//! Finding FIDO security keys among the hidraw devices, from sysfs alone.
//!
//! This is the device filter of libfido2 1.17 (`fido_hid_manifest` in
//! `src/hid_linux.c`) without its manifest, which also asks pcscd for
//! `pcsc://` readers: a socket-activated pcscd that exited when idle then
//! starts first, for entries skagent never uses. libfido2 also opens every
//! hidraw node, keyboards included, to read its report descriptor; sysfs
//! has the same descriptor in a file anybody may read.
//!
//! A device is listed if libfido2 would list it: its report descriptor's
//! last usage page is FIDO's, its HID bus is USB, and this user may read
//! and write its node.

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use rustix::fs::Access;

use crate::DeviceInfo;

/// Where the kernel lists hidraw devices.
pub const SYSFS_CLASS: &str = "/sys/class/hidraw";

/// Where their nodes are.
pub const DEV: &str = "/dev";

/// The FIDO Alliance's HID usage page (CTAPHID).
const FIDO_USAGE_PAGE: u32 = 0xf1d0;

/// The longest report descriptor the kernel keeps (`HID_MAX_DESCRIPTOR_SIZE`);
/// libfido2 refuses longer ones.
const MAX_DESCRIPTOR_BYTES: usize = 4096;

/// `BUS_USB` from `linux/input.h`.
const BUS_USB: u32 = 0x03;

/// Most devices listed, as libfido2 is asked for by skagent.
const MAX_DEVICES: usize = 16;

/// How far up the device tree a parent is looked for.
const MAX_DEPTH: usize = 32;

/// The FIDO devices among the hidraw devices of `sysfs_class` (normally
/// [`SYSFS_CLASS`]), whose nodes are in `dev` (normally [`DEV`]), in the
/// order of their sysfs paths, like udev lists them. A device that goes away
/// while it is looked at is left out.
///
/// # Errors
///
/// Returns an error if `sysfs_class` exists but can't be read.
pub fn list(sysfs_class: &Path, dev: &Path) -> Result<Vec<DeviceInfo>> {
    let entries = match fs::read_dir(sysfs_class) {
        Ok(entries) => entries,
        // No hidraw driver loaded: no devices.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("listing {}", sysfs_class.display()));
        }
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("listing {}", sysfs_class.display()))?;
        if let Some(device) = inspect(&entry.path(), dev) {
            found.push(device);
        }
    }
    found.sort_by(|(left, _), (right, _)| left.cmp(right));
    Ok(found
        .into_iter()
        .map(|(_, device)| device)
        .take(MAX_DEVICES)
        .collect())
}

/// The hidraw device `class_device` (an entry of the hidraw class) with its
/// sysfs path, if it is a FIDO device libfido2 would list.
fn inspect(class_device: &Path, dev: &Path) -> Option<(PathBuf, DeviceInfo)> {
    let syspath = fs::canonicalize(class_device).ok()?;
    let uevent = fs::read_to_string(syspath.join("uevent")).ok()?;
    let node_name = uevent_value(&uevent, "DEVNAME")
        .filter(|name| name.starts_with("hidraw") && !name.contains('/'))?;
    let node = dev.join(node_name);
    let hid = ancestor(&syspath, "hid", None)?;
    if !is_fido(&read_descriptor(&hid.join("report_descriptor"))?) {
        return None;
    }
    let (bus, hid_name) = parse_hid_uevent(&fs::read_to_string(hid.join("uevent")).ok()?)?;
    if bus != BUS_USB {
        return None;
    }
    rustix::fs::access(&node, Access::READ_OK | Access::WRITE_OK).ok()?;
    let usb = ancestor(&syspath, "usb", Some("usb_device"));
    let attribute = |name: &str| usb.as_ref().and_then(|usb| attribute(usb, name));
    let (manufacturer, product) = match (attribute("manufacturer"), attribute("product")) {
        (None, None) => (String::new(), hid_name),
        (manufacturer, product) => (
            manufacturer.unwrap_or_default(),
            product.unwrap_or_default(),
        ),
    };
    Some((
        syspath,
        DeviceInfo {
            path: node.to_string_lossy().into_owned(),
            manufacturer,
            product,
        },
    ))
}

/// Whether `descriptor` is a FIDO device's: its last usage page item is
/// FIDO's. Short items only, with values of at most two bytes, as libfido2
/// reads them (`fido_hid_get_usage`); anything else isn't a FIDO device.
#[must_use]
pub fn is_fido(descriptor: &[u8]) -> bool {
    descriptor.len() <= MAX_DESCRIPTOR_BYTES && usage_page(descriptor) == Some(FIDO_USAGE_PAGE)
}

/// The value of the last usage page item, 0 if there is none; `None` for a
/// descriptor libfido2 can't read.
fn usage_page(descriptor: &[u8]) -> Option<u32> {
    let mut page = 0;
    let mut rest = descriptor;
    while let Some((&prefix, after)) = rest.split_first() {
        let tag = prefix & 0xfc;
        // Long items.
        if tag & 0xf0 == 0xf0 {
            return None;
        }
        let size = match prefix & 0x03 {
            0 => 0,
            1 => 1,
            2 => 2,
            // Four bytes: libfido2 gives up.
            _ => return None,
        };
        let (value, after) = after.split_at_checked(size)?;
        // Global item "Usage Page", little-endian.
        if tag == 0x04 {
            page = match *value {
                [low, high] => u32::from(u16::from_le_bytes([low, high])),
                [low] => u32::from(low),
                _ => 0,
            };
        }
        rest = after;
    }
    Some(page)
}

/// What a security key's maker calls it, from its USB strings: the product
/// string (`Nitrokey 3`). `None` for Yubico's, whose product strings name
/// the interfaces (`YubiKey OTP+FIDO+CCID`) and whose model the device info
/// tells (`skagent_fido::model`), and for an empty one.
#[must_use]
pub fn make(manufacturer: &str, product: &str) -> Option<String> {
    let product = product.trim();
    (manufacturer.trim() != "Yubico" && !product.is_empty()).then(|| product.to_owned())
}

/// The bus and the name of a HID device, from its `uevent`
/// (`HID_ID=0003:00001050:00000407`, `HID_NAME=…`). `None` without both,
/// as libfido2 has it.
#[must_use]
pub fn parse_hid_uevent(uevent: &str) -> Option<(u32, String)> {
    let id = uevent_value(uevent, "HID_ID")?;
    let name = uevent_value(uevent, "HID_NAME")?;
    let mut fields = id.split(':');
    let bus = u32::from_str_radix(fields.next()?, 16).ok()?;
    for _vendor_and_product in 0..2 {
        u32::from_str_radix(fields.next()?, 16).ok()?;
    }
    Some((bus, name.to_owned()))
}

/// The first value of `key` in `uevent` (`KEY=value` lines).
fn uevent_value<'a>(uevent: &'a str, key: &str) -> Option<&'a str> {
    uevent.lines().find_map(|line| {
        line.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

/// The nearest parent of the device at `syspath` in `subsystem`, and of
/// `devtype` if given (udev's `get_parent_with_subsystem_devtype`).
fn ancestor(syspath: &Path, subsystem: &str, devtype: Option<&str>) -> Option<PathBuf> {
    syspath
        .ancestors()
        .skip(1)
        .take(MAX_DEPTH)
        .find(|parent| {
            let in_subsystem = fs::read_link(parent.join("subsystem"))
                .is_ok_and(|link| link.file_name().is_some_and(|name| name == subsystem));
            in_subsystem
                && devtype.is_none_or(|devtype| {
                    fs::read_to_string(parent.join("uevent"))
                        .is_ok_and(|uevent| uevent_value(&uevent, "DEVTYPE") == Some(devtype))
                })
        })
        .map(Path::to_path_buf)
}

/// A sysfs attribute of `device` without its trailing newline, as udev
/// reads it.
fn attribute(device: &Path, name: &str) -> Option<String> {
    let value = fs::read(device.join(name)).ok()?;
    Some(
        String::from_utf8_lossy(&value)
            .trim_end_matches(['\n', '\r'])
            .to_owned(),
    )
}

/// The report descriptor at `path`, one byte past the longest one the kernel
/// keeps at most, so a longer one is noticed.
fn read_descriptor(path: &Path) -> Option<Vec<u8>> {
    let mut descriptor = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(u64::try_from(MAX_DESCRIPTOR_BYTES).ok()?.saturating_add(1))
        .read_to_end(&mut descriptor)
        .ok()?;
    Some(descriptor)
}
