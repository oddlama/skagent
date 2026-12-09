//! Finding FIDO devices in sysfs, as libfido2 1.17 would list them.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use skagent_fido::DeviceInfo;
use skagent_fido::hidraw::{is_fido, list, parse_hid_uevent};

/// A YubiKey 5's FIDO interface: usage page 0xF1D0, usage CTAPHID, 64-byte
/// input and output reports.
const FIDO: &[u8] = &[
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
    0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
    0x02, 0xc0,
];

/// A boot keyboard, like a YubiKey's OTP interface.
const KEYBOARD: &[u8] = &[
    0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x95, 0x01, 0x75, 0x08, 0x81, 0x01, 0x95, 0x05, 0x75, 0x01,
    0x05, 0x08, 0x19, 0x01, 0x29, 0x05, 0x91, 0x02, 0x95, 0x01, 0x75, 0x03, 0x91, 0x01, 0x95, 0x06,
    0x75, 0x08, 0x15, 0x00, 0x25, 0xff, 0x05, 0x07, 0x19, 0x00, 0x29, 0xff, 0x81, 0x00, 0xc0,
];

const YUBIKEY_ID: &str = "HID_ID=0003:00001050:00000407\nHID_NAME=Yubico YubiKey OTP+FIDO+CCID\n";

#[test]
fn fido_descriptors_are_told_apart() {
    assert!(is_fido(FIDO));
    assert!(!is_fido(KEYBOARD));
    assert!(!is_fido(&[]));
    // The last usage page counts, as for libfido2.
    assert!(is_fido(&[KEYBOARD, FIDO].concat()));
    assert!(!is_fido(&[FIDO, KEYBOARD].concat()));
    // One byte: usage page 0xd0 isn't FIDO's.
    assert!(!is_fido(&[0x05, 0xd0]));
}

#[test]
fn descriptors_libfido2_cant_read_are_not_fido() {
    // A four-byte value, even FIDO's usage page.
    assert!(!is_fido(&[0x07, 0xd0, 0xf1, 0x00, 0x00]));
    // A long item.
    assert!(!is_fido(&[FIDO, &[0xfe, 0x00, 0x00]].concat()));
    // Cut off in the middle of an item.
    assert!(!is_fido(&[0x06, 0xd0]));
    // Longer than the kernel keeps.
    let padded = [FIDO, &[0xc0_u8; 4096]].concat();
    assert!(!is_fido(&padded));
}

#[test]
fn hid_uevents_are_read_like_libfido2() -> Result<()> {
    let (bus, name) = parse_hid_uevent(YUBIKEY_ID).context("a YubiKey's uevent")?;
    ensure!(bus == 3, "bus {bus}");
    ensure!(name == "Yubico YubiKey OTP+FIDO+CCID", "name {name}");
    ensure!(parse_hid_uevent("HID_NAME=x\n").is_none(), "no HID_ID");
    ensure!(
        parse_hid_uevent("HID_ID=0003:00001050:00000407\n").is_none(),
        "no HID_NAME"
    );
    ensure!(
        parse_hid_uevent("HID_ID=0003:1050\nHID_NAME=x\n").is_none(),
        "two fields"
    );
    ensure!(
        parse_hid_uevent("HID_ID=000g:00001050:00000407\nHID_NAME=x\n").is_none(),
        "not hex"
    );
    Ok(())
}

/// A fake `/sys` and `/dev`.
struct Tree {
    root: tempfile::TempDir,
}

impl Tree {
    fn new() -> Result<Self> {
        let root = tempfile::tempdir().context("creating a temporary directory")?;
        for directory in ["sys/class/hidraw", "sys/bus/usb", "sys/bus/hid", "dev"] {
            fs::create_dir_all(root.path().join(directory))
                .with_context(|| format!("creating {directory}"))?;
        }
        Ok(Self { root })
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    fn class(&self) -> PathBuf {
        self.path("sys/class/hidraw")
    }

    fn dev(&self) -> PathBuf {
        self.path("dev")
    }

    /// A device directory at `relative` in `subsystem`, with `uevent`.
    fn device(&self, relative: &str, subsystem: &str, uevent: &str) -> Result<PathBuf> {
        let directory = self.path(relative);
        fs::create_dir_all(&directory)
            .with_context(|| format!("creating {}", directory.display()))?;
        symlink(
            self.path(&format!("sys/bus/{subsystem}")),
            directory.join("subsystem"),
        )
        .context("linking the subsystem")?;
        write(&directory.join("uevent"), uevent.as_bytes())?;
        Ok(directory)
    }

    /// A YubiKey's USB device at `usb` (relative to `sys/devices`).
    fn usb_device(&self, usb: &str) -> Result<PathBuf> {
        let device = self.device(
            &format!("sys/devices/{usb}"),
            "usb",
            "DEVTYPE=usb_device\nPRODUCT=1050/407/571\n",
        )?;
        write(&device.join("manufacturer"), b"Yubico\n")?;
        write(&device.join("product"), b"YubiKey OTP+FIDO+CCID\n")?;
        Ok(device)
    }

    /// A HID device below `parent` with its hidraw device `node`, which is
    /// linked into the class and has a node in `dev` with `mode`.
    fn hidraw(
        &self,
        parent: &Path,
        hid: &str,
        hid_uevent: &str,
        descriptor: &[u8],
        node: &str,
        mode: u32,
    ) -> Result<()> {
        let hid = parent.join(hid);
        fs::create_dir_all(&hid).context("creating the HID device")?;
        symlink(self.path("sys/bus/hid"), hid.join("subsystem")).context("linking hid")?;
        write(&hid.join("uevent"), hid_uevent.as_bytes())?;
        write(&hid.join("report_descriptor"), descriptor)?;
        let raw = hid.join("hidraw").join(node);
        fs::create_dir_all(&raw).context("creating the hidraw device")?;
        write(
            &raw.join("uevent"),
            format!("MAJOR=241\nMINOR=0\nDEVNAME={node}\n").as_bytes(),
        )?;
        symlink(&hid, raw.join("device")).context("linking the hidraw device's parent")?;
        symlink(&raw, self.class().join(node)).context("linking into the class")?;
        let file = self.dev().join(node);
        write(&file, b"")?;
        fs::set_permissions(&file, fs::Permissions::from_mode(mode))
            .context("setting the node's mode")?;
        Ok(())
    }

    fn list(&self) -> Result<Vec<DeviceInfo>> {
        list(&self.class(), &self.dev())
    }
}

fn write(path: &Path, content: &[u8]) -> Result<()> {
    fs::write(path, content).with_context(|| format!("writing {}", path.display()))
}

fn node(tree: &Tree, name: &str) -> String {
    tree.dev().join(name).to_string_lossy().into_owned()
}

#[test]
fn a_yubikey_is_listed_by_its_fido_interface() -> Result<()> {
    let tree = Tree::new()?;
    let usb = tree.usb_device("pci0000:00/0000:00:14.0/usb3/3-1")?;
    let otp = tree.device(
        "sys/devices/pci0000:00/0000:00:14.0/usb3/3-1/3-1:1.0",
        "usb",
        "DEVTYPE=usb_interface\n",
    )?;
    let fido = tree.device(
        "sys/devices/pci0000:00/0000:00:14.0/usb3/3-1/3-1:1.1",
        "usb",
        "DEVTYPE=usb_interface\n",
    )?;
    ensure!(usb.is_dir(), "the USB device");
    tree.hidraw(
        &otp,
        "0003:1050:0407.0001",
        YUBIKEY_ID,
        KEYBOARD,
        "hidraw0",
        0o600,
    )?;
    tree.hidraw(
        &fido,
        "0003:1050:0407.0002",
        YUBIKEY_ID,
        FIDO,
        "hidraw1",
        0o600,
    )?;
    let listed = tree.list()?;
    ensure!(
        listed
            == [DeviceInfo {
                path: node(&tree, "hidraw1"),
                manufacturer: "Yubico".to_owned(),
                product: "YubiKey OTP+FIDO+CCID".to_owned(),
            }],
        "listed {listed:?}"
    );
    Ok(())
}

#[test]
fn a_device_without_usb_strings_has_its_hid_name() -> Result<()> {
    let tree = Tree::new()?;
    // uhid, like the virtual key of the VM tests.
    let uhid = tree.device("sys/devices/virtual/misc/uhid", "misc", "")?;
    tree.hidraw(
        &uhid,
        "0003:1050:0407.0003",
        "HID_ID=0003:00001050:00000407\nHID_NAME=skagent test key\n",
        FIDO,
        "hidraw2",
        0o600,
    )?;
    let listed = tree.list()?;
    ensure!(
        listed
            == [DeviceInfo {
                path: node(&tree, "hidraw2"),
                manufacturer: String::new(),
                product: "skagent test key".to_owned(),
            }],
        "listed {listed:?}"
    );
    Ok(())
}

#[test]
fn only_usb_devices_are_listed() -> Result<()> {
    let tree = Tree::new()?;
    let bluetooth = tree.device("sys/devices/virtual/bluetooth/hci0", "bluetooth", "")?;
    tree.hidraw(
        &bluetooth,
        "0005:1050:0407.0004",
        "HID_ID=0005:00001050:00000407\nHID_NAME=a key over Bluetooth\n",
        FIDO,
        "hidraw3",
        0o600,
    )?;
    let listed = tree.list()?;
    ensure!(listed.is_empty(), "listed {listed:?}");
    Ok(())
}

#[test]
fn a_node_this_user_cant_open_isnt_listed() -> Result<()> {
    // Root may open anything; the check is the kernel's.
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let tree = Tree::new()?;
    let uhid = tree.device("sys/devices/virtual/misc/uhid", "misc", "")?;
    tree.hidraw(
        &uhid,
        "0003:1050:0407.0005",
        YUBIKEY_ID,
        FIDO,
        "hidraw4",
        0o400,
    )?;
    let listed = tree.list()?;
    ensure!(listed.is_empty(), "listed {listed:?}");
    Ok(())
}

#[test]
fn devices_are_listed_in_the_order_of_their_sysfs_paths() -> Result<()> {
    let tree = Tree::new()?;
    let second = tree.usb_device("pci0000:00/0000:00:14.0/usb3/3-2")?;
    let first = tree.usb_device("pci0000:00/0000:00:14.0/usb3/3-1")?;
    // Numbered against the order of their places.
    tree.hidraw(
        &second,
        "0003:1050:0407.0006",
        YUBIKEY_ID,
        FIDO,
        "hidraw5",
        0o600,
    )?;
    tree.hidraw(
        &first,
        "0003:1050:0407.0007",
        YUBIKEY_ID,
        FIDO,
        "hidraw6",
        0o600,
    )?;
    let paths: Vec<String> = tree.list()?.into_iter().map(|device| device.path).collect();
    ensure!(
        paths == [node(&tree, "hidraw6"), node(&tree, "hidraw5")],
        "listed {paths:?}"
    );
    Ok(())
}

#[test]
fn no_hidraw_class_is_no_devices() -> Result<()> {
    let tree = Tree::new()?;
    let listed = list(&tree.path("sys/class/nothing"), &tree.dev())?;
    ensure!(listed.is_empty(), "listed {listed:?}");
    Ok(())
}

#[test]
fn a_security_key_is_called_what_its_product_string_says_unless_it_is_yubicos() {
    use skagent_fido::hidraw::make;
    assert_eq!(
        make("Nitrokey", "Nitrokey 3").as_deref(),
        Some("Nitrokey 3")
    );
    assert_eq!(make("", " Token2 FIDO2 ").as_deref(), Some("Token2 FIDO2"));
    // Yubico's name the interfaces; the device info names the model.
    assert_eq!(make("Yubico", "YubiKey OTP+FIDO+CCID"), None);
    assert_eq!(make("Nitrokey", " "), None);
}
