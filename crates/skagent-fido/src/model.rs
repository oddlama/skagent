//! What a YubiKey is called by its maker ("YubiKey 5C NFC"), from its
//! device info: the rules of yubikit's `get_name` (yubikey-manager 5.9),
//! for a key whose hardware platform isn't known otherwise. Over the FIDO
//! interface there is no USB product id to tell it, as there isn't over
//! NFC, where `ykman` guesses the same way.
//!
//! No I/O: the device info comes from [`crate::yubikey`].

/// Capabilities in the device info's `USB_SUPPORTED` field.
const OTP: u32 = 0x01;
const U2F: u32 = 0x02;
const OPENPGP: u32 = 0x08;
const PIV: u32 = 0x10;
const OATH: u32 = 0x20;
const HSMAUTH: u32 = 0x100;
const FIDO2: u32 = 0x200;

/// Form factors, the low four bits of the `FORM_FACTOR` field.
const USB_A_KEYCHAIN: u8 = 0x01;
const USB_A_NANO: u8 = 0x02;
const USB_C_KEYCHAIN: u8 = 0x03;
const USB_C_NANO: u8 = 0x04;
const USB_C_LIGHTNING: u8 = 0x05;
const USB_A_BIO: u8 = 0x06;
const USB_C_BIO: u8 = 0x07;

/// Flags in the high bits of the `FORM_FACTOR` field.
const FORM_FACTOR_FIPS: u8 = 0x80;
const FORM_FACTOR_SKY: u8 = 0x40;

/// A firmware version: major, minor, build.
pub type Version = (u8, u8, u8);

/// Firmware versions of preview keys, from (inclusive) to (exclusive).
const PREVIEWS: [(Version, Version); 3] = [
    ((5, 0, 0), (5, 1, 0)),
    ((5, 2, 0), (5, 2, 3)),
    ((5, 5, 0), (5, 5, 2)),
];

/// What a YubiKey's device info says about it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The serial number, if it reports a non-zero one.
    pub serial: Option<u32>,
    /// The firmware version: from the device info, else from the CTAPHID
    /// channel allocation.
    pub version: Option<Version>,
    /// The `FORM_FACTOR` byte as it came: the form factor and two flags.
    pub form_factor: u8,
    /// The capabilities it has over USB, if it says.
    pub usb_supported: Option<u32>,
    /// Whether it has NFC: it reports capabilities over NFC.
    pub nfc: bool,
    /// Whether its PIN has to meet complexity rules ("Enhanced PIN").
    pub pin_complexity: bool,
}

impl DeviceInfo {
    /// What its maker calls it, as `ykman info` does: "YubiKey 5C NFC",
    /// "Security Key NFC", "YubiKey C Bio - FIDO Edition". `None` without a
    /// version or the capabilities, which the name depends on.
    #[must_use]
    pub fn model(&self) -> Option<String> {
        let version = self.version?;
        let (major, minor, patch) = version;
        // A firmware that doesn't report them correctly.
        let usb = if version == (4, 2, 4) {
            0x3f
        } else {
            self.usb_supported?
        };
        let fido_only =
            usb & (OTP | OATH | PIV | OPENPGP | HSMAUTH) == 0 && usb & (U2F | FIDO2) != 0;
        if major == 3 {
            return Some("YubiKey NEO".to_owned());
        }
        if self.serial.is_none() && fido_only && version < (5, 2, 8) {
            // The Security Key series' own platform.
            let name = if self.nfc {
                "Security Key NFC"
            } else if usb & FIDO2 == 0 {
                "FIDO U2F Security Key"
            } else {
                "Security Key by Yubico"
            };
            return Some(name.to_owned());
        }
        let form_factor = self.form_factor & 0x0f;
        let fips = self.form_factor & FORM_FACTOR_FIPS != 0;
        if major < 4 {
            return Some(if major == 0 {
                format!("YubiKey ({major}.{minor}.{patch})")
            } else {
                "YubiKey".to_owned()
            });
        }
        if PREVIEWS
            .iter()
            .any(|(from, to)| *from <= version && version < *to)
        {
            return Some("YubiKey Preview".to_owned());
        }
        if major == 4 {
            let name = if fips {
                "YubiKey FIPS (4 Series)"
            } else if usb == OTP | U2F {
                "YubiKey Edge"
            } else {
                "YubiKey 4"
            };
            return Some(name.to_owned());
        }
        if version < (5, 1, 0) {
            return Some("YubiKey".to_owned());
        }
        Some(self.name_of_5(form_factor, fips, usb, fido_only))
    }

    /// The name of a YubiKey of the 5 series or later, built from its form
    /// factor, its transports and its editions.
    fn name_of_5(&self, form_factor: u8, fips: bool, usb: u32, fido_only: bool) -> String {
        let sky = self.form_factor & FORM_FACTOR_SKY != 0;
        let nano = matches!(form_factor, USB_A_NANO | USB_C_NANO);
        let bio = matches!(form_factor, USB_A_BIO | USB_C_BIO);
        let usb_c = matches!(form_factor, USB_C_KEYCHAIN | USB_C_NANO | USB_C_BIO);
        let mut parts: Vec<&str> = Vec::new();
        if sky {
            parts.push("Security Key");
        } else {
            parts.push("YubiKey");
            if !bio {
                parts.push("5");
            }
        }
        if usb_c {
            parts.push("C");
        } else if form_factor == USB_C_LIGHTNING {
            parts.push("Ci");
        }
        if nano {
            parts.push("Nano");
        } else if self.nfc {
            parts.push("NFC");
        } else if form_factor == USB_A_KEYCHAIN {
            parts.push("A");
        } else if bio {
            parts.push("Bio");
        }
        if fips {
            parts.push("FIPS");
        } else if bio {
            if fido_only {
                parts.push("- FIDO Edition");
            } else if usb & PIV != 0 {
                parts.push("- Multi-protocol Edition");
            }
        } else if sky && self.serial.is_some() {
            parts.push("- Enterprise Edition");
        } else if self.pin_complexity && !sky {
            parts.push("- Enhanced PIN");
        }
        parts.join(" ").replace("5 C", "5C").replace("5 A", "5A")
    }
}
