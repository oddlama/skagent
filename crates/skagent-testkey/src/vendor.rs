//! Yubico's `READ_CONFIG` vendor command, which skagent uses to read a
//! YubiKey's serial. soft-fido2 doesn't know vendor commands, so the test key
//! answers it before soft-fido2 sees the frame.

/// `READ_CONFIG` (`0x42`) with the bit that marks the first frame.
pub const READ_CONFIG_FRAME: u8 = 0xc2;
/// CTAPHID `ERROR`, and its code for an unknown command.
const ERROR_FRAME: u8 = 0xbf;
const ERR_INVALID_CMD: u8 = 0x01;
/// Device info tag of the serial number.
const TAG_SERIAL: u8 = 0x02;

/// What a YubiKey 5C NFC with firmware 5.7.4 says besides its serial: its
/// capabilities over USB (OTP, U2F, `OpenPGP`, PIV, OATH, FIDO2), its form
/// factor (USB-C, keychain), its version, and the same over NFC.
const YUBIKEY_5C_NFC: [u8; 20] = [
    0x01, 2, 0x02, 0x3f, 0x04, 1, 0x03, 0x05, 3, 5, 7, 4, 0x0d, 2, 0x02, 0x3f, 0x0e, 2, 0x02, 0x3f,
];

/// The reply to `packet` if it is a `READ_CONFIG` request: a device info with
/// `serial` (and what a YubiKey 5C NFC says besides, if `like_5c_nfc`), or
/// without a serial an `ERR_INVALID_CMD`, like an authenticator that isn't
/// a YubiKey. `None` for every other packet.
#[must_use]
pub fn reply(packet: &[u8; 64], serial: Option<u32>, like_5c_nfc: bool) -> Option<[u8; 64]> {
    if packet.get(4) != Some(&READ_CONFIG_FRAME) {
        return None;
    }
    let mut message = packet.get(..4)?.to_vec();
    match serial {
        Some(serial) => {
            let mut entries = vec![TAG_SERIAL, 4];
            entries.extend_from_slice(&serial.to_be_bytes());
            if like_5c_nfc {
                entries.extend_from_slice(&YUBIKEY_5C_NFC);
            }
            let mut info = vec![u8::try_from(entries.len()).ok()?];
            info.extend_from_slice(&entries);
            message.push(READ_CONFIG_FRAME);
            message.extend_from_slice(&u16::try_from(info.len()).ok()?.to_be_bytes());
            message.extend_from_slice(&info);
        }
        None => message.extend_from_slice(&[ERROR_FRAME, 0, 1, ERR_INVALID_CMD]),
    }
    let mut frame = [0_u8; 64];
    frame.get_mut(..message.len())?.copy_from_slice(&message);
    Some(frame)
}
