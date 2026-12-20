//! Enrollment needs an unambiguous reading from UEFI, not just a nonzero PCR.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use skagent_tpm::{NoSecureBoot, SecureBoot};

#[test]
fn only_an_explicit_one_enables_enrollment() {
    let enabled = SecureBoot::from_variable(Some(&[6, 0, 0, 0, 1]));
    assert_eq!(enabled, SecureBoot::Enabled);
    assert_eq!(enabled.require_enabled(), Ok(()));
    let disabled = SecureBoot::from_variable(Some(&[6, 0, 0, 0, 0]));
    assert_eq!(disabled, SecureBoot::Disabled);
    assert_eq!(disabled.require_enabled(), Err(NoSecureBoot::Off));
    for unreadable in [
        None,
        Some(&[][..]),
        Some(&[6, 0, 0, 0]),
        Some(&[6, 0, 0, 0, 2]),
        Some(&[6, 0, 0, 0, 1, 0]),
    ] {
        let unknown = SecureBoot::from_variable(unreadable);
        assert_eq!(unknown, SecureBoot::Unknown);
        assert_eq!(unknown.require_enabled(), Err(NoSecureBoot::Unknown));
    }
}
