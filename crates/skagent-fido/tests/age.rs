//! Age credential ids: validation and redaction. Everything else about them
//! needs a security key and is covered by the VM tests.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Result, ensure};
use skagent_fido::{AGE_RP_ID, AgeCredential, Statement, check_derivation_flags};

#[test]
fn ids_are_bounded_and_hidden_in_debug() -> Result<()> {
    let credential = AgeCredential::new(b"sensitive-handle".to_vec())?;
    ensure!(credential.id() == b"sensitive-handle");
    let shown = format!("{credential:?}");
    ensure!(!shown.contains("sensitive"), "{shown}");
    ensure!(!shown.contains("115"), "the id's bytes in {shown}");

    ensure!(AgeCredential::new(vec![1; 1024]).is_ok());
    for length in [0, 1025] {
        ensure!(
            AgeCredential::new(vec![1; length]).is_err(),
            "{length} bytes accepted"
        );
    }
    Ok(())
}

#[test]
fn the_relying_party_is_neither_ssh_nor_a_web_origin() {
    // OpenSSH's tools and the SSH side of a load look at `ssh:` only, and a
    // relying party id with a colon can't be a web origin's.
    assert!(!AGE_RP_ID.starts_with("ssh:"));
    assert!(AGE_RP_ID.contains(':'));
}

/// A derivation's answer is used only with both flags: the verified PIN
/// (a key without it may answer with another secret) and a touch. Real
/// keys and the virtual one set them as they please; this is the rule.
#[test]
fn a_derivation_needs_the_touch_and_the_verified_pin() -> Result<()> {
    let both = Statement::USER_PRESENT | Statement::USER_VERIFIED;
    ensure!(check_derivation_flags(both).is_ok());
    // With flags the rule doesn't know about.
    ensure!(check_derivation_flags(both | 0x40 | 0x80).is_ok());
    for (flags, case) in [
        (Statement::USER_VERIFIED, "the verified PIN without a touch"),
        (Statement::USER_PRESENT, "a touch without the verified PIN"),
        (0, "neither"),
        (0x40 | 0x80, "other flags only"),
    ] {
        ensure!(check_derivation_flags(flags).is_err(), "took {case}");
    }
    Ok(())
}
