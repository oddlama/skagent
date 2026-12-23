//! Public inventory tools: neither is an alternate route to secret material.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt as _;

use anyhow::{Result, ensure};
use skagent::derived::descriptor::{DerivationId, Descriptor, Policy};
use skagent::derived::store::DerivedKey;
use skagent::devices::{self, Observation, Report};
use skagent::listing::{self, Capacity, Listing};
use skagent_core::seed::{DerivedSeed, KeyType};
use skagent_fido::{Capabilities, SshCredential};
use skagent_secret::SecretBuffer;

#[test]
fn capabilities_are_reports_not_terminal_instructions() -> Result<()> {
    let info = Capabilities {
        firmware: None,
        versions: vec!["FIDO_2_1".into()],
        algorithms: vec![-8],
        extensions: vec!["hmac-secret\n\x1b[31m".into()],
        pin_protocols: vec![2, 1],
        pin_set: true,
        credential_management: true,
        resident_keys: None,
    };
    let reports = [Report {
        path: "/dev/hidraw1".into(),
        product: Some("token\u{202e}".into()),
        observation: Observation::Reported(info),
    }];
    let mut json = Vec::new();
    devices::write(&mut json, &reports, true)?;
    let parsed = devices::decode(&json)?;
    let mut text = Vec::new();
    devices::write(&mut text, &parsed, false)?;
    let text = String::from_utf8(text)?;
    ensure!(!text.contains(['\x1b', '\u{202e}']) && text.contains("Firmware: unknown"));
    ensure!(
        devices::decode(br#"[{"path":"x","observation":{"state":"busy"},"pin":"x"}]"#).is_err()
    );
    Ok(())
}

fn entry(byte: u8) -> Result<listing::DerivedKey> {
    let kind = KeyType::MlDsa87P384;
    let seed = DerivedSeed::from_device_output(kind, &SecretBuffer::from_slice(&[byte; 32])?)?;
    let descriptor = Descriptor::portable(kind, Policy::Touch, DerivationId::from([byte; 16]));
    let key = DerivedKey::new(
        SshCredential::new(vec![byte; 32])?,
        [8; 32],
        descriptor,
        seed.public_key()?,
        None,
    )?;
    Ok(listing::DerivedKey {
        line: key.line()?,
        fingerprint: key.fingerprint(),
        descriptor: descriptor.to_string(),
        policy: "touch".into(),
        label: "private label".into(),
        pin_kept_until: Some(42),
        ..listing::DerivedKey::default()
    })
}

#[test]
fn recovery_is_complete_private_and_never_replaces_a_file() -> Result<()> {
    use skagent::derived::export::save;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("backup");
    let mut list = Listing::default();
    ensure!(save(&list, &path).is_err() && !path.exists());
    let mut active = entry(1)?;
    let line = active.line.clone();
    list.capacity = Capacity::new(1, 1);
    list.removed.push(entry(2)?);
    ensure!(save(&list, &path).is_err() && !path.exists());
    active.unchecked = true;
    list.unbound.derived_keys.push(active);
    for health in [
        skagent::state_files::Health::Uncertain,
        skagent::state_files::Health::Unreadable,
        skagent::state_files::Health::ReadOnly,
    ] {
        list.stores.ssh = health;
        ensure!(save(&list, &path).is_err() && !path.exists());
    }
    list.stores.ssh = skagent::state_files::Health::Ready;
    ensure!(save(&list, &path)? == 2);
    ensure!(path.metadata()?.permissions().mode() & 0o777 == 0o600);
    let saved = std::fs::read_to_string(&path)?;
    ensure!(
        saved.contains(&line)
            && saved.contains("\"removed\": true")
            && saved.contains("\"verified\": false")
    );
    ensure!(!saved.contains("private label") && !saved.contains("pin_kept_until"));
    list.removed.clear();
    list.capacity = Capacity::new(1, 0);
    ensure!(save(&list, &path).is_err());
    ensure!(std::fs::read_to_string(&path)? == saved);
    Ok(())
}
