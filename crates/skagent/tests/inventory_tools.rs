#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Result, ensure};
use skagent::devices::{self, Observation, Report};
use skagent_fido::Capabilities;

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
