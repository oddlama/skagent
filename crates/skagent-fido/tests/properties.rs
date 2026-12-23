//! Properties of what reads a security key's own answers over hidraw (the
//! YubiKey device info): a device can answer anything, and no answer makes
//! reading it panic or wait past its deadline.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use anyhow::Result;
use proptest::prelude::*;
use proptest::test_runner::Config;
use skagent_fido::yubikey::{REPORT_LEN, Reports, device_info, info, serial_from_device_info};

/// See `crates/skagent/tests/properties.rs`.
fn config() -> Config {
    Config {
        failure_persistence: None,
        ..Config::default()
    }
}

/// A device that answers with these reports, whatever it is sent.
struct Answering(VecDeque<[u8; REPORT_LEN]>);

impl Reports for Answering {
    fn send(&mut self, _report: &[u8; REPORT_LEN]) -> Result<()> {
        Ok(())
    }

    fn receive(&mut self, _deadline: Instant) -> Result<Option<[u8; REPORT_LEN]>> {
        Ok(self.0.pop_front())
    }
}

/// A report that mostly starts like one of the channel's: its channel id
/// and a command byte the reader knows.
fn report() -> impl Strategy<Value = [u8; REPORT_LEN]> {
    (
        prop::sample::select(vec![[0xff_u8; 4], [0x01, 0x02, 0x03, 0x04], [0, 0, 0, 0]]),
        prop::sample::select(vec![0x86_u8, 0xc2, 0xbf, 0x00, 0x80, 0x3b]),
        prop::collection::vec(any::<u8>(), REPORT_LEN - 5..=REPORT_LEN - 5),
    )
        .prop_map(|(cid, command, rest)| {
            let mut report = [0_u8; REPORT_LEN];
            let bytes = cid.iter().copied().chain([command]).chain(rest);
            for (slot, byte) in report.iter_mut().zip(bytes) {
                *slot = byte;
            }
            report
        })
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn enrollment_names_round_trip_without_normalization(value in prop_oneof![any::<String>(), "ssh:[a-zA-Z0-9._-]{0,80}"]) {
        if let Ok(name) = value.parse::<skagent_fido::ResidentApplication>() {
            prop_assert_eq!(name.as_str(), value.as_str());
            prop_assert!(value.starts_with("ssh:") && value.len() <= 64 && value.is_ascii());
        }
    }

    #[test]
    fn device_info_never_panics(data in prop::collection::vec(any::<u8>(), 0..300)) {
        let _info = device_info(&data);
        let _serial = serial_from_device_info(&data);
    }

    #[test]
    fn any_answers_never_panic_or_hang(
        reports in prop::collection::vec(report(), 0..24),
        nonce in prop::array::uniform8(any::<u8>()),
    ) {
        let started = Instant::now();
        let _info = info(&mut Answering(reports.into()), nonce, Duration::from_millis(200));
        prop_assert!(started.elapsed() < Duration::from_secs(5));
    }
}
