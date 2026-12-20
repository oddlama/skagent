//! Properties of the protocol between the agent and its popup: no line
//! makes either side's reading panic, and a PIN reads back as typed.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use proptest::prelude::*;
use proptest::test_runner::Config;
use skagent_popup::{Intent, MAX_PIN_BYTES, decode_message, parse_intent, pin_line};

/// See `crates/skagent/tests/properties.rs`.
fn config() -> Config {
    Config {
        failure_persistence: None,
        ..Config::default()
    }
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn any_line_never_panics(line in ".{0,2000}", bytes in prop::collection::vec(any::<u8>(), 0..1100)) {
        let _message = decode_message(&line);
        let _intent = parse_intent(line.as_bytes());
        let _intent = parse_intent(&bytes);
    }

    #[test]
    fn intent_like_lines_never_panic(line in "(READY|SHOWN|PIN|CANCEL|LEAVE|NOROOM|RETRY) ?[0-9]{0,22} ?[ -~%]{0,300}\n?") {
        let _intent = parse_intent(line.as_bytes());
    }

    #[test]
    fn a_pin_reads_back(seq in any::<u64>(), pin in prop::collection::vec(any::<u8>(), 1..=MAX_PIN_BYTES)) {
        let line = pin_line(seq, &pin).map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        // Read as the agent reads lines: without their newline.
        let without_newline = line.expose().strip_suffix(b"\n").unwrap_or_default();
        let intent = parse_intent(without_newline).map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        let Intent::Pin { seq: read_seq, pin: read_pin } = intent else {
            return Err(TestCaseError::fail("not a PIN"));
        };
        prop_assert_eq!(read_seq, seq);
        prop_assert_eq!(read_pin.expose(), pin.as_slice());
    }
}
