//! Properties of the plugin protocol's messages, which come from the age
//! client: no input makes reading them panic, and what is written reads
//! back as it was.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use proptest::prelude::*;
use proptest::test_runner::Config;
use skagent_age_plugin::ipc::{Message, read, write};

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
    fn any_input_never_panics(input in prop::collection::vec(any::<u8>(), 0..8192)) {
        let mut reader = input.as_slice();
        while let Ok(Some(_message)) = read(&mut reader) {}
    }

    #[test]
    fn stanza_like_input_never_panics(input in "(-> [!-~]{1,20}( [!-~]{0,30}){0,3}\n([A-Za-z0-9+/]{0,66}\n){0,4}){0,4}") {
        let mut reader = input.as_bytes();
        while let Ok(Some(_message)) = read(&mut reader) {}
    }

    #[test]
    fn a_message_reads_back(
        tag in "[!-~]{1,30}",
        arguments in prop::collection::vec("[!-~]{1,40}", 0..4),
        body in prop::collection::vec(any::<u8>(), 0..400),
    ) {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let message = Message::with_body(&tag, &arguments, &body);
        let mut written = Vec::new();
        write(&mut written, &message).map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        let read_back = read(&mut written.as_slice()).map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        prop_assert_eq!(read_back, Some(message));
    }
}
