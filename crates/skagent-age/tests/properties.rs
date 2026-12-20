//! Properties of what reads age's strings and stanzas, which come from files
//! and other programs, and of the messages between the plugin and the agent.
//! No input makes them panic, and what is written reads back as it was.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use proptest::prelude::*;
use proptest::test_runner::Config;
use skagent_age::wire::{
    BatchReply, BatchRequest, ListReply, NewReply, UnwrapReply, UnwrapRequest,
    check_simple_request, decode_new_request,
};
use skagent_age::{Identity, Recipient, STANZA_BYTES, Seed, Stanza};

/// See `crates/skagent/tests/properties.rs`.
fn config() -> Config {
    Config {
        failure_persistence: None,
        ..Config::default()
    }
}

fn bytes(most: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..most)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn requests_and_replies_never_panic(details in bytes(4096)) {
        let _simple = check_simple_request(&details);
        let _new = decode_new_request(&details);
        let _batch = BatchRequest::decode(&details);
        let _batch_reply = BatchReply::decode(&details);
        let _unwrap = UnwrapRequest::decode(&details);
        let _unwrap_reply = UnwrapReply::decode(&details);
        let _new_reply = NewReply::decode(&details);
        let _list = ListReply::decode(&details);
    }

    /// A request to unwrap has stanzas of a file: every byte of it may come
    /// from someone else.
    #[test]
    fn stanzas_never_panic(data in bytes(STANZA_BYTES * 2), arguments in prop::collection::vec("[ -~]{0,1600}", 0..4)) {
        let _whole = Stanza::from_bytes(&data);
        let _from_header = Stanza::from_header(&arguments, &data);
    }

    #[test]
    fn a_stanza_reads_back(data in prop::collection::vec(any::<u8>(), STANZA_BYTES..=STANZA_BYTES)) {
        if let Ok(stanza) = Stanza::from_bytes(&data) {
            prop_assert_eq!(stanza.to_bytes(), data);
        }
    }

    #[test]
    fn strings_never_panic(text in ".{0,3000}", lower in "(age1pq1|age-plugin-skagent-1|AGE-PLUGIN-SKAGENT-1)[a-z0-9]{0,2100}") {
        let _recipient = text.parse::<Recipient>();
        let _identity = text.parse::<Identity>();
        let _recipient = lower.parse::<Recipient>();
        let _identity = lower.to_uppercase().parse::<Identity>();
    }

    #[test]
    fn identity_data_never_panics(data in bytes(4096)) {
        if let Ok(identity) = Identity::from_data(&data) {
            // Whatever reads as an identity is written the same.
            prop_assert_eq!(identity.to_data().ok(), Some(data));
        }
    }

    /// A recipient as `age -r` takes it, for any key.
    #[test]
    fn a_recipient_reads_back(seed in prop::array::uniform32(any::<u8>())) {
        let recipient = Seed::from_bytes(&seed)
            .and_then(|seed| seed.recipient())
            .map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        let text = recipient.to_string();
        prop_assert_eq!(text.parse::<Recipient>().ok(), Some(recipient));
    }
}
