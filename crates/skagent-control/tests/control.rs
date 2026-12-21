//! Control framing and instance isolation.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Context as _, Result, ensure};
use proptest::prelude::*;
use skagent_control::{Instance, MAX_REQUEST, Operation, Outcome, length};

#[test]
fn one_name_selects_both_sockets_and_state() -> Result<()> {
    let first = Instance::default();
    let other: Instance = "test-1".parse()?;
    let root = Some(std::ffi::OsStr::new("/tmp"));
    ensure!(first.sockets(root)?.ssh != other.sockets(root)?.ssh);
    ensure!(first.sockets(root)?.control != other.sockets(root)?.control);
    ensure!(first.state(root, None)? != other.state(root, None)?);
    ensure!(
        first
            .state(None, root)?
            .ends_with(".local/state/skagent/default")
    );
    for invalid in ["", "..", "foo/bar", "--help", "a b", &"a".repeat(33)] {
        ensure!(invalid.parse::<Instance>().is_err());
    }
    Ok(())
}

#[test]
fn frames_are_typed_and_bounded() -> Result<()> {
    for op in Operation::ALL {
        let frame = op.frame(None, b"payload")?;
        let (header, body) = frame.split_first_chunk::<4>().context("length")?;
        ensure!(length(*header, MAX_REQUEST)? == body.len());
        ensure!(Operation::decode(body)? == (op, b"payload".as_slice()));
        let reply = op.frame(Some(Outcome::Answer), b"ok")?;
        let body = reply.get(4..).context("reply")?;
        for expected in Operation::ALL {
            ensure!(expected.reply(body).is_ok() == (op == expected));
        }
        ensure!(op.frame(None, &vec![0; MAX_REQUEST]).is_err());
    }
    ensure!(Operation::decode(b"SK\x02\x01").is_err());
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn control_decoders(bytes in prop::collection::vec(any::<u8>(),0..1024)) {
        let _request = Operation::decode(&bytes);
        let _reply = Operation::Load.reply(&bytes);
        let _batch = skagent_control::batch::BatchRequest::decode(&bytes);
        let _opened = skagent_control::batch::BatchReply::decode(&bytes);
    }
}
