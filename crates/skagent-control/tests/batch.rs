//! Strict round trips of the batch limits.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]
use anyhow::{Context as _, Result, ensure};
use skagent_control::batch::{BatchReply, BatchRequest, MAX_COMMAND_BYTES};
#[test]
fn a_batch_is_asked_for_with_a_duration_and_the_command_to_show() -> Result<()> {
    let request = BatchRequest {
        seconds: 300,
        command: "agenix rekey".to_owned(),
        files: None,
        signatures: None,
    };
    let details = request.encode()?;
    ensure!(details.len() == 1 + 4 + 4 + 12);
    ensure!(BatchRequest::decode(&details)? == request);
    for length in 0..details.len() {
        ensure!(
            BatchRequest::decode(details.get(..length).context("cut")?).is_err(),
            "{length}"
        );
    }
    let mut longer = details.clone();
    longer.push(0);
    ensure!(BatchRequest::decode(&longer).is_err(), "trailing byte");

    let limit = BatchRequest {
        seconds: 0,
        command: "x".repeat(MAX_COMMAND_BYTES),
        files: None,
        signatures: None,
    };
    ensure!(BatchRequest::decode(&limit.encode()?)? == limit);
    let too_long = BatchRequest {
        seconds: 0,
        command: "x".repeat(MAX_COMMAND_BYTES + 1),
        files: None,
        signatures: None,
    };
    ensure!(too_long.encode().is_err());
    // What a client that doesn't check sends: too long, or not text.
    let mut raw = vec![1, 0, 0, 0, 0];
    raw.extend_from_slice(&u32::try_from(MAX_COMMAND_BYTES + 1)?.to_be_bytes());
    raw.extend(std::iter::repeat_n(b'x', MAX_COMMAND_BYTES + 1));
    ensure!(
        BatchRequest::decode(&raw).is_err(),
        "a long command was decoded"
    );
    ensure!(
        BatchRequest::decode(&[1, 0, 0, 0, 0, 0, 0, 0, 1, 0xff]).is_err(),
        "not UTF-8"
    );

    let reply = BatchReply {
        seconds: 600,
        files: None,
        signatures: None,
    };
    ensure!(reply.encode() == [1, 0, 0, 2, 0x58]);
    ensure!(BatchReply::decode(&reply.encode())? == reply);
    ensure!(
        BatchReply::decode(&[1, 0, 0, 2]).is_err() && BatchReply::decode(&[2, 0, 0, 2, 0]).is_err()
    );
    Ok(())
}

/// A number of files comes last, and only when given: an agent that
/// doesn't know it refuses the request for the bytes after its end instead
/// of opening a batch without the limit.
#[test]
fn a_batch_for_a_number_of_files_says_so_at_the_end() -> Result<()> {
    let without = BatchRequest {
        seconds: 300,
        command: "agenix rekey".to_owned(),
        files: None,
        signatures: None,
    };
    let with = BatchRequest {
        files: Some(30),
        ..without.clone()
    };
    let details = with.encode()?;
    ensure!(details.len() == without.encode()?.len() + 4);
    ensure!(details.ends_with(&[0, 0, 0, 30]));
    ensure!(BatchRequest::decode(&details)? == with);
    for length in without.encode()?.len() + 1..details.len() {
        ensure!(
            BatchRequest::decode(details.get(..length).context("cut")?).is_err(),
            "{length}"
        );
    }
    let mut longer = details.clone();
    longer.push(0);
    ensure!(BatchRequest::decode(&longer).is_err(), "trailing byte");
    let none = BatchRequest {
        files: Some(0),
        ..without.clone()
    };
    ensure!(none.encode().is_err(), "encoded a batch for no files");
    let mut zero = without.encode()?;
    zero.extend_from_slice(&[0, 0, 0, 0]);
    ensure!(
        BatchRequest::decode(&zero).is_err(),
        "decoded a batch for no files"
    );

    let reply = BatchReply {
        seconds: 600,
        files: Some(30),
        signatures: None,
    };
    ensure!(reply.encode() == [1, 0, 0, 2, 0x58, 0, 0, 0, 30]);
    ensure!(BatchReply::decode(&reply.encode())? == reply);
    ensure!(BatchReply::decode(&[1, 0, 0, 2, 0x58, 0, 0, 0, 0]).is_err());
    Ok(())
}

/// A number of signatures comes after a number of files, which is then
/// always there, zero for none: an agent that knows only files refuses the
/// request, for a batch for no files or for the bytes after its end.
#[test]
fn a_batch_for_a_number_of_signatures_says_so_after_the_files() -> Result<()> {
    let without = BatchRequest {
        seconds: 300,
        command: "ansible-playbook site.yml".to_owned(),
        files: None,
        signatures: None,
    };
    let signatures = BatchRequest {
        signatures: Some(50),
        ..without.clone()
    };
    let details = signatures.encode()?;
    ensure!(details.len() == without.encode()?.len() + 8);
    ensure!(details.ends_with(&[0, 0, 0, 0, 0, 0, 0, 50]));
    ensure!(BatchRequest::decode(&details)? == signatures);
    let both = BatchRequest {
        files: Some(3),
        ..signatures.clone()
    };
    ensure!(both.encode()?.ends_with(&[0, 0, 0, 3, 0, 0, 0, 50]));
    ensure!(BatchRequest::decode(&both.encode()?)? == both);
    for length in without.encode()?.len() + 1..details.len() {
        ensure!(
            BatchRequest::decode(details.get(..length).context("cut")?).is_err(),
            "{length}"
        );
    }
    let mut longer = details.clone();
    longer.push(0);
    ensure!(BatchRequest::decode(&longer).is_err(), "trailing byte");
    ensure!(
        BatchRequest {
            signatures: Some(0),
            ..without.clone()
        }
        .encode()
        .is_err(),
        "encoded a batch for no signatures"
    );
    let mut zero = without.encode()?;
    zero.extend_from_slice(&[0, 0, 0, 3, 0, 0, 0, 0]);
    ensure!(
        BatchRequest::decode(&zero).is_err(),
        "decoded a batch for no signatures"
    );

    let reply = BatchReply {
        seconds: 600,
        files: None,
        signatures: Some(50),
    };
    ensure!(reply.encode() == [1, 0, 0, 2, 0x58, 0, 0, 0, 0, 0, 0, 0, 50]);
    ensure!(BatchReply::decode(&reply.encode())? == reply);
    Ok(())
}
