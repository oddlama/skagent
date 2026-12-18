//! The message size limit on agent connections.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use skagent::frames::{BoundedStream, MAX_MESSAGE_LEN};
use support::RunningAgent;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

fn message(payload: &[u8]) -> Result<Vec<u8>> {
    let mut bytes = u32::try_from(payload.len())?.to_be_bytes().to_vec();
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

/// Writes `bytes` one small piece at a time and reads them back through a
/// [`BoundedStream`], so length prefixes are split across reads.
async fn through_bounded(bytes: &[u8]) -> Result<std::io::Result<Vec<u8>>> {
    let (reader, mut writer) = UnixStream::pair().context("creating a socket pair")?;
    let owned = bytes.to_vec();
    let writing = tokio::spawn(async move {
        for piece in owned.chunks(3) {
            if writer.write_all(piece).await.is_err() {
                return;
            }
            tokio::task::yield_now().await;
        }
    });
    let mut bounded = BoundedStream::new(reader);
    let mut received = Vec::new();
    let outcome = loop {
        let mut chunk = [0_u8; 5];
        match bounded.read(&mut chunk).await {
            Ok(0) => break Ok(received),
            Ok(count) => received.extend_from_slice(chunk.get(..count).unwrap_or_default()),
            Err(error) => break Err(error),
        }
    };
    writing.await.context("writer task")?;
    Ok(outcome)
}

#[tokio::test]
async fn messages_up_to_the_limit_pass_unchanged() -> Result<()> {
    let mut stream = message(b"\x0b")?;
    stream.extend(message(b"")?);
    stream.extend(message(&[7; 300])?);
    // A prefix announcing exactly the limit is fine (the payload may follow).
    stream.extend(MAX_MESSAGE_LEN.to_be_bytes());
    stream.extend([1, 2, 3]);
    let received = through_bounded(&stream).await??;
    ensure!(received == stream, "the bytes changed on their way through");
    Ok(())
}

#[tokio::test]
async fn a_longer_message_fails_the_read() -> Result<()> {
    let mut stream = message(b"\x0b")?;
    let too_long = MAX_MESSAGE_LEN.checked_add(1).context("limit overflow")?;
    stream.extend(too_long.to_be_bytes());
    stream.extend([0; 16]);
    let error = through_bounded(&stream)
        .await?
        .err()
        .context("a message above the limit was read")?;
    ensure!(error.kind() == std::io::ErrorKind::InvalidData);
    Ok(())
}

#[tokio::test]
async fn the_agent_hangs_up_on_an_oversized_message() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let agent = RunningAgent::start(&dir.path().join("agent.sock")).await?;
    let mut raw = UnixStream::connect(dir.path().join("agent.sock")).await?;

    // u32::MAX bytes announced; without a limit the agent would keep
    // buffering and wait for the rest.
    raw.write_all(&u32::MAX.to_be_bytes()).await?;
    raw.write_all(&[0; 1024]).await?;
    let mut reply = [0_u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), raw.read(&mut reply))
        .await
        .context("the agent kept the connection open")?;
    ensure!(
        matches!(read, Ok(0) | Err(_)),
        "the agent answered instead of hanging up"
    );

    // Other connections are unaffected.
    let mut client = agent.client().await?;
    ssh_agent_lib::agent::Session::request_identities(&mut client)
        .await
        .context("listing keys on a new connection")?;
    agent.stop().await
}

/// One message's body from `raw`, within five seconds.
async fn read_message(raw: &mut UnixStream) -> Result<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut length = [0; 4];
        raw.read_exact(&mut length).await?;
        let mut body = vec![0; usize::try_from(u32::from_be_bytes(length))?];
        raw.read_exact(&mut body).await?;
        anyhow::Ok(body)
    })
    .await
    .context("no answer")?
}

/// A message of a type the protocol doesn't know is answered with
/// `FAILURE`, and the connection goes on: `ssh-add -D` still sends SSH1's
/// `REMOVE_ALL_RSA_IDENTITIES` (9).
#[tokio::test]
async fn a_message_of_an_unknown_type_is_answered_with_failure() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let agent = RunningAgent::start(&dir.path().join("agent.sock")).await?;
    let mut raw = UnixStream::connect(dir.path().join("agent.sock")).await?;
    for unknown in [9_u8, 200] {
        raw.write_all(&message(&[unknown])?).await?;
        let body = read_message(&mut raw).await?;
        ensure!(body == [5], "{unknown}: {body:?}");
    }
    // REQUEST_IDENTITIES on the same connection: an empty list.
    raw.write_all(&message(&[11])?).await?;
    let body = read_message(&mut raw).await?;
    ensure!(body == [12, 0, 0, 0, 0], "{body:?}");
    agent.stop().await
}

/// An identity of an `ssh-ed25519` key of seed `byte` with a comment of
/// `comment` bytes.
fn identity(byte: u8, comment: usize) -> ssh_agent_lib::proto::Identity {
    let key = ssh_agent_lib::ssh_key::private::Ed25519Keypair::from_seed(&[byte; 32]).public;
    ssh_agent_lib::proto::Identity {
        credential: ssh_agent_lib::proto::PublicCredential::Key(
            ssh_agent_lib::ssh_key::public::KeyData::Ed25519(key),
        ),
        comment: "x".repeat(comment),
    }
}

/// What a listing of `identities` takes: the message type, their number,
/// each of them.
fn listing_len(identities: &[ssh_agent_lib::proto::Identity]) -> Result<usize> {
    use ssh_agent_lib::ssh_encoding::Encode as _;
    identities.iter().try_fold(5_usize, |used, identity| {
        Ok(used.saturating_add(identity.encoded_len()?))
    })
}

/// A listing keeps to what ssh reads, 256 KiB and 2048 identities: over
/// either it lists no key at all. The first ones are kept, in order.
#[test]
fn a_listing_keeps_to_what_ssh_reads() -> Result<()> {
    use skagent::frames::{MAX_LISTED, fitting};
    let limit = usize::try_from(MAX_MESSAGE_LEN)?;
    let many: Vec<_> = (0..100_u8).map(|byte| identity(byte, 4000)).collect();
    let (kept, left_out) = fitting(many.clone());
    ensure!(left_out > 0 && kept.len() + left_out == many.len());
    ensure!(
        listing_len(&kept)? <= limit,
        "{} bytes",
        listing_len(&kept)?
    );
    let with_next = many.get(..kept.len() + 1).unwrap_or_default();
    ensure!(listing_len(with_next)? > limit, "one more would have fit");
    ensure!(
        kept.as_slice() == many.get(..kept.len()).unwrap_or_default(),
        "not the first ones"
    );

    let tiny: Vec<_> = (0..=MAX_LISTED)
        .map(|index| identity(u8::try_from(index % 256).unwrap_or(0), 0))
        .collect();
    let (kept, left_out) = fitting(tiny);
    ensure!(kept.len() == MAX_LISTED && left_out == 1);

    let few: Vec<_> = (0..3_u8).map(|byte| identity(byte, 10)).collect();
    ensure!(fitting(few.clone()) == (few, 0));
    Ok(())
}
