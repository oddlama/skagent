//! Properties of what reads input from outside the agent: signed data and
//! extensions from another machine through a forwarded agent, `known_hosts`
//! and `/proc`, skagent's own requests and replies, pinentry's answers and
//! the bytes of a connection. No input makes them panic, and what skagent
//! writes reads back as it was.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use proptest::prelude::*;
use proptest::test_runner::Config;
use skagent::derived;
use skagent::derived::control::{
    UnlockReply, decode_new_key_reply, decode_new_request, decode_recover_reply,
    decode_recover_request, decode_unlock_reply, decode_unlock_request, unlock_reply,
    unlock_request,
};
use skagent::derived::descriptor::Descriptor;
use skagent::destination::{
    SessionBindings, parse_destination_constraints, parse_sshsig_request, parse_userauth_request,
};
use skagent::frames::{BoundedStream, MAX_MESSAGE_LEN};
use skagent::known_hosts::KnownHosts;
use skagent::peer::parse_stat;
use skagent::pinentry::{decode_data, escape, fits_line};
use skagent_core::display::{is_hidden, plain, shown};
use skagent_secret::SecretBuffer;
use ssh_key::public::{Ed25519PublicKey, KeyData};
use tokio::io::{AsyncRead, ReadBuf};

/// Cases from `PROPTEST_CASES` (256 unless set), a seed from
/// `PROPTEST_RNG_SEED` (the nix builds fix one), and no file of failures
/// written into the source tree.
fn config() -> Config {
    Config {
        failure_persistence: None,
        ..Config::default()
    }
}

/// Bytes of any value, short and long.
fn bytes(most: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..most)
}

/// An SSH `string`: its length, then its bytes.
fn string(bytes: &[u8]) -> Vec<u8> {
    let mut encoded = u32::try_from(bytes.len())
        .unwrap_or(u32::MAX)
        .to_be_bytes()
        .to_vec();
    encoded.extend_from_slice(bytes);
    encoded
}

/// The key a login request signs with.
fn login_key() -> KeyData {
    KeyData::Ed25519(Ed25519PublicKey([7; 32]))
}

/// `login_key` as the blob inside the request.
fn login_key_blob() -> Vec<u8> {
    let mut blob = string(b"ssh-ed25519");
    blob.extend(string(&[7; 32]));
    blob
}

/// A login request as ssh writes one for `login_key`.
fn userauth_request(session_id: &[u8], user: &str) -> Vec<u8> {
    let mut data = string(session_id);
    data.push(50);
    data.extend(string(user.as_bytes()));
    data.extend(string(b"ssh-connection"));
    data.extend(string(b"publickey"));
    data.push(1);
    data.extend(string(b"ssh-ed25519"));
    data.extend(string(&login_key_blob()));
    data
}

/// What `ssh-keygen -Y sign` asks to sign.
fn sshsig_request(namespace: &str, sha512: bool) -> Vec<u8> {
    let mut data = b"SSHSIG".to_vec();
    data.extend(string(namespace.as_bytes()));
    data.extend(string(b""));
    let (algorithm, digest) = if sha512 {
        ("sha512", 64)
    } else {
        ("sha256", 32)
    };
    data.extend(string(algorithm.as_bytes()));
    data.extend(string(&vec![3; digest]));
    data
}

/// Yields `chunks` one after the other, each as one read, then the end.
struct Chunks(Vec<Vec<u8>>);

impl AsyncRead for Chunks {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Nothing read means the end: a cut that took nothing isn't one.
        this.0.retain(|chunk| !chunk.is_empty());
        if let Some(chunk) = this.0.first_mut() {
            let taken = chunk.len().min(buf.remaining());
            buf.put_slice(chunk.get(..taken).unwrap_or_default());
            chunk.drain(..taken);
            if chunk.is_empty() {
                this.0.remove(0);
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Everything `reader` yields until its end or its first error. `Chunks`
/// never waits, so a waker that does nothing does.
fn read_all(mut reader: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
    let mut context = Context::from_waker(Waker::noop());
    let mut received = Vec::new();
    loop {
        let mut chunk = [0_u8; 7];
        let mut buf = ReadBuf::new(&mut chunk);
        match Pin::new(&mut reader).poll_read(&mut context, &mut buf) {
            Poll::Ready(Ok(())) if buf.filled().is_empty() => return Ok(received),
            Poll::Ready(Ok(())) => received.extend_from_slice(buf.filled()),
            Poll::Ready(Err(error)) => return Err(error),
            Poll::Pending => return Err(io::Error::other("a reader that never waits waited")),
        }
    }
}

/// `bytes` cut where `cuts` say: each cut a share of what is left.
fn cut(bytes: &[u8], cuts: &[u8]) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut rest = bytes;
    for share in cuts {
        let at = rest.len().saturating_mul(usize::from(*share)) / 256;
        let (chunk, after) = rest.split_at(at.min(rest.len()));
        chunks.push(chunk.to_vec());
        rest = after;
    }
    chunks.push(rest.to_vec());
    chunks
}

const MODES: [&str; 3] = ["portable", "host", "host-any-boot"];
const POLICIES: [&str; 3] = ["touch", "unlocked", "unlocked-detached"];

proptest! {
    #![proptest_config(config())]

    #[test]
    fn signed_data_never_panics(data in bytes(2048)) {
        let _sshsig = parse_sshsig_request(&data);
        let _login = parse_userauth_request(&data, &login_key());
    }

    #[test]
    fn a_login_request_reads_back(
        session_id in prop::collection::vec(any::<u8>(), 1..64),
        user in "[^\\x00]{0,80}",
    ) {
        let data = userauth_request(&session_id, &user);
        let parsed = parse_userauth_request(&data, &login_key());
        prop_assert_eq!(parsed.as_ref().map(|request| request.user.as_str()), Some(user.as_str()));
        prop_assert_eq!(parsed.and_then(|request| request.host_key), None);
        // Nothing may follow it, and nothing of it may be missing.
        let mut longer = data.clone();
        longer.push(0);
        prop_assert!(parse_userauth_request(&longer, &login_key()).is_none());
        for end in 0..data.len() {
            let shorter = data.get(..end).unwrap_or_default();
            prop_assert!(parse_userauth_request(shorter, &login_key()).is_none());
        }
    }

    #[test]
    fn a_signing_request_reads_back(namespace in "[^\\x00]{1,40}", sha512 in any::<bool>()) {
        let data = sshsig_request(&namespace, sha512);
        prop_assert_eq!(parse_sshsig_request(&data), Some(namespace));
        let mut longer = data.clone();
        longer.push(0);
        prop_assert_eq!(parse_sshsig_request(&longer), None);
        for end in 0..data.len() {
            prop_assert_eq!(parse_sshsig_request(data.get(..end).unwrap_or_default()), None);
        }
    }

    #[test]
    fn extensions_from_another_machine_never_panic(details in bytes(4096)) {
        let _constraints = parse_destination_constraints(&details);
        let mut bindings = SessionBindings::default();
        let bound = bindings.bind(&details);
        // Whatever couldn't be bound leaves the connection unverified.
        prop_assert!(bound.is_ok() || bindings.is_remote());
    }

    #[test]
    fn known_hosts_never_panic(text in "(([|][1][|][A-Za-z0-9+/=]{0,40}[|][A-Za-z0-9+/=]{0,40}|@revoked|@cert-authority|[!*?a-z0-9.,\\[\\]:-]{0,30})[ \\t]{1,2}([a-z0-9@.-]{0,30})[ \\t]{1,2}[A-Za-z0-9+/=]{0,80}\n){0,6}") {
        let _hosts = KnownHosts::parse(&text);
    }

    #[test]
    fn any_text_as_known_hosts_never_panics(text in ".{0,600}") {
        let _hosts = KnownHosts::parse(&text);
    }

    #[test]
    fn a_stat_line_reads_back(name in ".{0,40}", pid in 1_u32.., parent in any::<u32>()) {
        let line = format!("{pid} ({name}) S {parent} {pid} {pid} 0 -1 4194560 100 0\n");
        prop_assert_eq!(parse_stat(&line), Some((name, parent)));
    }

    #[test]
    fn any_stat_line_never_panics(line in ".{0,200}") {
        let _parsed = parse_stat(&line);
    }

    #[test]
    fn a_descriptor_reads_back_as_written(
        mode in 0_usize..MODES.len(),
        policy in 0_usize..POLICIES.len(),
        post_quantum in any::<bool>(),
        id in prop::array::uniform16(any::<u8>()),
    ) {
        let id = derived::descriptor::DerivationId::from(id).to_string();
        let key_type = if post_quantum { "mldsa44-ed25519:" } else { "" };
        let text = format!(
            "skagent:v1:{}:{}:{key_type}{id}",
            MODES.get(mode).copied().unwrap_or_default(),
            POLICIES.get(policy).copied().unwrap_or_default(),
        );
        let descriptor: Descriptor = text.parse().map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        prop_assert_eq!(descriptor.to_string(), text);
    }

    /// A key has one descriptor: whatever reads as one is written the same.
    #[test]
    fn whatever_reads_as_a_descriptor_is_canonical(text in "skagent:v1:[a-z0-9:-]{0,90}") {
        if let Ok(descriptor) = text.parse::<Descriptor>() {
            prop_assert_eq!(descriptor.to_string(), text);
        }
    }

    #[test]
    fn requests_and_replies_of_skagents_commands_never_panic(details in bytes(2048)) {
        let _devices = skagent::devices::decode(&details);
        let _new = decode_new_request(&details);
        let _new_reply = decode_new_key_reply(&details);
        let _recover = decode_recover_request(&details);
        let _recover_reply = decode_recover_reply(&details);
        let _unlock = decode_unlock_request(&details);
        let _unlock_reply = decode_unlock_reply(&details);
        let _at_hand = skagent::at_hand::KeyAtHandRequest::decode(&details);
        let _at_hand_reply = skagent::at_hand::KeyAtHandReply::decode(&details);
    }

    #[test]
    fn an_unlock_reads_back(key in ".{0,200}", seconds in any::<u64>(), now in any::<bool>()) {
        let request = unlock_request(Some(&key)).map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        // The key as the user typed it, around it nothing.
        prop_assert_eq!(decode_unlock_request(&request).ok(), Some(key.trim().to_owned()));
        let reply = unlock_reply(UnlockReply { seconds, now }).map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        let read = decode_unlock_reply(&reply).map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        prop_assert_eq!((read.seconds, read.now), (seconds, now));
    }

    /// What reaches a prompt from outside can't change how the rest reads.
    #[test]
    fn shown_text_hides_what_would_reorder_it(text in ".{0,300}", most in 0_usize..100) {
        for shown in [shown(&text, most), plain(&text, most)] {
            prop_assert!(!shown.chars().any(is_hidden), "{:?}", shown);
        }
        prop_assert!(plain(&text, most).chars().count() <= most.saturating_add(1));
        // An escaped quote can't end the quotation it is in.
        let quoted = shown(&text, most);
        prop_assert!(!quoted.replace("\\\\", "").replace("\\\"", "").contains('"'));
    }

    #[test]
    fn pinentry_data_reads_back_as_escaped(text in ".{0,200}") {
        let line = format!("D {}", escape(&text));
        let mut answer = SecretBuffer::with_capacity(1024).map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        decode_data(line.as_bytes(), &mut answer).map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        prop_assert_eq!(answer.expose(), text.as_bytes());
        prop_assert_eq!(
            fits_line("SETDESC", &text),
            "SETDESC".len().saturating_add(1).saturating_add(escape(&text).len()) <= 1000
        );
    }

    #[test]
    fn any_pinentry_data_never_panics(line in bytes(1100)) {
        let mut answer = SecretBuffer::with_capacity(256).map_err(|error| TestCaseError::fail(format!("{error:#}")))?;
        let _decoded = decode_data(&line, &mut answer);
    }

    /// However a connection's bytes arrive, messages within the limit pass
    /// unchanged, and one beyond it ends the connection.
    #[test]
    fn messages_pass_whole_however_they_arrive(
        payloads in prop::collection::vec(bytes(600), 0..6),
        cuts in prop::collection::vec(any::<u8>(), 0..12),
        too_long in any::<bool>(),
    ) {
        let mut stream = Vec::new();
        for payload in &payloads {
            stream.extend(string(payload));
        }
        if too_long {
            stream.extend(MAX_MESSAGE_LEN.saturating_add(1).to_be_bytes());
            stream.extend([1, 2, 3]);
        }
        let received = read_all(BoundedStream::new(Chunks(cut(&stream, &cuts))));
        if too_long {
            prop_assert!(received.is_err());
        } else {
            prop_assert_eq!(received.ok(), Some(stream));
        }
    }
}

/// A forwarded agent's longest user name still counts as a login; one byte
/// more doesn't.
#[test]
fn the_longest_user_name_counts() {
    let longest = "u".repeat(destination_max_user());
    assert!(parse_userauth_request(&userauth_request(b"id", &longest), &login_key()).is_some());
    let longer = format!("{longest}u");
    assert!(parse_userauth_request(&userauth_request(b"id", &longer), &login_key()).is_none());
}

fn destination_max_user() -> usize {
    skagent::destination::MAX_USER_LEN
}

/// The descriptors generated above are the only modes and policies there
/// are: a new one has to be added there too.
#[test]
fn the_generated_modes_and_policies_are_all() {
    for mode in MODES {
        assert!(mode.parse::<derived::descriptor::Mode>().is_ok(), "{mode}");
    }
    for policy in POLICIES {
        assert!(
            policy.parse::<derived::descriptor::Policy>().is_ok(),
            "{policy}"
        );
    }
}
