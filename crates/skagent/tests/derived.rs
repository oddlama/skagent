//! SSH keys derived from a security key: the labels that decide every key,
//! the recovery descriptor, what is remembered, and the messages of
//! `skagent ssh new`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt as _;

use anyhow::{Context as _, Result, ensure};
use signature::Verifier as _;
use skagent::derived::{
    DerivationId, DerivedKey, DerivedKeys, Descriptor, Ed25519Seed, Mode, Policy, decode_new_reply,
    decode_new_request, new_reply, new_request, salt,
};
use skagent::pin_cache::{CredentialKey, KeyId};
use skagent_fido::SshCredential;
use skagent_secret::SecretBuffer;
use ssh_agent_lib::ssh_key::private::Ed25519Keypair;
use ssh_agent_lib::ssh_key::public::KeyData;

/// `SHA-256("skagent/ssh/v1/touch/" ‖ 32 zeros)`, computed apart.
const TOUCH_SALT_FOR_ID_ZERO: &str =
    "a8a8a20a8dd4e0e6c4a37f380d15bcc6f834bc1db05cc1665dd3e763e6cef6f0";

/// HKDF-SHA-256 of 32 bytes of 1 with info `skagent/ssh/v1/ed25519`,
/// computed apart.
const SEED_FOR_ANSWER_ONE: &str =
    "7996836dce6fa0679ff14d65330e0bff556fe6772beaec9086025b690bcc91aa";

/// `SHA-256("skagent/ssh/v1/touch/" ‖ "000102…0f")`, computed apart: an id
/// of distinct bytes, which a mistake in their order or encoding changes.
const TOUCH_SALT_FOR_ID_COUNTING: &str =
    "e57700d3495917e45e191c891b2c6c95aae4c7dd419127d1a87d1b49b94e8017";

/// HKDF-SHA-256 of the bytes 0 to 31 with info `skagent/ssh/v1/ed25519`,
/// computed apart.
const SEED_FOR_ANSWER_COUNTING: &str =
    "4801c543f7cb283325f776c587f87ca42fa43603b24bd7420e7dd2d4ab523808";

fn unhex(text: &str) -> Result<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|at| {
            let pair = text.get(at..at.saturating_add(2)).context("odd hex")?;
            u8::from_str_radix(pair, 16).context("not hex")
        })
        .collect()
}

fn descriptor(byte: u8) -> Descriptor {
    Descriptor {
        mode: Mode::Portable,
        policy: Policy::Touch,
        id: DerivationId::from([byte; 16]),
    }
}

fn key(byte: u8, comment: Option<&str>) -> Result<DerivedKey> {
    let public = Ed25519Keypair::from_seed(&[byte; 32]).public;
    DerivedKey::new(
        (SshCredential::new(vec![9; 32])?, [8; 32]),
        descriptor(byte),
        public,
        comment.map(str::to_owned),
    )
}

#[test]
fn the_salt_and_the_seed_are_what_the_labels_say() -> Result<()> {
    let zero = salt(Policy::Touch, &DerivationId::from([0; 16]));
    ensure!(
        zero.to_vec() == unhex(TOUCH_SALT_FOR_ID_ZERO)?,
        "the salt changed"
    );
    let seed = Ed25519Seed::from_device_output(&SecretBuffer::from_slice(&[1; 32])?)?;
    let expected: [u8; 32] = unhex(SEED_FOR_ANSWER_ONE)?
        .try_into()
        .map_err(|_short| anyhow::anyhow!("32 bytes"))?;
    ensure!(
        seed.public_key()? == Ed25519Keypair::from_seed(&expected).public,
        "the seed changed"
    );
    // Distinct bytes, in their order.
    let counting: [u8; 16] = std::array::from_fn(|index| u8::try_from(index).unwrap_or(0));
    ensure!(
        salt(Policy::Touch, &DerivationId::from(counting)).to_vec()
            == unhex(TOUCH_SALT_FOR_ID_COUNTING)?,
        "the salt of a counting id changed"
    );
    ensure!(DerivationId::from(counting).to_string() == "000102030405060708090a0b0c0d0e0f");
    let answer: [u8; 32] = std::array::from_fn(|index| u8::try_from(index).unwrap_or(0));
    let seed = Ed25519Seed::from_device_output(&SecretBuffer::from_slice(&answer)?)?;
    let expected: [u8; 32] = unhex(SEED_FOR_ANSWER_COUNTING)?
        .try_into()
        .map_err(|_short| anyhow::anyhow!("32 bytes"))?;
    ensure!(
        seed.public_key()? == Ed25519Keypair::from_seed(&expected).public,
        "the seed of a counting answer changed"
    );
    // Another id, another salt.
    ensure!(
        salt(Policy::Touch, &DerivationId::from([0; 16]))
            != salt(Policy::Touch, &DerivationId::from([1; 16]))
    );
    // A security key's answer is 32 bytes.
    ensure!(Ed25519Seed::from_device_output(&SecretBuffer::from_slice(&[1; 31])?).is_err());
    Ok(())
}

#[test]
fn a_derived_key_signs_as_an_ssh_ed25519_key() -> Result<()> {
    let seed = Ed25519Seed::from_device_output(&SecretBuffer::from_slice(&[3; 32])?)?;
    let public = KeyData::Ed25519(seed.public_key()?);
    let signature = seed.sign(b"data to sign")?;
    ensure!(public.verify(b"data to sign", &signature).is_ok());
    ensure!(public.verify(b"other data", &signature).is_err());
    ensure!(!format!("{seed:?}").contains('3'), "the seed in Debug");
    Ok(())
}

#[test]
fn a_descriptor_is_versioned_and_read_strictly() -> Result<()> {
    let id = "0123456789abcdef0123456789abcdef";
    let text = format!("skagent:v1:portable:touch:{id}");
    let parsed: Descriptor = text.parse()?;
    ensure!(parsed.mode == Mode::Portable && parsed.policy == Policy::Touch);
    ensure!(parsed.id.to_string() == id && parsed.to_string() == text);

    // The user's comment follows it, and never replaces it.
    ensure!(parsed.comment(Some("work laptop")) == format!("{text} work laptop"));
    ensure!(parsed.comment(None) == text && parsed.comment(Some("")) == text);
    let with_user = format!("{text} work laptop");
    let (back, user) = Descriptor::from_comment(&with_user)?;
    ensure!(back == parsed && user == Some("work laptop"));
    let (_, user) = Descriptor::from_comment(&text)?;
    ensure!(user.is_none());

    for wrong in [
        format!("skagent:v2:portable:touch:{id}"),
        format!("skagent:v1:host:touch:{id}"),
        format!("skagent:v1:portable:unlocked-forever:{id}"),
        format!("skagent:v1:portable:touch:{}", id.to_uppercase()),
        format!("skagent:v1:portable:touch:{id}00"),
        format!("skagent:v1:portable:touch:{id}:more"),
        "skagent:v1:portable:touch".to_owned(),
        format!("work laptop skagent:v1:portable:touch:{id}"),
    ] {
        ensure!(wrong.parse::<Descriptor>().is_err(), "accepted {wrong}");
        ensure!(
            Descriptor::from_comment(&wrong).is_err(),
            "accepted {wrong}"
        );
    }
    Ok(())
}

#[test]
fn derived_keys_are_remembered_in_a_private_file() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("state").join("ssh.toml");
    let quoted = r#"a "quoted" \ comment"#;
    {
        let mut known = DerivedKeys::remembered_in(file.clone());
        ensure!(known.all().is_empty());
        known.add(key(1, Some(quoted))?)?;
        known.add(key(2, None)?)?;
        // Not twice: by its public key, or by its descriptor on the
        // credential.
        ensure!(known.add(key(1, None)?).is_err());
        let mut same_descriptor = key(3, None)?;
        same_descriptor = DerivedKey::new(
            (
                same_descriptor.credential().clone(),
                *same_descriptor.credential_key(),
            ),
            descriptor(2),
            *same_descriptor.public(),
            None,
        )?;
        ensure!(known.add(same_descriptor).is_err());
    }
    let mode = std::fs::metadata(&file)?.permissions().mode() & 0o777;
    ensure!(mode == 0o600, "mode {mode:o}");
    let known = DerivedKeys::remembered_in(file);
    ensure!(known.all() == [key(1, Some(quoted))?, key(2, None)?]);
    let first = known.all().first().context("empty")?;
    ensure!(known.find(&first.key_data()) == Some(first));
    ensure!(first.line()?.ends_with(&format!(
        " skagent:v1:portable:touch:{} {quoted}",
        "01".repeat(16)
    )));
    let credential = CredentialKey::new("skagent:ssh", &[9; 32]);
    ensure!(known.of_credential(&credential).count() == 2);
    Ok(())
}

#[test]
fn a_comment_is_short_and_plain() -> Result<()> {
    ensure!(key(1, Some(&"x".repeat(256))).is_ok());
    ensure!(key(1, Some(&"x".repeat(257))).is_err());
    ensure!(key(1, Some("line\nbreak")).is_err());
    ensure!(key(1, Some("escape \u{1b}[31m")).is_err());
    Ok(())
}

#[test]
fn every_derived_key_is_a_key_of_its_own() -> Result<()> {
    let (one, two) = (key(1, None)?, key(2, None)?);
    ensure!(one.key() == two.key(), "one credential");
    ensure!(one.key_id() != two.key_id(), "two keys");
    ensure!(one.key_id() != KeyId::of(one.key()));
    ensure!(one.key_id().credential() == &one.key());
    // By the whole descriptor: the same one, the same key.
    ensure!(descriptor(1).digest() == descriptor(1).digest());
    ensure!(descriptor(1).digest() != descriptor(2).digest());
    Ok(())
}

#[test]
fn the_messages_of_ssh_new_are_read_strictly() -> Result<()> {
    ensure!(
        decode_new_request(&new_request(Some("work laptop"))?)? == Some("work laptop".to_owned())
    );
    ensure!(decode_new_request(&new_request(None)?)?.is_none());
    ensure!(new_request(Some("line\nbreak")).is_err());
    let line = "ssh-ed25519 AAAA skagent:v1:portable:touch:00";
    ensure!(decode_new_reply(&new_reply(line)?)? == line);

    let mut trailing = new_request(Some("x"))?;
    trailing.push(0);
    let mut wrong_version = new_request(Some("x"))?;
    if let Some(version) = wrong_version.first_mut() {
        *version = 2;
    }
    let cut = new_request(Some("xyz"))?
        .get(..6)
        .context("short")?
        .to_vec();
    for wrong in [
        trailing,
        wrong_version,
        cut,
        Vec::new(),
        vec![1, 0, 0, 0, 1, b'\n'],
    ] {
        ensure!(decode_new_request(&wrong).is_err(), "accepted {wrong:?}");
    }
    Ok(())
}
