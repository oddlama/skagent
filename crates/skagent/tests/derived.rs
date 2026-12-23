//! SSH keys derived from a security key: the labels that decide every key,
//! the recovery descriptor, what is remembered, and the messages of
//! `skagent ssh new`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt as _;

use anyhow::{Context as _, Result, ensure};
use signature::Verifier as _;
use skagent::derived::control::{
    MAX_RECOVERY_BYTES, NewKey, NoCredential, NotMade, Permit, UnlockReply, decode_new_key_reply,
    decode_new_reply, decode_new_request, decode_recover_reply, decode_recover_request,
    decode_unlock_reply, decode_unlock_request, new_reply, new_request, no_credential_reply,
    no_secure_boot_reply, recover_request, unlock_reply, unlock_request,
};
use skagent::derived::descriptor::{
    DerivationId, Descriptor, MAX_COMMENT_BYTES, MAX_DESCRIPTOR_BYTES, Mode, Policy, Recovery,
};
use skagent::derived::machine::{BootState, MachineKey, OtherBootPcr};
use skagent::derived::store::{
    DerivedKey, DerivedKeys, MAX_IDENTITY_BYTES, MAX_KEYS, MAX_LISTED_BYTES, listed_credential,
};
use skagent_core::pin_cache::{CredentialKey, KeyId};
use skagent_core::seed::{DerivedSeed, KeyType};
use skagent_fido::SshCredential;
use skagent_secret::SecretBuffer;
use skagent_tpm::{Answers, Binding, BootStateChanged};
use ssh_agent_lib::ssh_key::private::{Ed25519Keypair, MlDsa44Ed25519Keypair};
use ssh_agent_lib::ssh_key::public::KeyData;
use ssh_agent_lib::ssh_key::{Algorithm, HashAlg};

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

/// `SHA-256("skagent/ssh/v1/touch/mldsa44-ed25519/" ‖ 32 zeros)`, computed
/// apart (`docs/briefs/mldsa-derivation.md`).
const POST_QUANTUM_TOUCH_SALT_FOR_ID_ZERO: &str =
    "be0b384cecb4ade9a64f5eb7317a9c6492738f7b1664f13443affc82ccb3973c";

/// `SHA-256("skagent/ssh/v1/touch/mldsa44-ed25519/" ‖ "000102…0f")`,
/// computed apart.
const POST_QUANTUM_TOUCH_SALT_FOR_ID_COUNTING: &str =
    "9e29b7ae4c1daa5b06304738f3a584baf3b03b85ae619cfc49a243d0484ed0c2";

/// HKDF-SHA-256 to 64 bytes of 32 bytes of 1 with info
/// `skagent/ssh/v1/mldsa44-ed25519`, computed apart: ML-DSA-44's seed, then
/// the Ed25519 seed, and the review's fingerprint of the key, which it
/// computed with RustCrypto and OpenSSL and verified signatures of with
/// OpenSSH 10.6.
const POST_QUANTUM_FOR_ANSWER_ONE: (&str, &str, &str) = (
    "00e081c4bcd119d9a5a0efbed045f03b7b0937c0be0c02702fc78a555205f33c",
    "b0f92e71ea90899a2250679287939a7850d8a4614f3cdde357dd343c8d8f9950",
    "SHA256:L+bWioH06wmueLIPUKKEEwxMe/mwUfUtZSqzIhZj/o0",
);

/// The same for the bytes 0 to 31.
const POST_QUANTUM_FOR_ANSWER_COUNTING: (&str, &str, &str) = (
    "d0bd5e2be812ad1310006af9ca37f25ac1fd594be9dc2bf58761bd2beafe8695",
    "f57de0279b8ea85aed6e3eeac68a773013f3b7b0dd70d5d941e977a28f7d686b",
    "SHA256:b5N1ivv9p0/BbwJPbGXshEoSMzkeRolMdBhEr/cZCBY",
);

/// The stand-in for a machine's TPM in the boot state of 32 zero bytes:
/// HMAC-SHA-256 under 32 bytes of 0x42 bound to that state, under 32 bytes
/// of 0x24 for any boot. In another boot state than expected it refuses.
#[derive(Debug)]
struct StandIn;

impl MachineKey for StandIn {
    fn hmacs(&self, labels: &[&[u8]], binding: Binding) -> Result<Answers> {
        use hmac::{KeyInit as _, Mac as _};
        let (key, boot) = match binding {
            Binding::AnyBoot => (0x24, None),
            Binding::Boot { expected } => {
                if expected.is_some_and(|expected| expected != [0; 32]) {
                    return Err(anyhow::Error::new(BootStateChanged { pcr: 7 }));
                }
                (0x42, Some([0; 32]))
            }
        };
        let hmacs = labels
            .iter()
            .map(|label| {
                let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&[key; 32])?;
                mac.update(label);
                SecretBuffer::from_slice(&mac.finalize().into_bytes())
            })
            .collect::<Result<_>>()?;
        Ok(Answers { hmacs, boot })
    }

    fn boot_pcr(&self) -> u8 {
        7
    }
}

/// A machine that answers what it shouldn't: a buffer of each length, and
/// a boot state or none whatever was asked.
#[derive(Debug)]
struct Broken(&'static [usize], Option<[u8; 32]>);

impl MachineKey for Broken {
    fn hmacs(&self, _labels: &[&[u8]], _binding: Binding) -> Result<Answers> {
        let hmacs = self
            .0
            .iter()
            .map(|&bytes| SecretBuffer::from_slice(&vec![1; bytes]))
            .collect::<Result<_>>()?;
        Ok(Answers {
            hmacs,
            boot: self.1,
        })
    }

    fn boot_pcr(&self) -> u8 {
        7
    }
}

/// A machine that notes what it was asked, and answers like [`StandIn`].
#[derive(Debug, Default)]
struct Recording(std::sync::Mutex<Vec<(Vec<String>, Binding)>>);

impl MachineKey for Recording {
    fn hmacs(&self, labels: &[&[u8]], binding: Binding) -> Result<Answers> {
        self.0
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned"))?
            .push((
                labels
                    .iter()
                    .map(|label| String::from_utf8_lossy(label).into_owned())
                    .collect(),
                binding,
            ));
        StandIn.hmacs(labels, binding)
    }

    fn boot_pcr(&self) -> u8 {
        7
    }
}

/// The stand-in's HMACs of the per-host labels of a `touch` key and an
/// `unlocked` post-quantum one with the id of 16 zero bytes, computed
/// apart: `(salt, mix)`.
const HOST_TOUCH_ZERO: (&str, &str) = (
    "eeb5ec354815bf09f232f6e8ae5b9cea0ad6d502927a36f1141e39c5c20e2a9e",
    "8525c35cef3d5bebbc61bd2acabab2111dea47514df7b44e3fda71a91c6be394",
);
const HOST_UNLOCKED_POST_QUANTUM_ZERO: (&str, &str) = (
    "9873fed2972a546c621af2f579e2dfbc3e3951ebb1979ebe420fa3676a9c5af2",
    "d13b40aabcc14c7583eae5ef6f20944fb6a0cba004bd3f824d2aa4303b1a8519",
);

/// HKDF-SHA-256 of 32 bytes of 1 with the touch key's mix as its salt and
/// info `skagent/ssh/v1/ed25519`, computed apart.
const HOST_SEED_FOR_ANSWER_ONE: &str =
    "b1b30007d9fcadfd720bbe9732a4079c1512c59778ccf39ac20da111d86095ec";

/// The same to 64 bytes with the post-quantum key's mix and info
/// `skagent/ssh/v1/mldsa44-ed25519`: ML-DSA's seed, the Ed25519 seed.
const HOST_POST_QUANTUM_FOR_ANSWER_ONE: (&str, &str) = (
    "71b3db6d72d2b0b91225e9e91f03d5f79c083b804367a90144ea72e3e6e7faff",
    "b153078679a60c85584e08c248054a13b1d6bfc344789f803216a65fe4f15eb8",
);

fn unhex(text: &str) -> Result<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|at| {
            let pair = text.get(at..at.saturating_add(2)).context("odd hex")?;
            u8::from_str_radix(pair, 16).context("not hex")
        })
        .collect()
}

/// The salt of a portable key of `key_type` and `policy` with the id
/// `id`; all zeros if there is none, which no vector is.
fn salt(key_type: KeyType, policy: Policy, id: [u8; 16]) -> [u8; 32] {
    Descriptor::portable(key_type, policy, DerivationId::from(id))
        .inputs(None, None)
        .map_or([0; 32], |inputs| *inputs.salt)
}

fn descriptor(byte: u8) -> Descriptor {
    Descriptor {
        mode: Mode::Portable,
        key_type: KeyType::Ed25519,
        policy: Policy::Touch,
        id: DerivationId::from([byte; 16]),
    }
}

fn key(byte: u8, comment: Option<&str>) -> Result<DerivedKey> {
    let public = KeyData::Ed25519(Ed25519Keypair::from_seed(&[byte; 32]).public);
    DerivedKey::new(
        SshCredential::new(vec![9; 32])?,
        [8; 32],
        descriptor(byte),
        public,
        comment.map(str::to_owned),
    )
}

#[test]
fn the_salt_and_the_seed_are_what_the_labels_say() -> Result<()> {
    let zero = salt(KeyType::Ed25519, Policy::Touch, [0; 16]);
    ensure!(
        zero.to_vec() == unhex(TOUCH_SALT_FOR_ID_ZERO)?,
        "the salt changed"
    );
    let seed =
        DerivedSeed::from_device_output(KeyType::Ed25519, &SecretBuffer::from_slice(&[1; 32])?)?;
    let expected: [u8; 32] = unhex(SEED_FOR_ANSWER_ONE)?
        .try_into()
        .map_err(|_short| anyhow::anyhow!("32 bytes"))?;
    ensure!(
        seed.public_key()? == KeyData::Ed25519(Ed25519Keypair::from_seed(&expected).public),
        "the seed changed"
    );
    // Distinct bytes, in their order.
    let counting: [u8; 16] = std::array::from_fn(|index| u8::try_from(index).unwrap_or(0));
    ensure!(
        salt(KeyType::Ed25519, Policy::Touch, counting).to_vec()
            == unhex(TOUCH_SALT_FOR_ID_COUNTING)?,
        "the salt of a counting id changed"
    );
    ensure!(DerivationId::from(counting).to_string() == "000102030405060708090a0b0c0d0e0f");
    // Each policy its own key: the salts of the others, computed apart.
    for (policy, expected) in [
        (
            Policy::Unlocked,
            "aea86f971cf5c263d053d48a46d6681ed73c23770bfd6e365e0e1610924b351f",
        ),
        (
            Policy::UnlockedDetached,
            "e79bc7f1484b4b30f0f644dec3c0614c04bfb8e8a9d6769a91c17c64cc9ac8cb",
        ),
    ] {
        ensure!(
            salt(KeyType::Ed25519, policy, counting).to_vec() == unhex(expected)?,
            "the salt of {policy} changed"
        );
        ensure!(policy.label().parse::<Policy>()? == policy);
    }
    ensure!("unlocked-attached".parse::<Policy>().is_err());
    let answer: [u8; 32] = std::array::from_fn(|index| u8::try_from(index).unwrap_or(0));
    let seed =
        DerivedSeed::from_device_output(KeyType::Ed25519, &SecretBuffer::from_slice(&answer)?)?;
    let expected: [u8; 32] = unhex(SEED_FOR_ANSWER_COUNTING)?
        .try_into()
        .map_err(|_short| anyhow::anyhow!("32 bytes"))?;
    ensure!(
        seed.public_key()? == KeyData::Ed25519(Ed25519Keypair::from_seed(&expected).public),
        "the seed of a counting answer changed"
    );
    // Another id, another salt.
    ensure!(
        salt(KeyType::Ed25519, Policy::Touch, [0; 16])
            != salt(KeyType::Ed25519, Policy::Touch, [1; 16])
    );
    // A security key's answer is 32 bytes.
    ensure!(
        DerivedSeed::from_device_output(KeyType::Ed25519, &SecretBuffer::from_slice(&[1; 31])?)
            .is_err()
    );
    Ok(())
}

#[test]
fn a_derived_key_signs_as_an_ssh_ed25519_key() -> Result<()> {
    let seed =
        DerivedSeed::from_device_output(KeyType::Ed25519, &SecretBuffer::from_slice(&[3; 32])?)?;
    let public = seed.public_key()?;
    let signature = seed.sign(b"data to sign")?;
    ensure!(public.verify(b"data to sign", &signature).is_ok());
    ensure!(public.verify(b"other data", &signature).is_err());
    ensure!(!format!("{seed:?}").contains('3'), "the seed in Debug");
    Ok(())
}

/// The seed of an `ssh-mldsa44-ed25519` key of the answer `answer`.
fn post_quantum_seed(answer: &[u8]) -> Result<DerivedSeed> {
    DerivedSeed::from_device_output(KeyType::MlDsa44Ed25519, &SecretBuffer::from_slice(answer)?)
}

/// An `ssh-mldsa44-ed25519` key: its own salt label, so that it never
/// shares the security key's answer with the `ssh-ed25519` key of its id,
/// and one HKDF expansion to OpenSSH's 64-byte private key.
#[test]
fn the_post_quantum_salt_and_seed_are_what_the_labels_say() -> Result<()> {
    let counting: [u8; 16] = std::array::from_fn(|index| u8::try_from(index).unwrap_or(0));
    for (id, expected) in [
        ([0; 16], POST_QUANTUM_TOUCH_SALT_FOR_ID_ZERO),
        (counting, POST_QUANTUM_TOUCH_SALT_FOR_ID_COUNTING),
    ] {
        let post_quantum = salt(KeyType::MlDsa44Ed25519, Policy::Touch, id);
        ensure!(
            post_quantum.to_vec() == unhex(expected)?,
            "the post-quantum salt changed"
        );
        ensure!(post_quantum != salt(KeyType::Ed25519, Policy::Touch, id));
    }
    for policy in Policy::ALL {
        ensure!(
            salt(KeyType::MlDsa44Ed25519, policy, counting)
                != salt(KeyType::Ed25519, policy, counting)
        );
    }
    ensure!(
        salt(KeyType::MlDsa44Ed25519, Policy::Touch, counting)
            != salt(KeyType::MlDsa44Ed25519, Policy::Unlocked, counting)
    );

    let answer_counting: [u8; 32] = std::array::from_fn(|index| u8::try_from(index).unwrap_or(0));
    for (answer, (mldsa, ed25519, fingerprint)) in [
        ([1; 32], POST_QUANTUM_FOR_ANSWER_ONE),
        (answer_counting, POST_QUANTUM_FOR_ANSWER_COUNTING),
    ] {
        let seed = post_quantum_seed(&answer)?;
        ensure!(seed.key_type() == KeyType::MlDsa44Ed25519);
        let public = seed.public_key()?;
        // ML-DSA's seed first, then Ed25519's: OpenSSH's private key.
        let mut private = unhex(mldsa)?;
        private.extend(unhex(ed25519)?);
        let private: [u8; 64] = private
            .try_into()
            .map_err(|_short| anyhow::anyhow!("64 bytes"))?;
        let expected = KeyData::MlDsa44Ed25519(MlDsa44Ed25519Keypair::from_seed(&private)?.public);
        ensure!(public == expected, "the post-quantum seed changed");
        ensure!(
            public.fingerprint(HashAlg::Sha256).to_string() == fingerprint,
            "the post-quantum key isn't the review's"
        );
        // Its Ed25519 half isn't the ssh-ed25519 key of the same answer.
        let KeyData::MlDsa44Ed25519(composite) = &public else {
            anyhow::bail!("not a post-quantum key");
        };
        let classic =
            DerivedSeed::from_device_output(KeyType::Ed25519, &SecretBuffer::from_slice(&answer)?)?
                .public_key()?;
        ensure!(KeyData::Ed25519(*composite.ed25519()) != classic);
    }
    ensure!(post_quantum_seed(&[1; 31]).is_err());
    Ok(())
}

/// It signs as OpenSSH's agent does: the composite signature, hedged, so
/// that the same data signed twice gives two signatures.
#[test]
fn a_post_quantum_derived_key_signs_as_openssh_does() -> Result<()> {
    let seed = post_quantum_seed(&[3; 32])?;
    let public = seed.public_key()?;
    let signature = seed.sign(b"data to sign")?;
    ensure!(signature.algorithm() == Algorithm::MlDsa44Ed25519);
    ensure!(signature.as_bytes().len() == 2484);
    ensure!(public.verify(b"data to sign", &signature).is_ok());
    ensure!(public.verify(b"other data", &signature).is_err());
    let again = seed.sign(b"data to sign")?;
    ensure!(again != signature, "signed without randomness");
    ensure!(public.verify(b"data to sign", &again).is_ok());
    // An unlock keeps the seed, and the copy signs as the same key.
    let kept = seed.copy_in(skagent_secret::Backend::Locked)?;
    ensure!(kept.key_type() == KeyType::MlDsa44Ed25519 && kept.public_key()? == public);
    ensure!(
        format!("{seed:?}") == "DerivedSeed(mldsa44-ed25519, <redacted>)",
        "the seed in Debug"
    );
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

    // Another type's names it, after the policy.
    let post_quantum = format!("skagent:v1:portable:touch:mldsa44-ed25519:{id}");
    let parsed: Descriptor = post_quantum.parse()?;
    ensure!(parsed.key_type == KeyType::MlDsa44Ed25519 && parsed.policy == Policy::Touch);
    ensure!(parsed.to_string() == post_quantum);
    let with_user = format!("{post_quantum} work laptop");
    let (back, user) = Descriptor::from_comment(&with_user)?;
    ensure!(back == parsed && user == Some("work laptop"));
    // Another key than the ssh-ed25519 one of its id.
    let classic: Descriptor = text.parse()?;
    ensure!(parsed.digest() != classic.digest());
    ensure!(*parsed.inputs(None, None)?.salt != *classic.inputs(None, None)?.salt);

    for wrong in [
        format!("skagent:v1:portable:touch:ed25519:{id}"),
        format!("skagent:v1:portable:touch:mldsa65-ed448:{id}"),
        format!("skagent:v1:portable:mldsa44-ed25519:touch:{id}"),
        format!("skagent:v1:portable:touch:mldsa44-ed25519:{id}:more"),
        "skagent:v1:portable:touch:mldsa44-ed25519".to_owned(),
        format!("skagent:v2:portable:touch:{id}"),
        format!("skagent:v1:machine:touch:{id}"),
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
            same_descriptor.credential().clone(),
            *same_descriptor.credential_key(),
            descriptor(2),
            same_descriptor.public().clone(),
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
        decode_new_request(&new_request(&NewKey::portable(
            KeyType::Ed25519,
            Policy::Unlocked,
            Some("work laptop")
        ))?)?
            == NewKey::portable(KeyType::Ed25519, Policy::Unlocked, Some("work laptop"))
    );
    ensure!(
        decode_new_request(&new_request(&NewKey::portable(
            KeyType::Ed25519,
            Policy::Touch,
            None
        ))?)?
            == NewKey::portable(KeyType::Ed25519, Policy::Touch, None)
    );
    ensure!(
        new_request(&NewKey::portable(
            KeyType::Ed25519,
            Policy::Touch,
            Some("line\nbreak")
        ))
        .is_err()
    );
    // A reply is one key line as the agent writes it, with a descriptor.
    let line = key(1, Some("work laptop"))?.line()?;
    ensure!(decode_new_reply(&new_reply(&line)?)? == line);
    let bare = key(1, None)?.line()?;
    for wrong in [
        "ssh-ed25519 AAAA skagent:v1:portable:touch:00".to_owned(),
        format!("{line}\nssh-ed25519 AAAA another line"),
        format!("{line}\n"),
        bare.replace("skagent:v1", "skagent:v9"),
        format!("{bare} a\u{202e}reversed comment"),
        line.replacen("ssh-ed25519", "ssh-rsa", 1),
        String::new(),
    ] {
        ensure!(
            decode_new_reply(&new_reply(&wrong)?).is_err(),
            "accepted the reply {wrong:?}"
        );
    }

    let mut trailing = new_request(&NewKey::portable(
        KeyType::Ed25519,
        Policy::Touch,
        Some("x"),
    ))?;
    trailing.push(0);
    let version = |byte| -> Result<Vec<u8>> {
        let mut request = new_request(&NewKey::portable(
            KeyType::Ed25519,
            Policy::Touch,
            Some("x"),
        ))?;
        *request.first_mut().context("empty")? = byte;
        Ok(request)
    };
    let cut = new_request(&NewKey::portable(
        KeyType::Ed25519,
        Policy::Touch,
        Some("xyz"),
    ))?
    .get(..6)
    .context("short")?
    .to_vec();
    let unknown_policy = new_request(&NewKey::portable(KeyType::Ed25519, Policy::Touch, None))?
        .iter()
        .map(|&byte| if byte == b't' { b'x' } else { byte })
        .collect();
    for wrong in [
        trailing,
        version(1)?,
        version(3)?,
        cut,
        unknown_policy,
        Vec::new(),
        vec![1, 0, 0, 0, 1, b'\n'],
    ] {
        ensure!(decode_new_request(&wrong).is_err(), "accepted {wrong:?}");
    }
    Ok(())
}

/// A per-host key's descriptor of `key_type` and `policy`, the id 16 zero
/// bytes.
fn host(key_type: KeyType, policy: Policy) -> Descriptor {
    Descriptor {
        mode: Mode::Host,
        key_type,
        policy,
        id: DerivationId::from([0; 16]),
    }
}

/// A per-host key: the machine's HMACs of its labels, the type in them as
/// in a portable key's, chained into the salt and mixed into HKDF's salt.
#[test]
fn a_per_host_key_is_what_the_labels_and_the_machine_say() -> Result<()> {
    let machine = StandIn;
    for (descriptor, (salt, mix)) in [
        (host(KeyType::Ed25519, Policy::Touch), HOST_TOUCH_ZERO),
        (
            host(KeyType::MlDsa44Ed25519, Policy::Unlocked),
            HOST_UNLOCKED_POST_QUANTUM_ZERO,
        ),
    ] {
        let inputs = descriptor.inputs(Some(&machine), None)?;
        ensure!(
            inputs.salt.to_vec() == unhex(salt)?,
            "{descriptor}: the salt"
        );
        let given = inputs.mix.as_ref().context("no mix")?;
        ensure!(given.expose() == unhex(mix)?, "{descriptor}: the mix");
        // Not the portable key's salt of the same id.
        let portable = Descriptor {
            mode: Mode::Portable,
            ..descriptor
        };
        ensure!(*portable.inputs(Some(&machine), None)?.salt != *inputs.salt);
        ensure!(portable.inputs(Some(&machine), None)?.mix.is_none());
    }

    // The mix is HKDF's salt.
    let answer = SecretBuffer::from_slice(&[1; 32])?;
    let touch = host(KeyType::Ed25519, Policy::Touch).inputs(Some(&machine), None)?;
    let seed = DerivedSeed::derive(KeyType::Ed25519, &answer, touch.mix.as_ref())?;
    let expected: [u8; 32] = unhex(HOST_SEED_FOR_ANSWER_ONE)?
        .try_into()
        .map_err(|_short| anyhow::anyhow!("32 bytes"))?;
    ensure!(
        seed.public_key()? == KeyData::Ed25519(Ed25519Keypair::from_seed(&expected).public),
        "the per-host seed changed"
    );
    ensure!(
        seed.public_key()?
            != DerivedSeed::from_device_output(KeyType::Ed25519, &answer)?.public_key()?,
        "the mix changed nothing"
    );
    let post_quantum =
        host(KeyType::MlDsa44Ed25519, Policy::Unlocked).inputs(Some(&machine), None)?;
    let seed = DerivedSeed::derive(KeyType::MlDsa44Ed25519, &answer, post_quantum.mix.as_ref())?;
    let (mldsa, ed25519) = HOST_POST_QUANTUM_FOR_ANSWER_ONE;
    let mut private = unhex(mldsa)?;
    private.extend(unhex(ed25519)?);
    let private: [u8; 64] = private
        .try_into()
        .map_err(|_short| anyhow::anyhow!("64 bytes"))?;
    ensure!(
        seed.public_key()?
            == KeyData::MlDsa44Ed25519(MlDsa44Ed25519Keypair::from_seed(&private)?.public),
        "the per-host post-quantum seed changed"
    );

    // No machine, or one that answers wrongly: nothing.
    ensure!(
        host(KeyType::Ed25519, Policy::Touch)
            .inputs(None, None)
            .is_err()
    );
    for broken in [
        Broken(&[32], Some([0; 32])),
        Broken(&[32, 32, 32], Some([0; 32])),
        Broken(&[31, 32], Some([0; 32])),
        Broken(&[32, 31], Some([0; 32])),
        // A key bound to the boot state, answered for any boot.
        Broken(&[32, 32], None),
    ] {
        ensure!(
            host(KeyType::Ed25519, Policy::Touch)
                .inputs(Some(&broken), None)
                .is_err(),
            "{broken:?}"
        );
    }
    ensure!(
        DerivedSeed::derive(
            KeyType::Ed25519,
            &answer,
            Some(&SecretBuffer::from_slice(&[1; 31])?)
        )
        .is_err(),
        "a short mix"
    );
    Ok(())
}

/// A per-host key's descriptor says `host`, with the type where a portable
/// key's has it, and is another key than the portable one of its id.
#[test]
fn a_per_host_key_has_a_descriptor_of_its_own() -> Result<()> {
    let id = "0123456789abcdef0123456789abcdef";
    for (text, key_type) in [
        (format!("skagent:v1:host:touch:{id}"), KeyType::Ed25519),
        (
            format!("skagent:v1:host:unlocked:mldsa44-ed25519:{id}"),
            KeyType::MlDsa44Ed25519,
        ),
    ] {
        let parsed: Descriptor = text.parse()?;
        ensure!(parsed.mode == Mode::Host && parsed.key_type == key_type);
        ensure!(parsed.to_string() == text);
        let portable = Descriptor {
            mode: Mode::Portable,
            ..parsed
        };
        ensure!(parsed.digest() != portable.digest());
    }
    ensure!(
        format!("skagent:v1:host:touch:ed25519:{id}")
            .parse::<Descriptor>()
            .is_err()
    );
    // Any boot's: a mode, and a key, of its own.
    let any_boot: Descriptor = format!("skagent:v1:host-any-boot:touch:{id}").parse()?;
    ensure!(any_boot.mode == Mode::HostAnyBoot);
    ensure!(any_boot.to_string() == format!("skagent:v1:host-any-boot:touch:{id}"));
    let bound = Descriptor {
        mode: Mode::Host,
        ..any_boot
    };
    ensure!(any_boot.digest() != bound.digest());
    ensure!(any_boot.shown_kind().this_machine && bound.shown_kind().this_machine);
    Ok(())
}

/// A key of the mode `host` asks the TPM's key bound to the boot state, in
/// the state it was made in where that is known; one of `host-any-boot`
/// the TPM's key for any boot. Each mode has labels of its own, so even
/// one TPM key would give two keys.
#[test]
fn each_per_host_mode_asks_the_tpm_for_its_own() -> Result<()> {
    let id = "00".repeat(16);
    let machine = Recording::default();
    let bound = host(KeyType::Ed25519, Policy::Touch);
    let any_boot = Descriptor {
        mode: Mode::HostAnyBoot,
        ..bound
    };
    let made = bound.inputs(Some(&machine), None)?;
    ensure!(
        made.boot
            == Some(BootState {
                pcr: 7,
                value: [0; 32]
            }),
        "{:?}",
        made.boot
    );
    let again = bound.inputs(Some(&machine), made.boot)?;
    ensure!(*again.salt == *made.salt && again.boot == made.boot);
    let other = any_boot.inputs(Some(&machine), None)?;
    ensure!(other.boot.is_none() && *other.salt != *made.salt);
    let asked = machine
        .0
        .lock()
        .map_err(|_| anyhow::anyhow!("poisoned"))?
        .clone();
    let labels = |mode: &str| {
        vec![
            format!("skagent/ssh/v1/{mode}/salt/touch/{id}"),
            format!("skagent/ssh/v1/{mode}/mix/touch/{id}"),
        ]
    };
    ensure!(
        asked
            == [
                (labels("host"), Binding::Boot { expected: None }),
                (
                    labels("host"),
                    Binding::Boot {
                        expected: Some([0; 32])
                    }
                ),
                (labels("host-any-boot"), Binding::AnyBoot),
            ],
        "{asked:?}"
    );
    // Another boot state than the key was made in: refused, saying why.
    let refused = bound
        .inputs(
            Some(&machine),
            Some(BootState {
                pcr: 7,
                value: [1; 32],
            }),
        )
        .err()
        .context("derived in another boot state")?;
    ensure!(
        refused
            .chain()
            .any(<dyn std::error::Error>::is::<BootStateChanged>),
        "{refused:#}"
    );
    // A boot state goes with a key bound to one alone.
    for descriptor in [any_boot, descriptor(1)] {
        ensure!(
            descriptor
                .inputs(
                    Some(&machine),
                    Some(BootState {
                        pcr: 7,
                        value: [0; 32]
                    })
                )
                .is_err(),
            "{descriptor}"
        );
    }
    Ok(())
}

/// The boot state a key of the mode `host` was made in is remembered with
/// it, and only with such a key.
#[test]
fn the_boot_state_is_remembered_with_the_key() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let made = key(1, None)?;
    let bound = DerivedKey::new(
        made.credential().clone(),
        *made.credential_key(),
        host(KeyType::Ed25519, Policy::Touch),
        made.public().clone(),
        None,
    )?;
    ensure!(bound.boot().is_none());
    let bound = bound.in_boot_state(BootState {
        pcr: 7,
        value: [7; 32],
    })?;
    ensure!(
        made.in_boot_state(BootState {
            pcr: 7,
            value: [7; 32]
        })
        .is_err(),
        "a portable key"
    );
    {
        let mut known = DerivedKeys::remembered_in(file.clone());
        known.add(bound.clone())?;
    }
    let text = std::fs::read_to_string(&file)?;
    ensure!(
        text.contains(&format!(
            "boot-pcr = 7\nboot-state = \"{}\"",
            "07".repeat(32)
        )),
        "{text}"
    );
    let known = DerivedKeys::remembered_in(file.clone());
    let read = known.find(&bound.key_data()).context("not remembered")?;
    ensure!(
        read.boot()
            == Some(BootState {
                pcr: 7,
                value: [7; 32]
            })
    );
    // A test override's PCR is written down as such.
    std::fs::write(&file, text.replace("boot-pcr = 7", "boot-pcr = 16"))?;
    let known = DerivedKeys::remembered_in(file.clone());
    let read = known.find(&bound.key_data()).context("not remembered")?;
    ensure!(read.boot().map(|boot| boot.pcr) == Some(16));
    // Not with a portable key, nor of another length, nor without its PCR
    // or of a PCR there is none of.
    for wrong in [
        text.replace("skagent:v1:host:", "skagent:v1:portable:"),
        text.replace(&"07".repeat(32), &"07".repeat(31)),
        text.replace("boot-pcr = 7\n", ""),
        text.replace("boot-pcr = 7", "boot-pcr = 24"),
        // Only a load adds unverified keys, never a per-host one.
        format!("{text}unverified = true\n"),
    ] {
        std::fs::write(&file, &wrong)?;
        // Not read at all: nothing known. (Whether keys may be added is no
        // test here: the instances above hold the file's lock.)
        let known = DerivedKeys::remembered_in(file.clone());
        ensure!(known.all().is_empty(), "read: {wrong}");
    }
    Ok(())
}

/// A read-only comparison can run next to the agent without creating any
/// state. It distinguishes missing evidence from a changed measurement.
#[test]
fn host_check_reports_observations_not_authorization() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let mut check = skagent::derived::host_check::HostCheck {
        tpm_access: false,
        secure_boot: skagent_tpm::SecureBoot::Unknown,
        pcr: Some([7; 32]),
        log_readable: false,
    };
    ensure!(check.report(&file)?.contains("No active per-host keys"));
    ensure!(std::fs::read_dir(directory.path())?.next().is_none());
    let mut known = DerivedKeys::remembered_in(file.clone());
    let mut add = |byte, mode, boot: Option<BootState>| -> Result<()> {
        let source = key(byte, None)?;
        let derived = DerivedKey::new(
            source.credential().clone(),
            *source.credential_key(),
            Descriptor {
                mode,
                ..descriptor(byte)
            },
            source.public().clone(),
            Some("work".to_owned()),
        )?;
        known.add(match boot {
            Some(boot) => derived.in_boot_state(boot)?,
            None => derived,
        })
    };
    let original = BootState {
        pcr: 7,
        value: [7; 32],
    };
    add(1, Mode::Host, Some(original))?;
    add(
        2,
        Mode::Host,
        Some(BootState {
            pcr: 16,
            ..original
        }),
    )?;
    add(3, Mode::HostAnyBoot, None)?;
    add(4, Mode::Portable, None)?;
    let before = std::fs::read(&file)?;
    let report = check.report(&file)?;
    for observation in [
        "Secure Boot: unknown",
        "PCR 7 matches",
        "test PCR (not compared)",
        "any boot",
        "No keys tested",
    ] {
        ensure!(report.contains(observation), "{report}");
    }
    ensure!(!report.contains(&key(4, None)?.fingerprint()));
    for (pcr, status) in [
        (None, "PCR 7 unavailable"),
        (Some([0; 32]), "PCR 7 unmeasured"),
        (Some([1; 32]), "PCR 7 differs"),
    ] {
        check.pcr = pcr;
        let report = check.report(&file)?;
        ensure!(
            report.contains(status) && !report.contains("PCR 7 matches"),
            "{report}"
        );
    }
    ensure!(std::fs::read(&file)? == before);
    Ok(())
}

/// `skagent ssh new --host-secure-boot`: the type and `host` after the policy and the
/// comment, which agents without per-host keys refuse as more than they
/// read; the type is named for ssh-ed25519 too. The same for
/// `host-any-boot`.
#[test]
fn a_request_for_a_per_host_key_names_its_mode() -> Result<()> {
    for (key_type, mode) in KeyType::ALL
        .into_iter()
        .flat_map(|key_type| [(key_type, Mode::Host), (key_type, Mode::HostAnyBoot)])
    {
        let key = NewKey {
            mode,
            ..NewKey::portable(key_type, Policy::Touch, Some("here"))
        };
        let request = new_request(&key)?;
        ensure!(decode_new_request(&request)? == key);
        let portable = new_request(&NewKey::portable(key_type, Policy::Touch, Some("here")))?;
        ensure!(
            request.starts_with(&portable) && request.len() > portable.len(),
            "{key_type}: the mode isn't after what an older agent reads"
        );
    }
    let with = |extra: &[&str]| -> Result<Vec<u8>> {
        let mut request = new_request(&NewKey::portable(KeyType::Ed25519, Policy::Touch, None))?;
        for text in extra {
            request.extend(u32::try_from(text.len())?.to_be_bytes());
            request.extend(text.as_bytes());
        }
        Ok(request)
    };
    ensure!(decode_new_request(&with(&["ed25519", "host"])?)?.mode == Mode::Host);
    ensure!(decode_new_request(&with(&["ed25519", "host-any-boot"])?)?.mode == Mode::HostAnyBoot);
    for wrong in [
        with(&["ed25519", "portable"])?,
        with(&["mldsa44-ed25519", "portable"])?,
        with(&["ed25519", "machine"])?,
        with(&["ed25519", "host-any"])?,
        with(&["ed25519", "host", "more"])?,
    ] {
        ensure!(decode_new_request(&wrong).is_err(), "accepted {wrong:?}");
    }
    Ok(())
}

/// Creating the credential is asked for in a request of its own form,
/// which agents that don't know the question refuse as more than they read;
/// every other form asks for none.
#[test]
fn creating_the_credential_is_asked_for_or_not_at_all() -> Result<()> {
    for mode in [Mode::Portable, Mode::Host] {
        for key_type in KeyType::ALL {
            let reuse = NewKey {
                mode,
                ..NewKey::portable(key_type, Policy::Unlocked, Some("first"))
            };
            let create = NewKey {
                create_credential: true,
                ..reuse.clone()
            };
            ensure!(decode_new_request(&new_request(&reuse)?)? == reuse);
            ensure!(decode_new_request(&new_request(&create)?)? == create);
            ensure!(new_request(&create)? != new_request(&reuse)?);
        }
    }
    let with = |extra: &[&str]| -> Result<Vec<u8>> {
        let mut request = new_request(&NewKey::portable(KeyType::Ed25519, Policy::Touch, None))?;
        for text in extra {
            request.extend(u32::try_from(text.len())?.to_be_bytes());
            request.extend(text.as_bytes());
        }
        Ok(request)
    };
    ensure!(
        decode_new_request(&with(&["ed25519", "portable", "create-credential"])?)?
            .create_credential
    );
    // Bound to one plug-in by a permit, which only goes with creating.
    let permit = Permit::random()?;
    let bound = NewKey {
        create_credential: true,
        permit: Some(permit.clone()),
        ..NewKey::portable(KeyType::Ed25519, Policy::Touch, Some("bound"))
    };
    ensure!(decode_new_request(&new_request(&bound)?)? == bound);
    ensure!(
        new_request(&NewKey {
            create_credential: false,
            ..bound.clone()
        })
        .is_err(),
        "a permit without creating"
    );
    ensure!(Permit::random()? != permit, "two permits alike");
    for wrong in [
        with(&["ed25519", "portable", "create"])?,
        with(&["ed25519", "portable", ""])?,
        with(&["ed25519", "machine", "create-credential"])?,
        with(&["ed25519", "portable", "create-credential", "0123"])?,
        with(&[
            "ed25519",
            "portable",
            "create-credential",
            &Permit::random()?.to_string(),
            "more",
        ])?,
    ] {
        ensure!(decode_new_request(&wrong).is_err(), "accepted {wrong:?}");
    }
    Ok(())
}

/// The reply to a request for a new key: its line, or the security key that
/// holds no credential where creating one wasn't asked for.
#[test]
fn a_reply_says_which_security_key_holds_no_credential() -> Result<()> {
    let line = key(1, Some("first"))?.line()?;
    ensure!(decode_new_key_reply(&new_reply(&line)?)? == Ok(line.clone()));
    let missing = NoCredential {
        security_key: "work key".to_owned(),
        permit: Permit::random()?,
    };
    ensure!(
        decode_new_key_reply(&no_credential_reply(&missing)?)?
            == Err(NotMade::NoCredential(missing.clone()))
    );
    for reason in [
        skagent_tpm::NoSecureBoot::Off,
        skagent_tpm::NoSecureBoot::Unknown,
        skagent_tpm::NoSecureBoot::Unmeasured { pcr: 16 },
    ] {
        let refusal = no_secure_boot_reply(reason)?;
        ensure!(decode_new_key_reply(&refusal)? == Err(NotMade::Boot(reason)));
        let error = decode_recover_reply(&refusal)
            .err()
            .context("recovered without Secure Boot")?;
        ensure!(skagent::errors::find::<skagent_tpm::NoSecureBoot>(&error) == Some(&reason));
    }
    ensure!(decode_recover_reply(&new_reply(&line)?)? == line);
    ensure!(decode_recover_reply(&no_credential_reply(&missing)?).is_err());
    ensure!(
        !format!("{missing:?}").contains(&missing.permit.to_string()),
        "the permit in Debug"
    );
    for wrong in [
        no_credential_reply(&NoCredential {
            security_key: "x".repeat(MAX_COMMENT_BYTES + 1),
            permit: Permit::random()?,
        })?,
        encode(&["unmeasured-pcr", "24"])?,
        encode(&["unknown-secure-boot", "extra"])?,
        encode(&["need-public-key"])?,
        encode(&["different-public-key"])?,
        // A permit that isn't one.
        encode(&["no-credential", "work key", "0123"])?,
        new_reply("not a key line")?,
        unlock_reply(UnlockReply {
            seconds: 1,
            now: true,
        })?,
    ] {
        ensure!(decode_new_key_reply(&wrong).is_err(), "accepted {wrong:?}");
    }
    Ok(())
}

/// `texts` as the messages of `skagent ssh` encode them: version 2, each
/// with its length.
fn encode(texts: &[&str]) -> Result<Vec<u8>> {
    let mut bytes = vec![2_u8];
    for text in texts {
        bytes.extend(u32::try_from(text.len())?.to_be_bytes());
        bytes.extend(text.as_bytes());
    }
    Ok(bytes)
}

/// A post-quantum key of seed `byte` and `policy`, its descriptor's id
/// `byte`s, with `comment`.
fn post_quantum_key(byte: u8, policy: Policy, comment: Option<&str>) -> Result<DerivedKey> {
    DerivedKey::new(
        SshCredential::new(vec![9; 32])?,
        [8; 32],
        Descriptor {
            key_type: KeyType::MlDsa44Ed25519,
            policy,
            ..descriptor(byte)
        },
        post_quantum_seed(&[byte; 32])?.public_key()?,
        comment.map(str::to_owned),
    )
}

/// A post-quantum key's line, as `skagent ssh new` prints it and `skagent
/// ssh recover` takes it back, the longest one included; its key and its
/// descriptor are of one type.
#[test]
fn a_post_quantum_key_line_reads_back() -> Result<()> {
    let pq = post_quantum_key(1, Policy::Touch, Some("work laptop"))?;
    let line = pq.line()?;
    ensure!(line.starts_with("ssh-mldsa44-ed25519 AAAA"));
    ensure!(line.contains(" skagent:v1:portable:touch:mldsa44-ed25519:"));
    ensure!(decode_new_reply(&new_reply(&line)?)? == line);
    ensure!(
        decode_recover_request(&recover_request(&line)?)?
            == Recovery {
                descriptor: *pq.descriptor(),
                public: Some(pq.public().clone()),
                comment: Some("work laptop".to_owned()),
            }
    );
    // 1848 bytes before its comment, as the review counted; the longest
    // line is a recovery's to take.
    let bare = post_quantum_key(1, Policy::Touch, None)?.line()?;
    let (key_part, _) = bare.rsplit_once(' ').context("no comment")?;
    ensure!(key_part.len() == 1848, "{} bytes", key_part.len());
    let longest = post_quantum_key(1, Policy::UnlockedDetached, Some(&"x".repeat(256)))?.line()?;
    ensure!(longest.len() <= MAX_RECOVERY_BYTES);
    ensure!(
        decode_recover_request(&recover_request(&longest)?)?
            .public
            .is_some()
    );
    ensure!(decode_unlock_request(&unlock_request(Some(&longest))?)? == longest);

    // A key of one type with the other's descriptor is no derived key.
    let classic = key(1, Some("work laptop"))?;
    let swapped = [
        format!(
            "{} {}",
            line.split(' ').take(2).collect::<Vec<_>>().join(" "),
            classic.comment()
        ),
        format!(
            "{} {}",
            classic
                .line()?
                .split(' ')
                .take(2)
                .collect::<Vec<_>>()
                .join(" "),
            pq.comment()
        ),
    ];
    for wrong in &swapped {
        ensure!(
            skagent::derived::descriptor::check_line(wrong).is_err(),
            "took {wrong}"
        );
        ensure!(wrong.parse::<Recovery>().is_err(), "recovers {wrong}");
    }
    ensure!(
        DerivedKey::new(
            classic.credential().clone(),
            *classic.credential_key(),
            *pq.descriptor(),
            classic.public().clone(),
            None
        )
        .is_err(),
        "an ssh-ed25519 key with a post-quantum descriptor"
    );
    Ok(())
}

/// `skagent ssh new --type`: an `ssh-ed25519` key's request is the one
/// agents knew before there were types, another type's has it after, which
/// such an agent refuses as a message with more after it.
#[test]
fn a_request_for_a_new_key_names_its_type_unless_ssh_ed25519() -> Result<()> {
    let post_quantum = new_request(&NewKey::portable(
        KeyType::MlDsa44Ed25519,
        Policy::Unlocked,
        Some("pq"),
    ))?;
    ensure!(
        decode_new_request(&post_quantum)?
            == NewKey::portable(KeyType::MlDsa44Ed25519, Policy::Unlocked, Some("pq"))
    );
    let classic = new_request(&NewKey::portable(
        KeyType::Ed25519,
        Policy::Unlocked,
        Some("pq"),
    ))?;
    ensure!(
        post_quantum.starts_with(&classic) && post_quantum.len() > classic.len(),
        "the type isn't after what an older agent reads"
    );
    // The type as a third string, only for another type; nothing after it.
    let with = |extra: &[&str]| -> Result<Vec<u8>> {
        let mut request = classic.clone();
        for text in extra {
            request.extend(u32::try_from(text.len())?.to_be_bytes());
            request.extend(text.as_bytes());
        }
        Ok(request)
    };
    ensure!(decode_new_request(&with(&["mldsa44-ed25519"])?)?.key_type == KeyType::MlDsa44Ed25519);
    for wrong in [
        with(&["ed25519"])?,
        with(&["mldsa65-ed448"])?,
        with(&[""])?,
        with(&["mldsa44-ed25519", "more"])?,
    ] {
        ensure!(decode_new_request(&wrong).is_err(), "accepted {wrong:?}");
    }
    Ok(())
}

/// Post-quantum keys are remembered like the others, next to them.
#[test]
fn post_quantum_keys_are_remembered() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let mut known = DerivedKeys::remembered_in(file.clone());
    known.add(key(1, None)?)?;
    known.add(post_quantum_key(2, Policy::Unlocked, Some("pq"))?)?;
    // The same id as an ssh-ed25519 key's is another descriptor.
    known.add(post_quantum_key(1, Policy::Touch, None)?)?;
    drop(known);
    let known = DerivedKeys::remembered_in(file.clone());
    ensure!(
        known.all()
            == [
                key(1, None)?,
                post_quantum_key(2, Policy::Unlocked, Some("pq"))?,
                post_quantum_key(1, Policy::Touch, None)?
            ]
    );
    let pq = post_quantum_key(2, Policy::Unlocked, Some("pq"))?;
    ensure!(known.find(&pq.key_data()) == Some(&pq));
    ensure!(known.named(&pq.fingerprint())? == &pq);
    ensure!(known.named(&pq.line()?)? == &pq);
    // A file whose key isn't of its descriptor's type isn't read.
    let text = std::fs::read_to_string(&file)?;
    let key_part = |line: String| line.split(' ').take(2).collect::<Vec<_>>().join(" ");
    let (classic_public, pq_public) = (key_part(key(1, None)?.line()?), key_part(pq.line()?));
    ensure!(
        text.contains(&pq_public),
        "the file doesn't hold the key as its line does"
    );
    let broken = directory.path().join("broken.toml");
    std::fs::write(&broken, text.replacen(&pq_public, &classic_public, 1))?;
    let refused = DerivedKeys::remembered_in(broken);
    ensure!(refused.all().is_empty() && refused.check_room().is_err());
    Ok(())
}

/// Fingerprints computed separately with Python HMAC and OpenSSL 3.5.9
/// from the stand-in TPM, an all-zero id and a test `CredRandom` of 32 ones.
#[test]
fn mldsa87_keys_match_independent_public_keys() -> Result<()> {
    use hmac::{KeyInit as _, Mac as _};
    for (mode, expected) in [
        (
            Mode::Portable,
            [
                "bPJvip1EfZWuiH3Sa1prozr1NRIkQ+Ro/JqaLmejqI8",
                "jI3tTJ6qDBiBme/oFPRjDVmINOH6k13Etwz/pEIVses",
                "CKo46o4ygGDb1b+TZ/m4Y1XZFTWIC9ZiLGwX4gq7K/c",
            ],
        ),
        (
            Mode::Host,
            [
                "FJ2WmO+jQF+8XyQExTzzrs8LcILMTTtZvGHFL3Op6TU",
                "kd+NSyzLvlueN1rlGF5ZiH255rjsDGNIY/dCgoGWQh4",
                "F2ElQSQAh7IKU0D2sCzjNVDRBKYTOPjxAz5N1OOabIA",
            ],
        ),
        (
            Mode::HostAnyBoot,
            [
                "MKXQ5VS12ElUVaPkqoYEK0sv5wj0jB6QijkukqOoJ0I",
                "YKaWybYX7XO2i0LQxINVtgEomFEZXj0q/6alI9WNHNs",
                "72qmuZTFWNwRoPNk9nKjLcBFpuKNoZimoiHYww4Qhrk",
            ],
        ),
    ] {
        for (policy, fingerprint) in Policy::ALL.into_iter().zip(expected) {
            let descriptor = Descriptor {
                mode,
                ..host(KeyType::MlDsa87P384, policy)
            };
            let inputs = descriptor.inputs(Some(&StandIn), None)?;
            let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&[1; 32])?;
            mac.update(inputs.salt.as_slice());
            let answer = SecretBuffer::from_slice(&mac.finalize().into_bytes())?;
            let seed = DerivedSeed::derive(descriptor.key_type, &answer, inputs.mix.as_ref())?;
            let public = seed.public_key()?;
            ensure!(descriptor.shown_kind().post_quantum);
            ensure!(
                public.fingerprint(HashAlg::Sha256).to_string() == format!("SHA256:{fingerprint}"),
                "{descriptor}"
            );
            let signature = seed.sign(b"test")?;
            public.verify(b"test", &signature)?;
            ensure!(signature != seed.sign(b"test")?);
        }
    }
    Ok(())
}

fn large_key(byte: u8, mode: Mode) -> Result<DerivedKey> {
    let kind = KeyType::MlDsa87P384;
    let seed = DerivedSeed::from_device_output(kind, &SecretBuffer::from_slice(&[byte; 32])?)?;
    DerivedKey::new(
        SshCredential::new(vec![9; 32])?,
        [8; 32],
        Descriptor {
            mode,
            key_type: kind,
            policy: Policy::UnlockedDetached,
            ..descriptor(byte)
        },
        seed.public_key()?,
        Some("x".repeat(MAX_COMMENT_BYTES)),
    )
}

#[test]
fn the_largest_key_takes_all_a_key_may_of_a_listing() -> Result<()> {
    let largest = large_key(1, Mode::HostAnyBoot)?;
    let line = largest.line()?;
    ensure!(line.len() == 3987);
    ensure!(
        decode_recover_request(&recover_request(&line)?)?
            .public
            .as_ref()
            == Some(largest.public())
    );
    ensure!(decode_new_reply(&new_reply(&line)?)? == line);
    ensure!(decode_unlock_request(&unlock_request(Some(&line))?)? == line);
    ensure!(
        largest.listed_bytes() == MAX_IDENTITY_BYTES,
        "{} bytes",
        largest.listed_bytes()
    );
    ensure!(key(1, Some(&"x".repeat(MAX_COMMENT_BYTES)))?.listed_bytes() < MAX_IDENTITY_BYTES);
    Ok(())
}

fn only_small_fits(known: &DerivedKeys, large: &DerivedKey, small: &DerivedKey) -> Result<()> {
    let configured = [large, small].map(|key| skagent::config::ConfiguredDerived {
        fingerprint: key.fingerprint(),
        descriptor: *key.descriptor(),
        public: key.key_data(),
        comment: key.user_comment().map(str::to_owned),
        security_key: None,
    });
    let fitting = known.configured_additions(
        &configured,
        &SshCredential::new(vec![9; 32])?,
        [8; 32],
        |_| true,
    )?;
    ensure!(matches!(fitting.as_slice(), [one] if one.public() == small.public()));
    Ok(())
}

/// The known derived keys always fit into a listing ssh reads: the key
/// that wouldn't isn't made, recovered or added, and room comes back with a
/// removal. A file of more than fits, from before, is read whole.
#[test]
fn derived_keys_keep_to_what_a_listing_can_hold() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let mut known = DerivedKeys::remembered_in(file.clone());
    // The largest portable keys: only these can be loaded by configuration.
    let largest = |byte| large_key(byte, Mode::Portable);
    let mut byte = 0_u8;
    while known.check_room().is_ok() {
        byte = byte.checked_add(1).context("room for every byte")?;
        known.add(largest(byte)?)?;
    }
    let listed: usize = known.all().iter().map(DerivedKey::listed_bytes).sum();
    ensure!(listed <= MAX_LISTED_BYTES, "{listed} bytes");
    ensure!(
        listed + MAX_IDENTITY_BYTES > MAX_LISTED_BYTES,
        "room was left"
    );
    let next = byte.checked_add(1).context("a byte for the next key")?;
    let over = largest(next)?;
    ensure!(
        known
            .check_new(over.descriptor(), over.user_comment())
            .is_err()
    );
    let small = key(next, None)?;
    known.check_new(small.descriptor(), small.user_comment())?;
    only_small_fits(&known, &over, &small)?;
    known.add_all(vec![small.clone()])?;
    ensure!(known.remove(&small.key_data())?.is_some());
    let refused = known.add(over);
    ensure!(
        refused.is_err_and(|error| format!("{error:#}").contains("wouldn't fit into the listing")),
        "a key over the listing's room"
    );
    // A removal makes room, which another key takes; the removed one isn't
    // recovered beyond it.
    let last = largest(byte)?;
    ensure!(known.remove(&last.key_data())?.is_some());
    ensure!(known.check_room().is_ok());
    // A load adds what the configuration names as far as it fits: one.
    let after = next.checked_add(1).context("a byte after the next")?;
    let configured = [next, after]
        .into_iter()
        .map(|byte| {
            let key = largest(byte)?;
            Ok(skagent::config::ConfiguredDerived {
                fingerprint: key.fingerprint(),
                descriptor: *key.descriptor(),
                public: key.public().clone(),
                comment: key.user_comment().map(str::to_owned),
                security_key: None,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let additions = known.configured_additions(
        &configured,
        &SshCredential::new(vec![9; 32])?,
        [8; 32],
        |_| true,
    )?;
    ensure!(
        additions.len() == 1,
        "{} configured keys added",
        additions.len()
    );
    known.add(largest(next)?)?;
    ensure!(
        known.recover(last.descriptor()).is_err(),
        "recovered beyond the room"
    );
    drop(known);

    // More than fits, written before: read whole.
    let text = std::fs::read_to_string(&file)?;
    let more = directory.path().join("more.toml");
    let mut extra = DerivedKeys::remembered_in(more.clone());
    for extra_byte in 200..=210_u8 {
        extra.add(post_quantum_key(extra_byte, Policy::Unlocked, None)?)?;
    }
    drop(extra);
    let extra_text = std::fs::read_to_string(&more)?;
    let entries = extra_text.find("[[key]]").context("no key in the file")?;
    let combined = directory.path().join("combined.toml");
    std::fs::write(
        &combined,
        format!("{text}{}", extra_text.get(entries..).unwrap_or_default()),
    )?;
    let read = DerivedKeys::remembered_in(combined);
    ensure!(
        read.all().len() == usize::from(byte) + 11,
        "{} keys read",
        read.all().len()
    );
    ensure!(
        read.check_room().is_err(),
        "room in a file over the listing's"
    );
    Ok(())
}

/// `key(byte)`, derived from the same credential with another public key
/// for it.
fn key_with_credential_key(byte: u8, credential_key: u8) -> Result<DerivedKey> {
    let mine = key(byte, None)?;
    DerivedKey::new(
        mine.credential().clone(),
        [credential_key; 32],
        descriptor(byte),
        mine.public().clone(),
        None,
    )
}

/// A credential has one public key: every key derived from it is checked
/// against it, in memory and in the file.
#[test]
fn a_credential_has_one_public_key() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let mut known = DerivedKeys::remembered_in(file.clone());
    known.add(key(1, None)?)?;
    ensure!(known.credential_key_of(key(1, None)?.credential()) == Some([8; 32]));
    ensure!(
        known.add(key_with_credential_key(2, 7)?).is_err(),
        "a second public key for the credential"
    );
    ensure!(known.all().len() == 1);
    ensure!(known.credentials().len() == 1);
    known.add(key(2, None)?)?;
    ensure!(known.credentials().len() == 1, "a credential twice");

    // A file that says otherwise isn't one skagent wrote: it is kept as it
    // is, and nothing is added until it is fixed.
    let text = std::fs::read_to_string(&file)?;
    let tampered = text.replacen(&"08".repeat(32), &"07".repeat(32), 1);
    ensure!(tampered != text);
    drop(known);
    std::fs::write(&file, &tampered)?;
    let mut reread = DerivedKeys::remembered_in(file.clone());
    ensure!(reread.all().is_empty());
    ensure!(reread.check_room().is_err());
    ensure!(reread.add(key(3, None)?).is_err());
    ensure!(
        std::fs::read_to_string(&file)? == tampered,
        "the file changed"
    );
    Ok(())
}

/// The file recovers keys nothing else can: one that can't be read is
/// never replaced, and a key that can't be written down isn't made.
#[test]
fn the_file_is_never_replaced_and_a_key_not_written_down_is_not_made() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    std::fs::write(&file, "[[key]]\nnot = \"what skagent writes\"\n")?;
    let mut unreadable = DerivedKeys::remembered_in(file.clone());
    let refused = unreadable
        .check_room()
        .err()
        .context("room in an unreadable store")?;
    ensure!(
        format!("{refused:#}").contains("ssh.toml can't be read"),
        "{refused:#}"
    );
    ensure!(unreadable.add(key(1, None)?).is_err());
    ensure!(std::fs::read_to_string(&file)? == "[[key]]\nnot = \"what skagent writes\"\n");

    // Where the file goes, a directory: nothing is known that isn't
    // written down.
    let unwritable = directory.path().join("state").join("ssh.toml");
    let mut known = DerivedKeys::remembered_in(unwritable.clone());
    std::fs::create_dir(&unwritable)?;
    let failed = known.add(key(1, None)?).err().context("added unwritten")?;
    ensure!(
        format!("{failed:#}").contains("recording the new derived key")
            && !skagent::errors::has::<skagent::state_files::DurabilityUnknown>(&failed),
        "{failed:#}"
    );
    ensure!(known.all().is_empty());
    Ok(())
}

/// There is room for so many keys, and a request knows before it asks a
/// security key anything.
#[test]
fn a_full_store_says_so_before_a_key_is_made() -> Result<()> {
    let mut known = DerivedKeys::in_memory_for_tests();
    for index in 0..skagent::derived::store::MAX_KEYS {
        let [low, high, ..] = u32::try_from(index)?.to_le_bytes();
        let mut seed = [0; 32];
        seed[..2].copy_from_slice(&[low, high.saturating_add(1)]);
        let mut id = [0; 16];
        id[..2].copy_from_slice(&[low, high]);
        known.add(DerivedKey::new(
            SshCredential::new(vec![9; 32])?,
            [8; 32],
            Descriptor {
                id: DerivationId::from(id),
                ..descriptor(0)
            },
            KeyData::Ed25519(Ed25519Keypair::from_seed(&seed).public),
            None,
        )?)?;
    }
    ensure!(known.check_room().is_err());
    ensure!(known.add(key(1, None)?).is_err());
    Ok(())
}

/// Of what a security key lists, the credential a new key is derived from:
/// none of several, and one known only with the public key known for it.
#[test]
fn a_new_key_takes_the_one_credential_listed_with_the_key_known() -> Result<()> {
    let one = (SshCredential::new(vec![9; 32])?, [8; 32]);
    let other = (SshCredential::new(vec![10; 32])?, [8; 32]);
    ensure!(listed_credential(Vec::new(), &[])?.is_none());
    ensure!(listed_credential(vec![one.clone()], &[])? == Some(one.clone()));
    ensure!(listed_credential(vec![one.clone()], std::slice::from_ref(&one))? == Some(one.clone()));
    ensure!(
        listed_credential(vec![one.clone()], std::slice::from_ref(&other))? == Some(one.clone())
    );
    ensure!(
        listed_credential(vec![one.clone(), other.clone()], &[]).is_err(),
        "one of several taken"
    );
    let changed = (one.0.clone(), [7; 32]);
    ensure!(
        listed_credential(vec![changed], &[one]).is_err(),
        "a known credential with another public key"
    );
    Ok(())
}

/// A comment is shown as it is: nothing in it may hide or reorder text.
#[test]
fn a_comment_hides_nothing() -> Result<()> {
    for hidden in [
        "a\u{202e}b",
        "a\u{2066}b",
        "a\u{200b}b",
        "a\u{2028}b",
        "a\u{00ad}b",
        "a\tb",
    ] {
        ensure!(
            new_request(&NewKey::portable(
                KeyType::Ed25519,
                Policy::Touch,
                Some(hidden)
            ))
            .is_err(),
            "a comment with {hidden:?}"
        );
    }
    ensure!(
        new_request(&NewKey::portable(
            KeyType::Ed25519,
            Policy::Touch,
            Some("Ünïcødé ✓ laptop")
        ))
        .is_ok()
    );
    // A key line's reader drops whitespace at its end: the line has to read
    // back as written.
    for spaced in ["work ", " work", "work\u{a0}", "\u{2003}work", " "] {
        ensure!(
            new_request(&NewKey::portable(
                KeyType::Ed25519,
                Policy::Touch,
                Some(spaced)
            ))
            .is_err(),
            "a comment {spaced:?}"
        );
        ensure!(
            key(1, Some(spaced)).is_err(),
            "a key with the comment {spaced:?}"
        );
    }
    let inner = key(1, Some("work  laptop"))?;
    ensure!(decode_new_reply(&new_reply(&inner.line()?)?)? == inner.line()?);
    Ok(())
}

/// `skagent ssh recover` takes a descriptor, or a public key line with one
/// whose key is checked too.
#[test]
fn a_recovery_names_its_key_by_descriptor_or_line() -> Result<()> {
    let known = key(1, Some("work laptop"))?;
    let by_descriptor = format!("skagent:v1:portable:touch:{}", "01".repeat(16));
    ensure!(
        decode_recover_request(&recover_request(&by_descriptor)?)?
            == Recovery {
                descriptor: descriptor(1),
                public: None,
                comment: None,
            }
    );
    ensure!(
        decode_recover_request(&recover_request(&known.line()?)?)?
            == Recovery {
                descriptor: descriptor(1),
                public: Some(known.public().clone()),
                comment: Some("work laptop".to_owned()),
            }
    );
    for wrong in [
        "skagent:v1:portable:touch:01".to_owned(),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA no-descriptor".to_owned(),
        String::new(),
        format!("{by_descriptor} {}", "x".repeat(2000)),
    ] {
        ensure!(recover_request(&wrong).is_err(), "took {wrong:?}");
    }
    Ok(())
}

/// A removed key stays in the file, marked, until it is recovered; it
/// still counts for its credential's public key.
#[test]
fn a_removed_key_is_kept_until_it_is_recovered() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let mut known = DerivedKeys::remembered_in(file.clone());
    known.add(key(1, Some("one"))?)?;
    known.add(key(2, None)?)?;
    let one = key(1, Some("one"))?;
    ensure!(known.remove(&one.key_data())? == Some(one.clone()));
    ensure!(known.remove(&one.key_data())?.is_none(), "removed twice");
    ensure!(known.all() == [key(2, None)?] && known.removed() == [one.clone()]);
    ensure!(std::fs::read_to_string(&file)?.contains("removed = true"));
    // Across a restart.
    drop(known);
    let mut known = DerivedKeys::remembered_in(file.clone());
    ensure!(known.all() == [key(2, None)?] && known.removed() == [one.clone()]);
    // Not added again as new, and its credential keeps its public key.
    ensure!(known.add(one.clone()).is_err());
    ensure!(known.add(key_with_credential_key(3, 7)?).is_err());
    // Back, once.
    ensure!(known.recover(&descriptor(1))? == Some(one.clone()));
    ensure!(known.recover(&descriptor(1))?.is_none());
    ensure!(known.all() == [key(2, None)?, one.clone()] && known.removed().is_empty());
    // All of them.
    ensure!(known.remove_all()?.len() == 2);
    ensure!(known.all().is_empty() && known.removed().len() == 2);
    drop(known);
    let restarted = DerivedKeys::remembered_in(file.clone());
    ensure!(restarted.all().is_empty() && restarted.removed().len() == 2);

    // A removal that can't be written down doesn't happen.
    let parent = directory.path().join("state");
    let mut known = DerivedKeys::remembered_in(parent.join("ssh.toml"));
    known.add(key(1, None)?)?;
    std::fs::remove_dir_all(&parent)?;
    std::fs::write(&parent, "")?;
    ensure!(known.remove(&key(1, None)?.key_data()).is_err());
    ensure!(known.remove_all().is_err());
    ensure!(known.all() == [key(1, None)?] && known.removed().is_empty());
    Ok(())
}

/// A failed directory sync is not a rollback: don't publish or overwrite
/// the unacknowledged addition, and reconcile from the file at restart.
#[test]
fn a_slow_commit_keeps_its_order_without_stalling_the_only_worker() -> Result<()> {
    fn slow_sync(directory: &std::fs::File) -> std::io::Result<()> {
        // Force another task to run *during* sync, not before or afterwards.
        let (sent, received) = std::sync::mpsc::channel();
        drop(tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _gone = sent.send(());
        }));
        received
            .recv_timeout(std::time::Duration::from_secs(3))
            .map_err(std::io::Error::other)?;
        directory.sync_all()
    }
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let mut store = DerivedKeys::remembered_in(file.clone());
    store.directory_sync_for_tests(slow_sync);
    let runtime = skagent::state_files::runtime_builder()
        .worker_threads(1)
        .build()?;
    let work = runtime.spawn(async move {
        store.add(key(1, None)?)?;
        store.add(key(2, None)?)?;
        Ok::<_, anyhow::Error>(())
    });
    runtime.block_on(work)??;
    ensure!(DerivedKeys::remembered_in(file).all() == [key(1, None)?, key(2, None)?]);
    Ok(())
}

#[test]
fn a_visible_but_unsynced_change_freezes_writes() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let mut store = DerivedKeys::remembered_in(file.clone());
    store.add(key(1, None)?)?;
    store.fail_directory_sync_for_tests();
    let error = store
        .add(key(2, None)?)
        .err()
        .context("missing sync error")?;
    ensure!(skagent::errors::has::<
        skagent::state_files::DurabilityUnknown,
    >(&error));
    ensure!(store.all() == [key(1, None)?]);
    ensure!(!store.owns_file() && store.check_room().is_err());
    ensure!(store.health() == skagent::state_files::Health::Uncertain);
    let visible = std::fs::read(&file)?;
    ensure!(store.remove_all().is_err());
    ensure!(std::fs::read(&file)? == visible);
    drop(store);
    let mut restarted = DerivedKeys::remembered_in(file);
    ensure!(restarted.all() == [key(1, None)?, key(2, None)?]);
    ensure!(restarted.health() == skagent::state_files::Health::Ready);
    restarted.add(key(3, None)?)?;
    Ok(())
}

/// One agent at a time changes the file: a second one reading it signs
/// with its keys and changes nothing, so neither's keys are lost to the
/// other's write.
#[test]
fn one_agent_at_a_time_changes_the_file() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let mut first = DerivedKeys::remembered_in(file.clone());
    let mut second = DerivedKeys::remembered_in(file.clone());
    first.add(key(1, None)?)?;
    let refused = second.add(key(2, None)?).err().context("two writers")?;
    ensure!(
        format!("{refused:#}").contains("another skagent holds"),
        "{refused:#}"
    );
    ensure!(second.check_room().is_err() && second.remove_all().is_ok());
    // Once the first is gone, the next agent has it all.
    drop((first, second));
    let mut next = DerivedKeys::remembered_in(file.clone());
    ensure!(next.all() == [key(1, None)?]);
    next.add(key(2, None)?)?;
    // A second agent knows the keys from the file, to sign with.
    let reader = DerivedKeys::remembered_in(file);
    ensure!(reader.all() == [key(1, None)?, key(2, None)?]);
    Ok(())
}

/// A file changed while the agent runs (restored from a backup, edited) is
/// never written over: what the agent writes is only ever a change of what
/// it read.
#[test]
fn a_file_changed_under_the_agent_is_kept() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let mut known = DerivedKeys::remembered_in(file.clone());
    known.add(key(1, None)?)?;
    let edited = format!("{}# kept\n", std::fs::read_to_string(&file)?);
    std::fs::write(&file, &edited)?;
    let refused = known.add(key(2, None)?).err().context("written over")?;
    ensure!(
        format!("{refused:#}").contains("changed since"),
        "{refused:#}"
    );
    ensure!(known.remove(&key(1, None)?.key_data()).is_err());
    ensure!(std::fs::read_to_string(&file)? == edited);
    ensure!(known.all() == [key(1, None)?]);
    // A file that appeared since the agent found none, too.
    let other = directory.path().join("other").join("ssh.toml");
    let mut empty = DerivedKeys::remembered_in(other.clone());
    std::fs::write(&other, &edited)?;
    ensure!(empty.add(key(3, None)?).is_err());
    ensure!(std::fs::read_to_string(&other)? == edited);
    Ok(())
}

/// A file of a format this skagent doesn't know, from a newer one, is kept
/// as it is, and no key is made: it may hold keys this one can't read.
#[test]
fn a_file_of_a_newer_format_is_kept() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let newer = "version = 2\n\n[[key]]\nsomething-new = true\n";
    std::fs::write(&file, newer)?;
    let mut known = DerivedKeys::remembered_in(file.clone());
    ensure!(known.all().is_empty() && known.check_room().is_err());
    ensure!(known.add(key(1, None)?).is_err());
    ensure!(std::fs::read_to_string(&file)? == newer);
    Ok(())
}

/// An agent with no place for the file makes no key: one that isn't
/// written down is lost with the agent.
#[test]
fn without_a_place_for_the_file_no_key_is_made() -> Result<()> {
    let mut nowhere = DerivedKeys::unavailable("no state directory".to_owned());
    let refused = nowhere.check_room().err().context("room without a file")?;
    ensure!(format!("{refused:#}").contains("no state directory"));
    ensure!(nowhere.add(key(1, None)?).is_err() && nowhere.all().is_empty());
    Ok(())
}

/// A key to unlock is named by its fingerprint, its descriptor or its line,
/// or left out where one known key unlocks.
#[test]
fn a_key_to_unlock_is_named_or_the_only_one() -> Result<()> {
    let unlocking = |byte| -> Result<DerivedKey> {
        let touch = key(byte, None)?;
        DerivedKey::new(
            touch.credential().clone(),
            *touch.credential_key(),
            Descriptor {
                policy: Policy::Unlocked,
                ..descriptor(byte)
            },
            touch.public().clone(),
            None,
        )
    };
    let mut known = DerivedKeys::in_memory_for_tests();
    ensure!(known.named("").is_err(), "no key, and one named");
    known.add(key(1, None)?)?;
    ensure!(known.named("").is_err(), "a touch key unlocks");
    known.add(unlocking(2)?)?;
    let two = unlocking(2)?;
    ensure!(known.named("")? == &two);
    ensure!(known.named(&two.fingerprint())? == &two);
    ensure!(known.named(&two.descriptor().to_string())? == &two);
    ensure!(known.named(&two.line()?)? == &two);
    // The touch key, named, is found; whether it unlocks is the agent's.
    ensure!(known.named(&key(1, None)?.fingerprint())? == &key(1, None)?);
    // A line whose key isn't its descriptor's, and keys not known.
    let mixed = format!(
        "{} {}",
        key(1, None)?
            .line()?
            .split(' ')
            .take(2)
            .collect::<Vec<_>>()
            .join(" "),
        two.descriptor()
    );
    ensure!(known.named(&mixed).is_err());
    ensure!(known.named(&key(3, None)?.fingerprint()).is_err());
    ensure!(known.named(&descriptor(4).to_string()).is_err());
    known.add(unlocking(5)?)?;
    ensure!(known.named("").is_err(), "one of several taken");
    Ok(())
}

#[test]
fn the_messages_of_ssh_unlock_are_read_strictly() -> Result<()> {
    ensure!(decode_unlock_request(&unlock_request(Some(" SHA256:x "))?)? == "SHA256:x");
    ensure!(decode_unlock_request(&unlock_request(None)?)?.is_empty());
    ensure!(unlock_request(Some(&"x".repeat(MAX_RECOVERY_BYTES))).is_ok());
    ensure!(unlock_request(Some(&"x".repeat(MAX_RECOVERY_BYTES + 1))).is_err());
    for reply in [
        UnlockReply {
            seconds: 28_800,
            now: true,
        },
        UnlockReply {
            seconds: 0,
            now: false,
        },
    ] {
        ensure!(decode_unlock_reply(&unlock_reply(reply)?)? == reply);
    }
    let mut trailing = unlock_reply(UnlockReply {
        seconds: 1,
        now: true,
    })?;
    trailing.push(0);
    ensure!(decode_unlock_reply(&trailing).is_err());
    ensure!(
        decode_unlock_reply(&new_reply("12")?).is_err(),
        "one string for two"
    );
    Ok(())
}

#[test]
fn a_full_line_disambiguates_two_credentials_even_after_removal() -> Result<()> {
    let a = key(1, None)?;
    let b = DerivedKey::new(
        SshCredential::new(vec![10; 32])?,
        [11; 32],
        *a.descriptor(),
        key(2, None)?.key_data(),
        None,
    )?;
    for (first, second) in [(&a, &b), (&b, &a)] {
        let mut keys = DerivedKeys::in_memory_for_tests();
        keys.add(first.clone())?;
        keys.add(second.clone())?;
        let name = second.line()?;
        let recovery = name.parse()?;
        ensure!(keys.named(&name)? == second);
        ensure!(keys.named(&second.descriptor().to_string()).is_err());
        keys.remove(second.public())?;
        ensure!(keys.recover(second.descriptor()).is_err());
        ensure!(keys.recover_named(&recovery)?.as_ref() == Some(second));
        keys.remove_all()?;
        ensure!(keys.recover(second.descriptor()).is_err());
        ensure!(keys.recover_named(&recovery)?.as_ref() == Some(second));
        ensure!(keys.removed() == std::slice::from_ref(first));
    }
    Ok(())
}

/// The key of seed `byte`, as the configuration names it.
fn configured(byte: u8, security_key: Option<&str>) -> Result<skagent::config::ConfiguredDerived> {
    let key = key(byte, Some("from the configuration"))?;
    Ok(skagent::config::ConfiguredDerived {
        fingerprint: key.fingerprint(),
        descriptor: *key.descriptor(),
        public: key.public().clone(),
        comment: key.user_comment().map(str::to_owned),
        security_key: security_key.map(str::to_owned),
    })
}

/// Which keys of the configuration a load adds: unverified, derived from
/// the credential the security key holds, never one the file holds or
/// held, only on the security key it names, and no more than fit.
#[test]
fn a_load_adds_the_configured_keys_this_machine_doesnt_know() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let mut known = DerivedKeys::remembered_in(directory.path().join("ssh.toml"));
    known.add(key(1, None)?)?;
    known.add(key(2, None)?)?;
    ensure!(known.remove(&key(2, None)?.key_data())?.is_some());
    let credential = (SshCredential::new(vec![9; 32])?, [8; 32]);
    let on_desk = |named: &str| named == "12345678";
    let names = [
        configured(1, None)?,               // known
        configured(2, None)?,               // removed
        configured(3, None)?,               // added
        configured(4, Some("12345678"))?,   // on this one: added
        configured(5, Some("23456789"))?,   // on another one
        configured(6, Some("pairing-00"))?, // on another one
    ];
    let adding = known.configured_additions(&names, &credential.0, credential.1, on_desk)?;
    let fingerprints: Vec<String> = adding.iter().map(DerivedKey::fingerprint).collect();
    ensure!(
        fingerprints == [key(3, None)?.fingerprint(), key(4, None)?.fingerprint()],
        "{fingerprints:?}"
    );
    ensure!(adding.iter().all(|key| !key.verified()));
    ensure!(adding.iter().all(|key| key.credential() == &credential.0));
    ensure!(
        adding
            .iter()
            .all(|key| key.user_comment() == Some("from the configuration"))
    );

    // A known key by another descriptor: still known.
    let known_public = skagent::config::ConfiguredDerived {
        descriptor: descriptor(8),
        ..configured(1, None)?
    };
    ensure!(
        known
            .configured_additions(&[known_public], &credential.0, credential.1, on_desk)?
            .is_empty()
    );
    // Never a per-host key: on every other machine it is another one.
    for mode in [Mode::Host, Mode::HostAnyBoot] {
        let mut per_host = configured(9, None)?;
        per_host.descriptor.mode = mode;
        ensure!(
            known
                .configured_additions(&[per_host], &credential.0, credential.1, on_desk)?
                .is_empty(),
            "{mode:?} added"
        );
    }
    // A descriptor this credential derives another key for: the configured
    // key isn't on this security key.
    let mut other_public = configured(7, None)?;
    other_public.descriptor = descriptor(1);
    ensure!(
        known
            .configured_additions(
                &[other_public.clone()],
                &credential.0,
                credential.1,
                on_desk
            )?
            .is_empty()
    );
    // On another credential, the same descriptor is another key.
    let elsewhere = (SshCredential::new(vec![10; 32])?, [11; 32]);
    ensure!(
        known
            .configured_additions(&[other_public], &elsewhere.0, elsewhere.1, on_desk)?
            .len()
            == 1
    );

    // No more than fit.
    let mut almost_full = DerivedKeys::remembered_in(directory.path().join("full.toml"));
    for byte in 0..u8::try_from(MAX_KEYS - 1)? {
        almost_full.add(key_on_its_own(byte)?)?;
    }
    ensure!(
        almost_full
            .configured_additions(
                &[configured(255, None)?, configured(254, None)?],
                &credential.0,
                credential.1,
                on_desk
            )?
            .len()
            == 1
    );
    // None where nothing can be added: an agent that doesn't change the
    // file, or a full one.
    let nowhere = DerivedKeys::unavailable("no state directory".to_owned());
    ensure!(
        nowhere
            .configured_additions(&names, &credential.0, credential.1, on_desk)?
            .is_empty()
    );
    almost_full.add(key_on_its_own(255)?)?;
    ensure!(
        almost_full
            .configured_additions(
                &[configured(254, None)?],
                &credential.0,
                credential.1,
                on_desk
            )?
            .is_empty()
    );
    Ok(())
}

/// A key derived by a descriptor of `byte`, with a public key unlike any
/// of `key`'s.
fn key_on_its_own(byte: u8) -> Result<DerivedKey> {
    let mut seed = [0x5a; 32];
    if let Some(first) = seed.first_mut() {
        *first = byte;
    }
    let public = KeyData::Ed25519(Ed25519Keypair::from_seed(&seed).public);
    DerivedKey::new(
        SshCredential::new(vec![9; 32])?,
        [8; 32],
        Descriptor {
            id: DerivationId::from([byte, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            ..descriptor(byte)
        },
        public,
        None,
    )
}

/// Keys a load adds are written down at once, or none is; unverified
/// until a derivation gives them, across a restart; one whose credential
/// derives another key is let go of, not kept as removed.
#[test]
fn a_configured_key_is_checked_by_its_first_derivation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("ssh.toml");
    let mut known = DerivedKeys::remembered_in(file.clone());
    known.add(key(1, None)?)?;
    let written = std::fs::read_to_string(&file)?;
    // One of them can't be added: none is.
    ensure!(
        known
            .add_all(vec![key(2, None)?.unverified(), key(1, None)?.unverified()])
            .is_err()
    );
    ensure!(known.all() == [key(1, None)?]);
    ensure!(
        std::fs::read_to_string(&file)? == written,
        "the file changed"
    );
    ensure!(
        known
            .add_all(vec![
                key(2, None)?.unverified(),
                key_with_credential_key(3, 7)?.unverified()
            ])
            .is_err(),
        "another public key for the credential"
    );
    known.add_all(vec![key(2, None)?.unverified(), key(3, None)?.unverified()])?;
    ensure!(
        std::fs::read_to_string(&file)?
            .matches("unverified = true")
            .count()
            == 2
    );

    // Across a restart, still unverified.
    drop(known);
    let mut known = DerivedKeys::remembered_in(file.clone());
    ensure!(
        known.all()
            == [
                key(1, None)?,
                key(2, None)?.unverified(),
                key(3, None)?.unverified()
            ]
    );
    // A verified key stays as it is.
    ensure!(!known.verified(&key(1, None)?.key_data())?);
    ensure!(known.let_go(&key(1, None)?.key_data())?.is_none());
    // Its derivation gave it: verified, once.
    ensure!(known.verified(&key(2, None)?.key_data())?);
    ensure!(!known.verified(&key(2, None)?.key_data())?);
    ensure!(known.let_go(&key(2, None)?.key_data())?.is_none());
    // Its credential derived another key: gone, and not kept as removed.
    ensure!(known.let_go(&key(3, None)?.key_data())? == Some(key(3, None)?.unverified()));
    ensure!(known.all() == [key(1, None)?, key(2, None)?] && known.removed().is_empty());
    drop(known);
    let known = DerivedKeys::remembered_in(file.clone());
    ensure!(known.all() == [key(1, None)?, key(2, None)?] && known.removed().is_empty());
    ensure!(!std::fs::read_to_string(&file)?.contains("unverified"));
    Ok(())
}

/// What kind of key a descriptor describes, as the popup marks it: its
/// type, post-quantum, bound to this machine (in any boot or not), and its
/// policy.
#[test]
fn a_descriptor_says_what_kind_of_key_it_is() -> Result<()> {
    for (key_type, mode, policy, (algorithm, post_quantum, this_machine, touch)) in [
        (
            KeyType::Ed25519,
            Mode::Portable,
            Policy::Touch,
            (
                "ssh-ed25519",
                false,
                false,
                skagent_popup::TouchPolicy::EverySignature,
            ),
        ),
        (
            KeyType::MlDsa44Ed25519,
            Mode::Host,
            Policy::Unlocked,
            (
                "ssh-mldsa44-ed25519",
                true,
                true,
                skagent_popup::TouchPolicy::Unlocked,
            ),
        ),
        (
            KeyType::Ed25519,
            Mode::Host,
            Policy::UnlockedDetached,
            (
                "ssh-ed25519",
                false,
                true,
                skagent_popup::TouchPolicy::UnlockedDetached,
            ),
        ),
        (
            KeyType::Ed25519,
            Mode::HostAnyBoot,
            Policy::Touch,
            (
                "ssh-ed25519",
                false,
                true,
                skagent_popup::TouchPolicy::EverySignature,
            ),
        ),
    ] {
        let kind = Descriptor {
            key_type,
            mode,
            policy,
            ..descriptor(1)
        }
        .shown_kind();
        ensure!(
            kind == skagent_popup::KeyKind {
                algorithm: algorithm.to_owned(),
                post_quantum,
                this_machine,
                any_boot: mode == Mode::HostAnyBoot,
                touch: Some(touch),
            },
            "{kind:?}"
        );
    }
    Ok(())
}

/// The longest descriptor of every mode, policy and type is the one a
/// listing gives a key room for: a longer name would make a key pass the
/// check for room, cost the PIN and the touches, and be refused after them.
#[test]
fn no_descriptor_is_longer_than_the_room_it_is_given() -> Result<()> {
    let mut longest = 0;
    for mode in Mode::ALL {
        for policy in Policy::ALL {
            for key_type in KeyType::ALL {
                let text = Descriptor {
                    mode,
                    key_type,
                    policy,
                    id: DerivationId::from([0xff; 16]),
                }
                .to_string();
                ensure!(text.len() <= MAX_DESCRIPTOR_BYTES, "{text}");
                longest = longest.max(text.len());
            }
        }
    }
    ensure!(longest == MAX_DESCRIPTOR_BYTES, "{longest}");
    Ok(())
}

/// A key bound to the boot state of another PCR than the machine binds keys
/// to (one made with `--tpm-boot-pcr-for-tests`) is refused before the
/// machine is asked, saying so: it isn't a key whose Secure Boot state
/// changed.
#[test]
fn a_key_of_another_boot_pcr_is_refused_before_the_tpm_is_asked() -> Result<()> {
    let machine = Recording::default();
    let refused = host(KeyType::Ed25519, Policy::Touch)
        .inputs(
            Some(&machine),
            Some(BootState {
                pcr: 16,
                value: [0; 32],
            }),
        )
        .err()
        .context("derived with another PCR's boot state")?;
    ensure!(
        refused
            .chain()
            .find_map(|cause| cause.downcast_ref::<OtherBootPcr>())
            == Some(&OtherBootPcr { key: 16, agent: 7 }),
        "{refused:#}"
    );
    ensure!(
        machine
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned"))?
            .is_empty(),
        "the machine was asked"
    );
    Ok(())
}
