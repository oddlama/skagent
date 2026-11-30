//! Recipient and identity strings.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use anyhow::{Context as _, Result, anyhow, ensure};
use bech32::primitives::iter::Fe32IterExt as _;
use bech32::{Bech32, Fe32, Hrp};
use skagent_age::{
    Entry, Identity, MAX_ENTRIES, PLUGIN_NAME, RECIPIENT_BYTES, RECIPIENT_HASH_BYTES, Recipient,
    RecipientHash, Seed,
};

#[test]
fn the_specifications_example_identity_has_its_recipient() -> Result<()> {
    let (seed, expected) = support::spec_example()?;
    let recipient = seed.recipient()?;
    ensure!(recipient.to_string() == expected);
    ensure!(expected.len() == 1959);

    let parsed: Recipient = expected.parse()?;
    ensure!(parsed == recipient);
    ensure!(parsed.as_bytes().len() == RECIPIENT_BYTES);
    ensure!(Recipient::from_bytes(parsed.as_bytes())? == recipient);
    Ok(())
}

#[test]
fn a_recipient_is_shown_by_its_ends() -> Result<()> {
    let (_, full) = support::spec_example()?;
    let recipient: Recipient = full.parse()?;
    let short = recipient.abbreviated();
    ensure!(short == "age1pq1x34nzs…fzv49zc0k", "{short}");
    let debug = format!("{recipient:?}");
    ensure!(debug == format!("Recipient({short})"), "{debug}");
    Ok(())
}

#[test]
fn only_canonical_lowercase_recipient_strings_parse() -> Result<()> {
    let (_, good) = support::spec_example()?;

    // age's prefixes are case-sensitive, and Bech32 forbids mixed case.
    let upper = good.to_uppercase();
    ensure!(upper.parse::<Recipient>().is_err(), "uppercase");
    let mixed = good.replacen("age1pq1x", "age1pq1X", 1);
    ensure!(mixed.parse::<Recipient>().is_err(), "mixed case");

    // One character changed: the checksum.
    let last = good.chars().last().context("empty")?;
    let replacement = if last == 'q' { 'p' } else { 'q' };
    let mut damaged: String = good.chars().take(good.len().saturating_sub(1)).collect();
    damaged.push(replacement);
    ensure!(damaged.parse::<Recipient>().is_err(), "bad checksum");

    for other in [
        "",
        "age1pq",
        "age1pq1",
        // A classic recipient, and another plugin's.
        "age1dnljckavy0lz98s672faeh6rg62yu7qpgrx254yy7dxcnkaluvmq2erktc",
        "age1yubikey1qgf2k486ctg6rs66mlm6wudwcwg6r5h5jme2cr3ympluyjl84dgk",
    ] {
        ensure!(other.parse::<Recipient>().is_err(), "{other:?} accepted");
    }
    Ok(())
}

#[test]
fn recipients_of_the_wrong_size_or_with_a_bad_key_are_refused() -> Result<()> {
    let good = support::spec_recipient()?;
    let bytes = good.as_bytes().as_slice();
    ensure!(Recipient::from_bytes(bytes.get(1..).context("slice")?).is_err());
    let mut longer = bytes.to_vec();
    longer.push(0);
    ensure!(Recipient::from_bytes(&longer).is_err());

    // The X25519 part (the last 32 bytes) as the point of order one: every
    // sender would share the same, all-zero secret with it.
    let mut low_order = bytes.to_vec();
    let start = low_order.len().checked_sub(32).context("short")?;
    low_order.get_mut(start..).context("tail")?.fill(0);
    ensure!(Recipient::from_bytes(&low_order).is_err(), "low order");

    // An ML-KEM encapsulation key holds numbers below 3329 in 12 bits each;
    // all ones isn't one, so it doesn't decode to itself.
    let mut not_reduced = bytes.to_vec();
    not_reduced.get_mut(..2).context("head")?.fill(0xff);
    ensure!(Recipient::from_bytes(&not_reduced).is_err(), "not reduced");
    Ok(())
}

#[test]
fn the_identity_without_data_is_what_age_sends_for_dash_j() -> Result<()> {
    // `age -d -j skagent` hands this string to the plugin (age 1.3.2).
    const FROM_AGE: &str = "AGE-PLUGIN-SKAGENT-1W3SFA8";
    ensure!(Identity::AtHand.to_string() == FROM_AGE);
    ensure!(FROM_AGE.parse::<Identity>()? == Identity::AtHand);
    ensure!(Identity::from_data(&[])? == Identity::AtHand);
    ensure!(Identity::AtHand.recipient().is_none());
    ensure!(FROM_AGE.starts_with(&format!("AGE-PLUGIN-{}-1", PLUGIN_NAME.to_uppercase())));
    Ok(())
}

#[test]
fn a_named_identity_carries_its_recipient() -> Result<()> {
    let recipient = support::spec_recipient()?;
    let identity = Identity::Named(recipient.clone());
    let text = identity.to_string();
    ensure!(text.starts_with("AGE-PLUGIN-SKAGENT-1"));
    ensure!(
        text == text.to_uppercase(),
        "identities are written in capitals"
    );
    ensure!(text.parse::<Identity>()? == identity);
    ensure!(identity.recipient() == Some(&recipient));

    let data = identity.to_data()?;
    ensure!(data.len() == RECIPIENT_BYTES.saturating_add(1));
    ensure!(data.first() == Some(&1), "version");
    ensure!(Identity::from_data(&data)? == identity);
    Ok(())
}

#[test]
fn identities_this_code_doesnt_know_are_refused() -> Result<()> {
    let recipient = support::spec_recipient()?;
    let mut data = Identity::Named(recipient).to_data()?;

    // A later version, with whatever it carries.
    *data.first_mut().context("empty")? = 3;
    let error = Identity::from_data(&data)
        .err()
        .context("version 3 accepted")?;
    ensure!(format!("{error:#}").contains("newer"), "{error:#}");
    ensure!(Identity::from_data(&[0]).is_err(), "version 0");

    // The right version with a recipient cut short.
    *data.first_mut().context("empty")? = 1;
    data.pop();
    ensure!(Identity::from_data(&data).is_err(), "truncated");
    ensure!(Identity::from_data(&[1]).is_err(), "no recipient");

    for other in [
        "",
        "AGE-PLUGIN-SKAGENT-1",
        "age-plugin-skagent-1w3sfa8",
        "AGE-PLUGIN-YUBIKEY-16CFWSQYZC6JFAUGPQESMC",
        "AGE-SECRET-KEY-PQ-1XX76JRALNLXDMEW0CRK45QMCCH4X06SE84UN3VPM33W6HWDX0H3SK3ZQFR",
    ] {
        ensure!(other.parse::<Identity>().is_err(), "{other:?} accepted");
    }
    Ok(())
}

#[test]
fn a_string_has_one_spelling() -> Result<()> {
    // Bech32 writes five bits per character. A decoder that drops leftover
    // bits reads `Q` (five zero bits) as no bytes at all, so this string
    // would be a second spelling of the identity without data.
    let prefix = Hrp::parse("AGE-PLUGIN-SKAGENT-").map_err(|error| anyhow!("{error}"))?;
    let padded: String = [Fe32::Q]
        .into_iter()
        .with_checksum::<Bech32>(&prefix)
        .chars()
        .collect::<String>()
        .to_uppercase();
    ensure!(padded.starts_with("AGE-PLUGIN-SKAGENT-1Q"), "{padded}");
    ensure!(padded.parse::<Identity>().is_err(), "{padded} accepted");
    Ok(())
}

#[test]
fn the_prefix_ends_at_the_last_separator() -> Result<()> {
    // Bech32's separator is the last `1`. This string starts like an identity
    // of ours, but its prefix is longer, and it holds no data: taking it for
    // ours would read it as the identity at hand.
    let longer = Hrp::parse("AGE-PLUGIN-SKAGENT-1QQ").map_err(|error| anyhow!("{error}"))?;
    let other = bech32::encode_upper::<Bech32>(longer, &[]).map_err(|error| anyhow!("{error}"))?;
    ensure!(other.starts_with("AGE-PLUGIN-SKAGENT-1QQ1"), "{other}");
    ensure!(other.parse::<Identity>().is_err(), "{other} accepted");
    Ok(())
}

fn recipient(byte: u8) -> Result<Recipient> {
    Seed::from_bytes(&[byte; 32])?.recipient()
}

/// The hash of the specification's example recipient,
/// c36518da0335026626fe3d338a12b3fe.
const EXAMPLE_HASH: [u8; 16] = [
    0xc3, 0x65, 0x18, 0xda, 0x03, 0x35, 0x02, 0x66, 0x26, 0xfe, 0x3d, 0x33, 0x8a, 0x12, 0xb3, 0xfe,
];

/// The hash of a recipient decides every hashed identity: this one, of the
/// specification's example, was computed apart (Python's hashlib) and must
/// never change.
#[test]
fn a_recipients_hash_is_what_it_always_was() -> Result<()> {
    let hash = RecipientHash::of(&support::spec_recipient()?);
    ensure!(*hash.as_bytes() == EXAMPLE_HASH, "{hash:?}");
    ensure!(RecipientHash::of(&recipient(1)?) != hash);
    Ok(())
}

#[test]
fn an_identity_of_several_keys_names_them_in_full_or_by_hash() -> Result<()> {
    let (first, second, third) = (recipient(1)?, recipient(2)?, recipient(3)?);
    let identity = Identity::AnyOf(vec![
        Entry::Full(first.clone()),
        Entry::Hashed(RecipientHash::of(&second)),
    ]);
    let data = identity.to_data()?;
    ensure!(
        data.len() == 1 + 1 + RECIPIENT_BYTES + 1 + RECIPIENT_HASH_BYTES,
        "{}",
        data.len()
    );
    ensure!(data.first() == Some(&2), "version");
    ensure!(Identity::from_data(&data)? == identity);
    let text = identity.to_string();
    ensure!(text.starts_with("AGE-PLUGIN-SKAGENT-1") && text == text.to_uppercase());
    ensure!(text.parse::<Identity>()? == identity);

    // Which keys it asks for, and in which order.
    ensure!(identity.accepts(&first) && identity.accepts(&second));
    ensure!(!identity.accepts(&third));
    ensure!(identity.position(&first) == Some(0) && identity.position(&second) == Some(1));
    ensure!(identity.position(&third).is_none());
    ensure!(identity.names_keys() && identity.recipient().is_none());
    ensure!(Identity::AtHand.accepts(&third) && !Identity::AtHand.names_keys());

    // Short: only hashes.
    let short = Identity::AnyOf(vec![
        Entry::Hashed(RecipientHash::of(&first)),
        Entry::Hashed(RecipientHash::of(&second)),
    ]);
    ensure!(short.to_string().len() < 100, "{}", short.to_string().len());
    Ok(())
}

/// Encrypting to an identity encrypts to every key it names, which it can
/// only if it names them in full: never to fewer than it names.
#[test]
fn only_keys_named_in_full_are_encrypted_to() -> Result<()> {
    let (first, second) = (recipient(1)?, recipient(2)?);
    let full = Identity::AnyOf(vec![
        Entry::Full(first.clone()),
        Entry::Full(second.clone()),
    ]);
    ensure!(full.recipients()? == [first.clone(), second.clone()]);
    ensure!(Identity::Named(first.clone()).recipients()? == std::slice::from_ref(&first));
    let mixed = Identity::AnyOf(vec![
        Entry::Full(first),
        Entry::Hashed(RecipientHash::of(&second)),
    ]);
    let error = mixed.recipients().err().context("encrypted to a hash")?;
    ensure!(format!("{error:#}").contains("-r"), "{error:#}");
    ensure!(Identity::AtHand.recipients().is_err());
    Ok(())
}

#[test]
fn identities_of_several_keys_are_read_strictly() -> Result<()> {
    let hash = RecipientHash::of(&recipient(1)?);
    let entry = |kind: u8, bytes: &[u8]| [&[kind][..], bytes].concat();
    let data = |entries: &[Vec<u8>]| [vec![2], entries.concat()].concat();
    let hashed = entry(2, hash.as_bytes());
    ensure!(Identity::from_data(&data(std::slice::from_ref(&hashed))).is_ok());
    ensure!(Identity::from_data(&[2]).is_err(), "no keys");
    ensure!(
        Identity::from_data(&data(&[entry(3, hash.as_bytes())])).is_err(),
        "an unknown kind of entry"
    );
    let cut = hashed.get(..hashed.len() - 1).context("cut")?.to_vec();
    ensure!(
        Identity::from_data(&data(&[cut])).is_err(),
        "a hash cut short"
    );
    let full = entry(1, recipient(2)?.as_bytes());
    let cut = full.get(..full.len() - 1).context("cut")?.to_vec();
    ensure!(
        Identity::from_data(&data(&[cut])).is_err(),
        "a recipient cut short"
    );
    ensure!(
        Identity::from_data(&data(&[entry(1, &[0; RECIPIENT_BYTES])])).is_err(),
        "a recipient that isn't one"
    );
    let most = vec![hashed.clone(); MAX_ENTRIES];
    ensure!(Identity::from_data(&data(&most)).is_ok());
    let too_many = vec![hashed; MAX_ENTRIES + 1];
    ensure!(Identity::from_data(&data(&too_many)).is_err(), "too many");
    ensure!(Identity::AnyOf(Vec::new()).to_data().is_err(), "none");
    Ok(())
}

/// age reads an identity from a line of up to 64 KiB: about 33 keys in
/// full. The string of 30 fits and comes back as it was.
#[test]
fn a_long_identity_is_written_and_read() -> Result<()> {
    let entries = (1..=30)
        .map(|byte| recipient(byte).map(Entry::Full))
        .collect::<Result<Vec<_>>>()?;
    let identity = Identity::AnyOf(entries);
    let text = identity.to_string();
    ensure!(
        text.len() > 50_000 && text.len() < 64 * 1024,
        "{}",
        text.len()
    );
    ensure!(text.parse::<Identity>()? == identity);
    Ok(())
}
