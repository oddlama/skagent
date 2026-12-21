//! The configuration file: names for SSH keys and security keys.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use skagent::config::{Config, Seen, default_config_path, grouped_digits, pairing_name};
use skagent_core::touchless::{Forwarded, Touch};

const FINGERPRINT: &str = "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ";

#[test]
fn keys_and_security_keys_are_read() -> Result<()> {
    let config = Config::parse(&format!(
        r#"
[keys."{FINGERPRINT}"]
emoji = "🦊"
label = "github-work"

[security-keys.12345678]
name = "Desk 5C NFC"

[security-keys."23456789"]
name = "Keychain 5 Nano"
"#
    ))?;
    let key = config.key(FINGERPRINT).context("key missing")?;
    ensure!(key.emoji.as_deref() == Some("🦊"));
    ensure!(config.label(FINGERPRINT) == Some("github-work"));
    ensure!(config.security_key_name(12_345_678) == Some("Desk 5C NFC"));
    ensure!(config.security_key_name(23_456_789) == Some("Keychain 5 Nano"));
    ensure!(config.security_key_name(1).is_none());
    Ok(())
}

#[test]
fn a_security_key_has_a_name_an_emoji_or_both() -> Result<()> {
    let config = Config::parse(
        r#"
[security-keys.12345678]
name = "Desk 5C NFC"
emoji = "🦊"

[security-keys.23456789]
emoji = "🐢"
"#,
    )?;
    ensure!(config.security_key_emoji(12_345_678) == Some("🦊"));
    ensure!(config.security_key_emoji(23_456_789) == Some("🐢"));
    ensure!(config.security_key_name(23_456_789).is_none());
    // As the popup shows them: by a name of its own, or by its serial.
    let named = config.yubikey(12_345_678, Some("YubiKey 5C NFC".to_owned()));
    ensure!(named.name == "Desk 5C NFC" && named.own_name);
    ensure!(named.serial == Some(12_345_678));
    ensure!(named.emoji.as_deref() == Some("🦊"));
    ensure!(named.model.as_deref() == Some("YubiKey 5C NFC"));
    let unnamed = config.yubikey(23_456_789, None);
    ensure!(unnamed.name == "YubiKey 23 456 789" && !unnamed.own_name);
    ensure!(unnamed.serial == Some(23_456_789));
    ensure!(unnamed.emoji.as_deref() == Some("🐢"));
    let unknown = config.yubikey(1, None);
    ensure!(!unknown.own_name && unknown.emoji.is_none());
    Ok(())
}

#[test]
fn when_a_key_signs_without_a_touch_is_read() -> Result<()> {
    let config = Config::parse(&format!(
        r#"
[keys."{FINGERPRINT}"]
touch-logins = "local"
touch-signatures = "always"
forwarded = "refuse"
"#
    ))?;
    let key = config.key(FINGERPRINT).context("key missing")?;
    ensure!(key.touch_logins == Some(Touch::Local));
    ensure!(key.touch_signatures == Some(Touch::Always));
    ensure!(key.forwarded == Some(Forwarded::Refuse));
    let config = Config::parse(&format!("[keys.\"{FINGERPRINT}\"]\nforwarded = \"allow\""))?;
    let key = config.key(FINGERPRINT).context("key missing")?;
    ensure!(key.forwarded == Some(Forwarded::Allow) && key.touch_logins.is_none());
    Ok(())
}

#[test]
fn everything_is_optional() -> Result<()> {
    ensure!(Config::parse("")? == Config::default());
    let only_emoji = Config::parse(&format!("[keys.\"{FINGERPRINT}\"]\nemoji = \"🔑\""))?;
    ensure!(only_emoji.label(FINGERPRINT).is_none());
    Ok(())
}

/// Silently ignoring a typo would leave the user wondering why nothing
/// changed, so anything unknown or malformed is refused with a reason.
#[test]
fn unknown_or_malformed_settings_are_refused() {
    let refused = [
        "[unknown]\nx = 1",
        &format!("[keys.\"{FINGERPRINT}\"]\nlable = \"typo\""),
        "[keys.\"SHA256:short\"]\nlabel = \"x\"",
        "[keys.\"MD5:aa:bb\"]\nlabel = \"x\"",
        "[security-keys.\"12ab\"]\nname = \"x\"",
        "[security-keys.99999999999]\nname = \"x\"",
        "[security-keys.1]\nname = \"\"",
        "[security-keys.1]\nname = \"line\\nbreak\"",
        &format!("[keys.\"{FINGERPRINT}\"]\nlabel = \"{}\"", "x".repeat(65)),
        &format!("[keys.\"{FINGERPRINT}\"]\nemoji = \"{}\"", "🦊".repeat(17)),
        "[security-keys.1]\nname = \"x\"\nicon = \"🦊\"",
        // Neither a name nor an emoji: nothing said.
        "[security-keys.1]",
        &format!("[security-keys.1]\nemoji = \"{}\"", "🦊".repeat(17)),
        // A pairing by its name as the log writes it, nothing else.
        "[security-keys.pairing-66687aadf862bd7]\nname = \"short\"",
        "[security-keys.pairing-66687aadf862bd77a]\nname = \"long\"",
        "[security-keys.pairing-66687AADF862BD77]\nname = \"upper case\"",
        "[security-keys.pairing-66687aadf862bdzz]\nname = \"not hex\"",
        "[security-keys.pairing-66687aadf862bd77]",
        &format!("[keys.\"{FINGERPRINT}\"]\ntouch-logins = \"never\""),
        &format!("[keys.\"{FINGERPRINT}\"]\ntouch-signatures = true"),
        &format!("[keys.\"{FINGERPRINT}\"]\nforwarded = \"yes\""),
        &format!("[keys.\"{FINGERPRINT}\"]\ntouch_signatures = \"local\""),
        // The names before touch-logins and touch-signatures.
        &format!("[keys.\"{FINGERPRINT}\"]\ntouch = \"local\""),
        &format!("[keys.\"{FINGERPRINT}\"]\ntouch-data = \"local\""),
    ];
    for text in refused {
        assert!(Config::parse(text).is_err(), "accepted: {text}");
    }
}

#[test]
fn a_missing_default_file_is_fine_but_a_given_one_must_exist() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("config.toml");
    ensure!(Config::load(&missing, false)? == Config::default());
    ensure!(Config::load(&missing, true).is_err());

    std::fs::write(&missing, "[security-keys.7]\nname = \"spare\"\n")?;
    ensure!(Config::load(&missing, true)?.security_key_name(7) == Some("spare"));
    std::fs::write(&missing, "not toml [")?;
    let error = Config::load(&missing, false)
        .err()
        .context("a broken file was accepted")?;
    ensure!(format!("{error:#}").contains("config.toml"), "{error:#}");
    Ok(())
}

#[test]
fn the_default_path_follows_xdg() -> Result<()> {
    let path = |xdg: Option<&str>, home: Option<&str>| {
        default_config_path(xdg.map(OsStr::new), home.map(OsStr::new))
    };
    ensure!(
        path(Some("/x/config"), Some("/home/a"))? == Path::new("/x/config/skagent/config.toml")
    );
    ensure!(path(None, Some("/home/a"))? == Path::new("/home/a/.config/skagent/config.toml"));
    ensure!(
        path(Some("relative"), Some("/home/a"))?
            == Path::new("/home/a/.config/skagent/config.toml")
    );
    ensure!(path(None, None).is_err());
    Ok(())
}

#[test]
fn yubikeys_are_named_by_config_or_their_last_four_digits() -> Result<()> {
    let config = Config::parse("[security-keys.12345678]\nname = \"Desk 5C NFC\"")?;
    ensure!(config.yubikey_name(12_345_678) == "Desk 5C NFC");
    ensure!(config.yubikey_name(23_456_789) == "YubiKey 23 456 789");
    ensure!(config.yubikey_name(42) == "YubiKey 42");
    Ok(())
}

#[test]
fn serials_read_in_groups_of_three() -> Result<()> {
    for (number, grouped) in [
        (0, "0"),
        (42, "42"),
        (999, "999"),
        (1_000, "1 000"),
        (123_456, "123 456"),
        (1_234_567, "1 234 567"),
        (12_345_678, "12 345 678"),
        (u32::MAX, "4 294 967 295"),
    ] {
        ensure!(
            grouped_digits(number) == grouped,
            "{number}: {}",
            grouped_digits(number)
        );
    }
    Ok(())
}

#[test]
fn popup_settings_that_cant_be_used_are_warnings_not_errors() -> Result<()> {
    let config = Config::parse(
        "[security-keys.12345678]\nname = \"Desk 5C NFC\"\n\n\
         [popup]\nscale = 1.25\nfont = 3\n\n[popup.dark]\nacent = \"#88c0d0\"\n",
    )?;
    ensure!(config.yubikey_name(12_345_678) == "Desk 5C NFC");
    ensure!(config.style().scale_percent == 125);
    ensure!(config.style().font.is_none());
    ensure!(config.warnings().len() == 2, "{:?}", config.warnings());
    ensure!(
        config
            .warnings()
            .iter()
            .any(|warning| warning.starts_with("popup.font: 3 "))
    );
    ensure!(
        config
            .warnings()
            .iter()
            .any(|warning| warning.starts_with("popup.dark.acent: no such colour"))
    );
    // Everywhere else a typo still stops the agent.
    ensure!(Config::parse("[popups]\nscale = 1\n").is_err());
    ensure!(Config::parse("popup = 1\n").is_err());
    Ok(())
}

/// The public key of a pairing whose name is known: SHA-256 of 32 zero
/// bytes begins with `66687aadf862bd77`.
const PAIRING: [u8; 32] = [0; 32];

#[test]
fn a_pairing_is_named_by_its_public_keys_digest() {
    assert_eq!(pairing_name(&PAIRING), "pairing-66687aadf862bd77");
    assert_ne!(pairing_name(&[1; 32]), pairing_name(&PAIRING));
}

#[test]
fn any_security_key_is_named_by_its_pairing() -> Result<()> {
    let config = Config::parse(
        r#"
[security-keys.pairing-66687aadf862bd77]
name = "Travel key"
emoji = "🐸"
"#,
    )?;
    // Another make, paired: its own name and emoji instead of its product
    // string.
    let travel = config
        .security_key(Seen {
            pairing: Some(PAIRING),
            make: Some("Nitrokey 3".to_owned()),
            ..Seen::default()
        })
        .context("not named")?;
    ensure!(travel.name == "Travel key" && travel.own_name, "{travel:?}");
    ensure!(travel.emoji.as_deref() == Some("🐸") && travel.serial.is_none());
    // Not paired, or paired with another: its product string.
    for pairing in [None, Some([1; 32])] {
        let plain = config
            .security_key(Seen {
                pairing,
                make: Some("Nitrokey 3".to_owned()),
                ..Seen::default()
            })
            .context("not named")?;
        ensure!(plain.name == "Nitrokey 3" && !plain.own_name && plain.emoji.is_none());
    }
    // Nothing tells: no name at all.
    ensure!(config.security_key(Seen::default()).is_none());
    // Paired and configured without a product string: named all the same.
    let bare = config
        .security_key(Seen {
            pairing: Some(PAIRING),
            ..Seen::default()
        })
        .context("not named")?;
    ensure!(bare.name == "Travel key");
    Ok(())
}

#[test]
fn a_yubikey_is_named_by_its_serial_before_its_pairing() -> Result<()> {
    let config = Config::parse(
        r#"
[security-keys.12345678]
name = "Desk 5C NFC"

[security-keys.pairing-66687aadf862bd77]
name = "Travel key"
emoji = "🐸"
"#,
    )?;
    let desk = config
        .security_key(Seen {
            serial: Some(12_345_678),
            pairing: Some(PAIRING),
            model: Some("YubiKey 5C NFC".to_owned()),
            make: None,
        })
        .context("not named")?;
    // The name by its serial, the emoji, which only the pairing gives.
    ensure!(desk.name == "Desk 5C NFC" && desk.own_name, "{desk:?}");
    ensure!(desk.emoji.as_deref() == Some("🐸"));
    ensure!(desk.serial == Some(12_345_678) && desk.model.as_deref() == Some("YubiKey 5C NFC"));
    // A YubiKey named only by its pairing.
    let paired = config
        .security_key(Seen {
            serial: Some(1),
            pairing: Some(PAIRING),
            ..Seen::default()
        })
        .context("not named")?;
    ensure!(paired.name == "Travel key" && paired.own_name && paired.serial == Some(1));
    // Neither: its serial.
    let unnamed = config
        .security_key(Seen {
            serial: Some(1),
            ..Seen::default()
        })
        .context("not named")?;
    ensure!(unnamed.name == "YubiKey 1" && !unnamed.own_name);
    Ok(())
}

/// A derived key's line, as `skagent ssh new` prints it, and its
/// fingerprint: the key of seed `byte`, derived by descriptor `id`.
fn derived_line(byte: u8, id: u8) -> Result<(String, String)> {
    derived_line_of(byte, id, skagent::derived::descriptor::Policy::Unlocked)
}

/// [`derived_line`] for a key of `policy`.
fn derived_line_of(
    byte: u8,
    id: u8,
    policy: skagent::derived::descriptor::Policy,
) -> Result<(String, String)> {
    use skagent::derived::descriptor::{DerivationId, Descriptor, Mode};
    use skagent::derived::store::DerivedKey;
    let key = DerivedKey::new(
        skagent_fido::SshCredential::new(vec![9; 32])?,
        [8; 32],
        Descriptor {
            key_type: skagent_core::seed::KeyType::Ed25519,
            mode: Mode::Portable,
            policy,
            id: DerivationId::from([id; 16]),
        },
        ssh_agent_lib::ssh_key::public::KeyData::Ed25519(
            ssh_agent_lib::ssh_key::private::Ed25519Keypair::from_seed(&[byte; 32]).public,
        ),
        Some("work laptop".to_owned()),
    )?;
    Ok((key.fingerprint(), key.line()?))
}

/// A derived key the configuration names is its line, under its own
/// fingerprint, on the security key it may name.
#[test]
fn a_derived_key_is_named_by_its_line() -> Result<()> {
    let (fingerprint, line) = derived_line(1, 1)?;
    let config = Config::parse(&format!(
        r#"
[keys."{fingerprint}"]
derived = "{line}"
security-key = "12345678"
label = "laptop"
"#
    ))?;
    let [named] = config.derived_keys().try_into().ok().context("not one")?;
    ensure!(named.fingerprint == fingerprint);
    ensure!(named.comment.as_deref() == Some("work laptop"));
    ensure!(named.security_key.as_deref() == Some("12345678"));
    ensure!(line.contains(&named.descriptor.to_string()));
    ensure!(config.derived_key(&named.descriptor) == Some(named.clone()));
    ensure!(config.label(&fingerprint) == Some("laptop"));
    // By pairing, or on any security key.
    for security_key in [
        format!("security-key = \"{}\"", pairing_name(&PAIRING)),
        String::new(),
    ] {
        Config::parse(&format!(
            "[keys.\"{fingerprint}\"]\nderived = \"{line}\"\n{security_key}\n"
        ))
        .with_context(|| format!("{security_key:?}"))?;
    }
    Ok(())
}

#[test]
fn a_derived_key_that_isnt_one_is_refused() -> Result<()> {
    let (fingerprint, line) = derived_line(1, 1)?;
    let (other_fingerprint, other_line) = derived_line(2, 2)?;
    let (_, same_descriptor) = derived_line(3, 1)?;
    let (same_descriptor_fingerprint, _) = derived_line(3, 1)?;
    let plain = line
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    for (text, what) in [
        (
            format!("[keys.\"{fingerprint}\"]\nderived = \"{other_line}\"\n"),
            "another key's line",
        ),
        (
            format!("[keys.\"{fingerprint}\"]\nderived = \"{plain}\"\n"),
            "without its descriptor",
        ),
        (
            format!("[keys.\"{fingerprint}\"]\nderived = \"{line}\\n{line}\"\n"),
            "two lines",
        ),
        (
            format!("[keys.\"{fingerprint}\"]\nsecurity-key = \"12345678\"\n"),
            "a security key for a key that isn't derived",
        ),
        (
            format!("[keys.\"{fingerprint}\"]\nderived = \"{line}\"\nsecurity-key = \"desk\"\n"),
            "a security key named by neither serial nor pairing",
        ),
        (
            format!(
                "[keys.\"{fingerprint}\"]\nderived = \"{line}\"\n\
                 [keys.\"{same_descriptor_fingerprint}\"]\nderived = \"{same_descriptor}\"\n"
            ),
            "two keys with one descriptor",
        ),
    ] {
        ensure!(Config::parse(&text).is_err(), "{what} accepted:\n{text}");
    }
    // Two keys of their own are fine.
    Config::parse(&format!(
        "[keys.\"{fingerprint}\"]\nderived = \"{line}\"\n\
         [keys.\"{other_fingerprint}\"]\nderived = \"{other_line}\"\n"
    ))?;
    Ok(())
}

/// A derived key's destinations: one to 64, each as `ssh-add -h` takes it,
/// and only for a derived key.
#[test]
fn a_derived_key_names_its_destinations() -> Result<()> {
    let (fingerprint, line) = derived_line(1, 1)?;
    let config = Config::parse(&format!(
        "[keys.\"{fingerprint}\"]\nderived = \"{line}\"\n\
         destinations = [\"jump\", \"jump>alice@build.internal\"]\n"
    ))?;
    let named = config
        .derived_destinations()
        .get(&fingerprint)
        .context("no destinations")?;
    ensure!(
        named.iter().map(ToString::to_string).collect::<Vec<_>>()
            == ["jump", "jump>alice@build.internal"]
    );
    ensure!(Config::parse("")?.derived_destinations().is_empty());
    let many = vec!["\"jump\""; 65].join(", ");
    for (text, what) in [
        (
            format!("[keys.\"{fingerprint}\"]\ndestinations = [\"jump\"]\n"),
            "destinations for a key that isn't derived",
        ),
        (
            format!("[keys.\"{fingerprint}\"]\nderived = \"{line}\"\ndestinations = []\n"),
            "no destinations",
        ),
        (
            format!("[keys.\"{fingerprint}\"]\nderived = \"{line}\"\ndestinations = [{many}]\n"),
            "65 destinations",
        ),
        (
            format!("[keys.\"{fingerprint}\"]\nderived = \"{line}\"\ndestinations = [\"a>b>c\"]\n"),
            "a destination ssh-add -h wouldn't take",
        ),
    ] {
        ensure!(Config::parse(&text).is_err(), "{what} accepted:\n{text}");
    }
    Ok(())
}

#[test]
fn a_key_signs_in_batches_without_a_touch_if_configured() -> Result<()> {
    let config = Config::parse(&format!(
        "[keys.\"{FINGERPRINT}\"]\ntouch-logins = \"batch\"\ntouch-signatures = \"batch\"\n"
    ))?;
    let key = config.key(FINGERPRINT).context("key missing")?;
    ensure!(key.touch_logins == Some(Touch::Batch) && key.touch_signatures == Some(Touch::Batch));
    ensure!(
        Config::parse(&format!(
            "[keys.\"{FINGERPRINT}\"]\ntouch-logins = \"batches\"\n"
        ))
        .is_err()
    );
    Ok(())
}

/// A derived key's policy is the most it may do: a setting its line's
/// policy can't follow is refused, not quietly dropped.
#[test]
fn a_derived_key_takes_only_the_settings_its_policy_can_follow() -> Result<()> {
    use skagent::derived::descriptor::Policy;
    for (policy, setting, accepted) in [
        (Policy::Unlocked, "touch-logins = \"local\"", true),
        (Policy::Unlocked, "touch-signatures = \"local\"", true),
        (Policy::Unlocked, "touch-logins = \"always\"", false),
        (Policy::Unlocked, "touch-logins = \"batch\"", false),
        (
            Policy::UnlockedDetached,
            "touch-signatures = \"batch\"",
            false,
        ),
        (Policy::Touch, "touch-logins = \"batch\"", true),
        (Policy::Touch, "touch-logins = \"always\"", true),
        (Policy::Touch, "touch-signatures = \"batch\"", true),
        (Policy::Touch, "touch-logins = \"local\"", false),
        (Policy::Touch, "touch-signatures = \"local\"", false),
    ] {
        let (fingerprint, line) = derived_line_of(4, 4, policy)?;
        let parsed = Config::parse(&format!(
            "[keys.\"{fingerprint}\"]\nderived = \"{line}\"\n{setting}\n"
        ));
        ensure!(
            parsed.is_ok() == accepted,
            "{policy} with {setting}: {:?}",
            parsed.err()
        );
    }
    Ok(())
}

/// A serial is the security key's number: written with a leading zero it
/// names the same key.
#[test]
fn a_derived_keys_security_key_is_its_serial_as_a_number() -> Result<()> {
    let (fingerprint, line) = derived_line(1, 1)?;
    let config = Config::parse(&format!(
        "[keys.\"{fingerprint}\"]\nderived = \"{line}\"\nsecurity-key = \"0012345678\"\n"
    ))?;
    let [named] = config.derived_keys().try_into().ok().context("not one")?;
    ensure!(named.security_key.as_deref() == Some("12345678"));
    Ok(())
}
