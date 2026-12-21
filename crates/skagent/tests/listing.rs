//! `skagent status`: keys grouped under the security keys holding them, named
//! as the popup names them, and printed safely.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context as _, Result, ensure};
use skagent::config::{Config, pairing_name};
use skagent::listing::{
    AgeIdentity, Held, Holder, Listing, Plugged, SecurityKey, SshKey, group, lasting, render,
    unix_at,
};

/// Unix time in the tests.
const NOW: u64 = 1_800_000_000;

const TRAVEL: [u8; 32] = [7; 32];

/// A recipient, shorter than a real one.
const RECIPIENT: &str = "age1pq1x34nzsabcdefghijklmnopqrstuvwxyzfzv49zc0k";

fn key(label: &str) -> SshKey {
    SshKey {
        label: label.to_owned(),
        emoji: None,
        comment: label.to_owned(),
        fingerprint: "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ".to_owned(),
        pin_kept_until: None,
        grant: None,
        expires_at: None,
        destinations: Vec::new(),
    }
}

fn config() -> Result<Config> {
    Config::parse(&format!(
        r#"
[security-keys.41183222]
name = "Desk 5C NFC"
emoji = "🦊"

[security-keys.{}]
name = "Travel key"
emoji = "🐸"
"#,
        pairing_name(&TRAVEL)
    ))
}

fn labels(security_key: &SecurityKey) -> Vec<&str> {
    security_key
        .keys
        .ssh_keys
        .iter()
        .map(|key| key.label.as_str())
        .collect()
}

/// Plugged in: the desk YubiKey, an unnamed one with nothing on it, a
/// Nitrokey paired as the travel key. Keys on each, by the ways a binding
/// knows its security key, and one nobody knows.
fn listing() -> Result<Listing> {
    let plugged = [
        Plugged {
            serial: Some(41_183_222),
            make: Some("YubiKey 5C NFC".to_owned()),
            pairing: None,
        },
        Plugged {
            serial: Some(12_345_678),
            make: Some("YubiKey 5 Nano".to_owned()),
            pairing: None,
        },
        Plugged {
            serial: None,
            make: Some("Nitrokey 3".to_owned()),
            pairing: Some(TRAVEL),
        },
    ];
    let on_plug_in = Holder {
        plugged: Some(0),
        ..Holder::default()
    };
    let by_serial = Holder {
        serial: Some(41_183_222),
        ..Holder::default()
    };
    let by_pairing = Holder {
        pairing: Some(TRAVEL),
        ..Holder::default()
    };
    let elsewhere = Holder {
        serial: Some(30_805_412),
        ..Holder::default()
    };
    let held = vec![
        Held::Ssh(on_plug_in, key("github-work")),
        Held::Ssh(Holder::default(), key("backup")),
        Held::Ssh(by_serial, key("github-sign")),
        Held::Age(
            by_serial,
            AgeIdentity {
                recipient: Some(RECIPIENT.to_owned()),
                recipient_hash: Some("9f86d081884c7d65b2f0a1c3e4d5f607".to_owned()),
                pin_kept_until: None,
            },
        ),
        Held::Ssh(by_pairing, key("deploy-prod")),
        Held::Ssh(elsewhere, key("old-laptop")),
    ];
    Ok(group(&config()?, &plugged, held, |serial| {
        (serial == 30_805_412).then(|| "YubiKey 5 NFC".to_owned())
    }))
}

#[test]
fn keys_go_under_the_security_keys_holding_them() -> Result<()> {
    let listing = listing()?;
    let names: Vec<&str> = listing
        .security_keys
        .iter()
        .map(|security_key| security_key.name.as_str())
        .collect();
    // The plugged-in ones in their order, then the others.
    ensure!(
        names
            == [
                "Desk 5C NFC",
                "YubiKey 12 345 678",
                "Travel key",
                "YubiKey 30 805 412"
            ],
        "{names:?}"
    );
    let [desk, nano, travel, elsewhere] = listing.security_keys.as_slice() else {
        anyhow::bail!("not four security keys");
    };
    // By its plug-in and by its serial alike.
    ensure!(labels(desk) == ["github-work", "github-sign"], "{desk:?}");
    ensure!(desk.keys.age_identities.len() == 1);
    ensure!(desk.named && desk.emoji.as_deref() == Some("🦊") && desk.plugged_in);
    ensure!(desk.model.as_deref() == Some("YubiKey 5C NFC") && desk.make.is_none());
    // Nothing of skagent's on it, listed all the same.
    ensure!(nano.keys.ssh_keys.is_empty() && !nano.named && nano.plugged_in);
    // Another make, by its pairing.
    ensure!(labels(travel) == ["deploy-prod"]);
    ensure!(travel.named && travel.make.as_deref() == Some("Nitrokey 3"));
    ensure!(travel.pairing.as_deref() == Some(pairing_name(&TRAVEL).as_str()));
    // Not plugged in: its model as it was when it last was.
    ensure!(labels(elsewhere) == ["old-laptop"] && !elsewhere.plugged_in);
    ensure!(elsewhere.model.as_deref() == Some("YubiKey 5 NFC"));
    // No binding: apart.
    let unbound: Vec<&str> = listing
        .unbound
        .ssh_keys
        .iter()
        .map(|key| key.label.as_str())
        .collect();
    ensure!(unbound == ["backup"], "{unbound:?}");
    Ok(())
}

#[test]
fn the_text_names_each_security_key_and_what_tells_it_apart() -> Result<()> {
    colored::control::set_override(false);
    let mut listing = listing()?;
    let desk = listing.security_keys.first_mut().context("no desk")?;
    let github = desk.keys.ssh_keys.first_mut().context("no key")?;
    github.emoji = Some("🐙".to_owned());
    github.pin_kept_until = Some(NOW + 12 * 60);
    github.expires_at = Some(NOW + 2 * 3600 + 10 * 60);
    github.destinations = vec!["jump".to_owned(), "jump>alice@target".to_owned()];
    let text = render(&listing, NOW, false);
    let pairing = pairing_name(&TRAVEL);
    let expected = format!(
        "\
🦊 Desk 5C NFC:
            Status: ● plugged in
             Model: YubiKey 5C NFC
            Serial: 41 183 222

  🐙 github-work:
       Fingerprint: SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ
               PIN: ✓ cached for 12 min
          Lifetime: removed in 2 h 10 min
          Only for: ├─ jump
                    └─ jump>alice@target

  🔑 github-sign:
       Fingerprint: SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ
               PIN: not cached

  age identity:
    Recipient hash: 9f86d081884c7d65b2f0a1c3e4d5f607
               PIN: not cached

YubiKey 5 Nano:
            Status: ● plugged in
            Serial: 12 345 678
              Keys: none known

🐸 Travel key:
            Status: ● plugged in
              Make: Nitrokey 3
           Pairing: {pairing}

  🔑 deploy-prod:
       Fingerprint: SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ
               PIN: not cached

YubiKey 5 NFC:
            Status: ○ not plugged in
            Serial: 30 805 412

  🔑 old-laptop:
       Fingerprint: SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ
               PIN: not cached

Not on a known security key yet:
                    skagent learns which one when a key is first used

  🔑 backup:
       Fingerprint: SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ
               PIN: not cached

Agent:
       Derived SSH: 0 active, 0 removed, 256 slots remaining
                    `skagent forget` drops PINs and ends grants, unlocks and batches
"
    );
    ensure!(text == expected, "{text}");
    // One fact a line: nothing cut short, nothing joined.
    ensure!(!text.contains('…') && !text.contains(" · "), "{text}");
    // Asked for all: the recipient in full; the labels line up to the
    // longest there is, "Recipient" now.
    let all = render(&listing, NOW, true);
    ensure!(
        all.contains(&format!("\n      Recipient: {RECIPIENT}\n")),
        "{all}"
    );
    ensure!(all.contains("\n         Status: ● plugged in\n"), "{all}");
    ensure!(!all.contains("Recipient hash"), "{all}");
    Ok(())
}

#[test]
fn long_labels_are_shown_whole() -> Result<()> {
    colored::control::set_override(false);
    let long = "a-label-that-goes-on-".repeat(10);
    let listing = group(
        &Config::default(),
        &[],
        vec![Held::Ssh(Holder::default(), key(&long))],
        |_| None,
    );
    let text = render(&listing, NOW, false);
    ensure!(
        text.contains(&format!("  🔑 {long}:\n    Fingerprint: SHA256:")),
        "{text}"
    );
    Ok(())
}

#[test]
fn what_came_from_elsewhere_is_shown_safely() -> Result<()> {
    colored::control::set_override(false);
    let listing = group(
        &Config::default(),
        &[Plugged {
            serial: None,
            make: Some("Evil\u{1b}[2Jkey".to_owned()),
            pairing: None,
        }],
        vec![Held::Ssh(
            Holder {
                plugged: Some(0),
                ..Holder::default()
            },
            SshKey {
                destinations: vec!["host\u{1b}]0;title\u{7}".to_owned()],
                ..key("label\u{1b}[31m")
            },
        )],
        |_| None,
    );
    let text = render(&listing, NOW, false);
    ensure!(
        !text.contains('\u{1b}') && !text.contains('\u{7}'),
        "{text:?}"
    );
    ensure!(text.contains("Evil?[2Jkey"), "{text:?}");
    Ok(())
}

#[test]
fn documented_status_is_the_current_schema() -> Result<()> {
    let empty = group(&Config::default(), &[], Vec::new(), |_| None);
    ensure!(serde_json::to_string_pretty(&empty)? == include_str!("data/status.json").trim());
    let mut snapshot = listing()?;
    snapshot.batches.push(skagent::listing::Batch {
        ends_at: NOW + 60,
        files: 1,
        signatures: 0,
        file_limit: Some(3),
        signature_limit: None,
    });
    snapshot.capacity = skagent::listing::Capacity::new(1, 255);
    let text = render(&snapshot, NOW, false);
    ensure!(text.contains("files 1/3, signatures off, ends in 1 min"));
    ensure!(text.contains("1 active, 255 removed, 0 slots remaining"));
    Ok(())
}

#[test]
fn json_has_every_key_under_its_security_key() -> Result<()> {
    let listing = listing()?;
    let json = serde_json::to_value(&listing)?;
    let desk = json
        .get("security_keys")
        .and_then(|keys| keys.get(0))
        .context("no security key")?;
    ensure!(desk.get("name").and_then(|name| name.as_str()) == Some("Desk 5C NFC"));
    ensure!(desk.get("serial").and_then(serde_json::Value::as_u64) == Some(41_183_222));
    ensure!(desk.get("plugged_in").and_then(serde_json::Value::as_bool) == Some(true));
    // Keys right under their security key.
    let ssh = desk
        .get("ssh_keys")
        .and_then(|keys| keys.as_array())
        .context("no SSH keys")?;
    ensure!(ssh.len() == 2);
    ensure!(
        ssh.first()
            .and_then(|key| key.get("fingerprint"))
            .and_then(|fingerprint| fingerprint.as_str())
            == Some("SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ")
    );
    ensure!(
        json.pointer("/unbound/ssh_keys/0/label")
            .and_then(|label| label.as_str())
            == Some("backup")
    );
    // And read back as it was.
    ensure!(serde_json::from_value::<Listing>(json)? == listing);
    Ok(())
}

#[test]
fn times_read_in_few_words() {
    assert_eq!(lasting(NOW + 45, NOW), "45 s");
    assert_eq!(lasting(NOW + 60, NOW), "1 min");
    assert_eq!(lasting(NOW + 61, NOW), "2 min");
    assert_eq!(lasting(NOW + 3600, NOW), "1 h");
    assert_eq!(lasting(NOW + 7800, NOW), "2 h 10 min");
    assert_eq!(lasting(NOW - 5, NOW), "0 s");
    assert_eq!(unix_at(UNIX_EPOCH, Duration::from_secs(90)), 90);
}

fn derived(label: &str, policy: &str, unlocked_until: Option<u64>) -> skagent::listing::DerivedKey {
    skagent::listing::DerivedKey {
        label: label.to_owned(),
        emoji: None,
        fingerprint: "SHA256:jalMVVy35yUdN30DuOLL10qVb2tKTuGQ3Wl2Jd9oQuc".to_owned(),
        policy: policy.to_owned(),
        descriptor: format!("skagent:v1:portable:{policy}:{}", "0a".repeat(16)),
        line: "ssh-ed25519 AAAA… skagent:v1:…".to_owned(),
        pin_kept_until: None,
        unlocked_until,
        unchecked: false,
        destinations: Vec::new(),
    }
}

/// Derived keys under their security key: what recovers them, whether one
/// that unlocks is unlocked, and whether one from the configuration was
/// checked; removed ones apart, with their descriptors.
#[test]
fn derived_keys_say_what_derives_them_and_whether_they_are_unlocked() -> Result<()> {
    colored::control::set_override(false);
    let desk = Holder {
        serial: Some(41_183_222),
        ..Holder::default()
    };
    let mut listing = group(
        &config()?,
        &[],
        vec![
            Held::Derived(desk, derived("work laptop", "touch", None)),
            Held::Derived(desk, derived("ci runner", "unlocked", Some(NOW + 3600))),
            Held::Derived(
                desk,
                skagent::listing::DerivedKey {
                    unchecked: true,
                    destinations: vec!["jump".to_owned(), "jump>alice@build".to_owned()],
                    ..derived("kiosk", "unlocked-detached", None)
                },
            ),
        ],
        |_| None,
    );
    listing.removed = vec![derived("old laptop", "touch", None)];
    let [security_key] = listing.security_keys.as_slice() else {
        anyhow::bail!("not one security key: {listing:?}");
    };
    ensure!(security_key.keys.derived_keys.len() == 3 && security_key.keys.ssh_keys.is_empty());
    let text = render(&listing, NOW, false);
    for expected in [
        "🗝 work laptop:",
        &format!("Derived: skagent:v1:portable:touch:{}", "0a".repeat(16)),
        "Unlock: ✓ unlocked for 1 h",
        "Unlock: locked: its next use asks",
        "Checked: not yet: from the configuration, its first use checks it",
        "Only for: ├─ jump",
        "└─ jump>alice@build",
        "Removed:",
        "old laptop:",
        &format!("Descriptor: skagent:v1:portable:touch:{}", "0a".repeat(16)),
    ] {
        ensure!(text.contains(expected), "{expected:?} not in\n{text}");
    }
    // A touch key has no unlock to speak of.
    let work = text
        .split("work laptop:")
        .nth(1)
        .and_then(|after| after.split("ci runner:").next())
        .context("no work laptop")?;
    ensure!(!work.contains("Unlock"), "{work}");
    ensure!(
        text.matches("Checked:").count() == 1,
        "only the unchecked key says so\n{text}"
    );
    // In JSON, and read back as it was.
    let json = serde_json::to_value(&listing)?;
    ensure!(
        json.pointer("/security_keys/0/derived_keys/1/unlocked_until")
            .and_then(serde_json::Value::as_u64)
            == Some(NOW + 3600)
    );
    ensure!(
        json.pointer("/removed/0/label")
            .and_then(|label| label.as_str())
            == Some("old laptop")
    );
    ensure!(serde_json::from_value::<Listing>(json)? == listing);
    ensure!(serde_json::from_str::<Listing>(r#"{"security_keys":[]}"#).is_err());
    Ok(())
}
