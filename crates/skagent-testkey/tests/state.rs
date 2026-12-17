//! `--state-file`: a copy of the file is the same key, its hmac-secret
//! randomness and the catalog's entries included.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Context as _, Result, ensure};
use ciborium::Value;
use skagent_testkey::callbacks::Callbacks;
use skagent_testkey::catalog::Catalog;
use skagent_testkey::state::{self, Enrolled, State};
use soft_fido2::{
    Credential, CredentialBackupState, CredentialKey, Extensions, RelyingParty, User,
};
use soft_fido2_ctap::SecBytes;

fn credential(byte: u8) -> Credential {
    Credential {
        id: vec![byte; 32],
        rp: RelyingParty {
            id: "skagent:ssh".to_owned(),
            name: None,
        },
        user: User {
            id: vec![byte; 16],
            name: None,
            display_name: None,
        },
        sign_count: 3,
        alg: -8,
        key: CredentialKey::software(SecBytes::new(vec![byte; 32])),
        created: 1,
        discoverable: true,
        backup_state: CredentialBackupState::default(),
        extensions: Extensions {
            cred_protect: Some(3),
            hmac_secret: Some(true),
            cred_random: Some(SecBytes::new(vec![byte.wrapping_add(1); 32])),
        },
    }
}

#[test]
fn a_state_reads_back_as_written() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("key.cbor");
    ensure!(state::read(&file)?.is_none(), "a state without a file");
    let enrolled = Enrolled {
        id: vec![1; 32],
        public: Value::Map(vec![(Value::Integer(1.into()), Value::Integer(1.into()))]),
        protection: 3,
    };
    state::write(
        &file,
        &State {
            credentials: vec![credential(1), credential(2)],
            catalog: vec![enrolled.clone()],
        },
    )?;
    let read = state::read(&file)?.context("no state")?;
    ensure!(read.credentials == [credential(1), credential(2)]);
    ensure!(
        read.credentials
            .first()
            .and_then(|first| first.extensions.cred_random.as_ref())
            .is_some_and(|random| random.as_slice() == [2; 32]),
        "the hmac-secret randomness changed"
    );
    // The store and the catalog take what was read, and give it back.
    let callbacks = Callbacks::with_credentials(read.credentials);
    let mut held = callbacks
        .undo_handle()
        .credentials()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    held.sort_by(|one, other| one.id.cmp(&other.id));
    ensure!(held == [credential(1), credential(2)]);
    let entries = Catalog::from_entries(read.catalog).entries();
    let [entry] = entries.as_slice() else {
        anyhow::bail!("{} entries", entries.len());
    };
    ensure!(entry.id == enrolled.id && entry.public == enrolled.public && entry.protection == 3);
    std::fs::write(&file, b"not a state")?;
    ensure!(state::read(&file).is_err(), "took a broken file");
    Ok(())
}
