//! A public recovery snapshot, not an authorization list. Only include fields
//! needed to choose and check a key, never the rest of the live inventory.

use std::fs::File;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use serde::Serialize;
use ssh_key::HashAlg;
use tempfile::NamedTempFile;

use super::descriptor::{Recovery, check_line};
use crate::listing::{DerivedKey, Listing};

/// Stable format independent of the status protocol and the agent's state file.
#[derive(Serialize)]
struct Export<'a> {
    version: u8,
    keys: Vec<Record<'a>>,
}

/// The complete line is the input to `ssh recover`. Removed records must
/// never be taken as an instruction to re-enable a key.
#[derive(Serialize)]
struct Record<'a> {
    line: &'a str,
    fingerprint: &'a str,
    algorithm: &'static str,
    policy: &'static str,
    mode: &'static str,
    removed: bool,
    verified: bool,
}

fn record(key: &DerivedKey, removed: bool) -> Result<Record<'_>> {
    check_line(&key.line)?;
    let recovery: Recovery = key.line.parse()?;
    let descriptor = recovery.descriptor;
    let public = recovery.public.context("missing recovery public key")?;
    ensure!(
        public.fingerprint(HashAlg::Sha256).to_string() == key.fingerprint
            && descriptor.to_string() == key.descriptor
            && descriptor.policy.label() == key.policy,
        "inconsistent public key in the agent's recovery inventory"
    );
    Ok(Record {
        line: &key.line,
        fingerprint: &key.fingerprint,
        algorithm: descriptor.key_type.ssh_name(),
        policy: descriptor.policy.label(),
        mode: descriptor.mode.label(),
        removed,
        verified: !key.unchecked,
    })
}

/// Write a complete, nonempty inventory to a new owner-only file.
///
/// # Errors
/// Refuses inconsistent listings, an existing destination, or a failure to
/// persist the file. A directory sync error leaves the published file intact.
pub fn save(listing: &Listing, path: &Path) -> Result<usize> {
    if let Some(problem) = listing.stores.ssh.warning() {
        anyhow::bail!("cannot export a complete recovery inventory: ssh.toml is {problem}");
    }
    let mut keys = listing
        .security_keys
        .iter()
        .flat_map(|device| &device.keys.derived_keys)
        .chain(&listing.unbound.derived_keys)
        .map(|key| record(key, false))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        keys.len() == listing.capacity.active && listing.removed.len() == listing.capacity.removed,
        "incomplete recovery inventory"
    );
    for key in &listing.removed {
        keys.push(record(key, true)?);
    }
    ensure!(
        !keys.is_empty(),
        "no derived SSH records to export; check the instance and ssh.toml"
    );
    keys.sort_unstable_by_key(|key| key.fingerprint);
    let count = keys.len();
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = NamedTempFile::new_in(parent)
        .with_context(|| format!("creating a recovery file in {}", parent.display()))?;
    serde_json::to_writer_pretty(&mut tmp, &Export { version: 1, keys })
        .with_context(|| format!("writing recovery records for {}", path.display()))?;
    tmp.write_all(b"\n")
        .and_then(|()| tmp.as_file().sync_all())
        .with_context(|| format!("syncing recovery records for {}", path.display()))?;
    tmp.persist_noclobber(path).with_context(|| {
        format!(
            "saving {} without replacing an existing backup",
            path.display()
        )
    })?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .with_context(|| {
            format!(
                "{} was created but couldn't sync {}",
                path.display(),
                parent.display()
            )
        })?;
    Ok(count)
}
