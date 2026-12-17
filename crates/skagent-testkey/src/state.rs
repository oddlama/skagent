//! What `--state-file` keeps of the test key between runs, so that the same
//! key can be plugged into another machine: its credentials, secrets
//! included, and what the catalog recorded of them. Plain CBOR: test-only.

use std::path::Path;

use anyhow::{Context as _, Result};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use soft_fido2::Credential;

/// The key's credentials and their catalog entries.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
    /// Every stored credential, with its private key and hmac-secret
    /// randomness.
    pub credentials: Vec<Credential>,
    /// What [`crate::catalog::Catalog`] recorded at their enrollments.
    pub catalog: Vec<Enrolled>,
}

/// One credential's catalog entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Enrolled {
    /// The credential's id.
    pub id: Vec<u8>,
    /// Its public COSE key.
    pub public: Value,
    /// Its credProtect policy.
    pub protection: u8,
}

/// The state in `file`, if there is one.
///
/// # Errors
///
/// Returns an error if the file can't be read or isn't a state.
pub fn read(file: &Path) -> Result<Option<State>> {
    let bytes = match std::fs::read(file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", file.display()));
        }
    };
    ciborium::from_reader(bytes.as_slice())
        .map(Some)
        .with_context(|| format!("decoding {}", file.display()))
}

/// Writes `state` to `file`, replacing it at once.
///
/// # Errors
///
/// Returns an error if it can't be written.
pub fn write(file: &Path, state: &State) -> Result<()> {
    let mut bytes = Vec::new();
    ciborium::into_writer(state, &mut bytes).context("encoding the test key's state")?;
    let staged = file.with_extension("new");
    std::fs::write(&staged, bytes).with_context(|| format!("writing {}", staged.display()))?;
    std::fs::rename(&staged, file).with_context(|| format!("replacing {}", file.display()))
}
