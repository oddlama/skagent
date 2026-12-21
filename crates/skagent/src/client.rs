//! Talking to a running agent, for `skagent forget`, `skagent load` and
//! `skagent age`.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use skagent_age::wire::{
    self, BATCH_EXTENSION, LIST_EXTENSION, ListReply, NEW_EXTENSION, NewReply,
};
use skagent_age::{Entry, Identity, Recipient, RecipientHash};
use skagent_control::batch::{BatchReply, BatchRequest};
use ssh_agent_lib::agent::Session as _;
use ssh_agent_lib::client::Client;
use ssh_agent_lib::error::AgentError;
use ssh_agent_lib::proto::{Extension, Unparsed};
use tokio::net::UnixStream;

use crate::agent::{FORGET_PINS_EXTENSION, LOAD_KEYS_EXTENSION};

/// Whether a FIDO security key is connected, for `skagent load
/// --if-connected`. Checked by the client: the agent's refusal reaches it
/// without a reason.
///
/// # Errors
///
/// Returns an error if the devices can't be listed.
pub fn security_key_connected() -> Result<bool> {
    Ok(!skagent_fido::hid_devices()
        .context("listing connected security keys")?
        .is_empty())
}

/// What a load found on the security key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loaded {
    /// Resident SSH keys, already loaded ones included.
    pub keys: u32,
    /// Age identities.
    pub age_identities: u32,
    /// Derived SSH keys the configuration names, added from the security
    /// key.
    pub derived_keys: u32,
}

/// Asks the agent to select a device, prompt and load its resident SSH keys
/// and note its age identities. No PIN or credential handle is carried by
/// this request/reply.
///
/// # Errors
/// Refuses an unreachable agent, failed loading or malformed extension reply.
pub async fn load_keys(socket: &Path) -> Result<Loaded> {
    let stream = UnixStream::connect(socket)
        .await
        .with_context(|| format!("connecting to the agent at {}", socket.display()))?;
    let reply = Client::new(stream)
        .extension(Extension {
            name: LOAD_KEYS_EXTENSION.to_owned(),
            details: Unparsed::from(Vec::new()),
        })
        .await
        .with_context(|| {
            format!(
                "asking {} to load resident SSH keys; check the agent log for the refusal reason",
                socket.display()
            )
        })?
        .context("the agent returned no resident-loading result")?;
    decode_loaded_count(&reply)
}

/// Validates the loading extension's reply before reporting success: three
/// big-endian counts, the SSH keys, the age identities and the derived keys
/// added; two from an agent from before derived keys, which adds none.
///
/// # Errors
/// Refuses an unexpected extension name or payload length.
pub fn decode_loaded_count(reply: &Extension) -> Result<Loaded> {
    ensure!(
        reply.name == LOAD_KEYS_EXTENSION,
        "unexpected resident-loading reply name"
    );
    let details = reply.details.as_ref();
    let (chunks, rest) = details.as_chunks::<4>();
    let counts: Vec<u32> = chunks.iter().copied().map(u32::from_be_bytes).collect();
    // An agent from before derived keys says two: it added none.
    let (keys, age_identities, derived_keys) = match (counts.as_slice(), rest) {
        ([keys, age_identities, derived_keys], []) => (*keys, *age_identities, *derived_keys),
        ([keys, age_identities], []) => (*keys, *age_identities, 0),
        _ => bail!("resident-loading reply must contain two or three u32 counts"),
    };
    Ok(Loaded {
        keys,
        age_identities,
        derived_keys,
    })
}

/// Asks the agent at `socket` to drop all cached PINs.
///
/// # Errors
///
/// Returns an error if the agent can't be reached or refuses (e.g. it's not
/// skagent).
pub async fn forget_pins(socket: &Path) -> Result<()> {
    let stream = UnixStream::connect(socket)
        .await
        .with_context(|| format!("connecting to the agent at {}", socket.display()))?;
    let reply = Client::new(stream)
        .extension(Extension {
            name: FORGET_PINS_EXTENSION.to_owned(),
            details: Unparsed::from(Vec::new()),
        })
        .await
        .with_context(|| {
            format!(
                "asking the agent at {} to forget its PINs (is it skagent?)",
                socket.display()
            )
        })?;
    if reply.is_some() {
        bail!(
            "the agent at {} answered {FORGET_PINS_EXTENSION} with data",
            socket.display()
        );
    }
    Ok(())
}

/// Sends the extension `name` to the agent's socket for age requests and
/// returns the details of its reply.
async fn age_request(socket: &Path, name: &str, details: Vec<u8>) -> Result<Vec<u8>> {
    let mut connection = age_connection(socket).await?;
    age_request_on(&mut connection, socket, name, details).await
}

/// A connection to the agent's socket for age requests.
async fn age_connection(socket: &Path) -> Result<Client<UnixStream>> {
    let stream = UnixStream::connect(socket).await.with_context(|| {
        format!(
            "connecting to the agent's socket for age requests at {} (is skagent running?)",
            socket.display()
        )
    })?;
    Ok(Client::new(stream))
}

/// [`age_request`] on a connection that is kept.
async fn age_request_on(
    connection: &mut Client<UnixStream>,
    socket: &Path,
    name: &str,
    details: Vec<u8>,
) -> Result<Vec<u8>> {
    let answered = connection
        .extension(Extension {
            name: name.to_owned(),
            details: Unparsed::from(details),
        })
        .await;
    let reply = match answered {
        Ok(reply) => reply,
        // A refusal says no more than that it is one.
        Err(AgentError::Failure | AgentError::ExtensionFailure) => bail!(
            "the agent at {} refused; its log says why",
            socket.display()
        ),
        Err(error) => {
            return Err(error).with_context(|| format!("asking the agent at {}", socket.display()));
        }
    }
    .context("the agent answered without data")?;
    ensure!(reply.name == name, "the agent answered another request");
    Ok(reply.details.into_bytes())
}

/// Asks the agent to create an age identity on a security key. The agent
/// asks for the PIN, and the key for two touches. `another`: also on a
/// security key that holds an identity already.
///
/// # Errors
///
/// Returns an error if the agent can't be reached, refuses, or answers
/// something else than a recipient.
pub async fn age_new(socket: &Path, another: bool) -> Result<NewReply> {
    let details = age_request(socket, NEW_EXTENSION, wire::new_request(another)).await?;
    NewReply::decode(&details)
}

/// Asks the agent to derive the new SSH key `key` from a security key
/// (and for a per-host key, this machine's TPM). The agent asks for the
/// PIN, and the key for a touch (two where it creates the credential).
/// Returns the new key's public key line, or why none was made where the
/// user can do something about it: the security key that holds no
/// credential where creating one wasn't asked for, or a key bound to the
/// Secure Boot state on a machine without it.
///
/// # Errors
///
/// Returns an error if the agent can't be reached, refuses, or answers
/// something else than a public key line.
pub async fn ssh_new(
    socket: &Path,
    key: &crate::derived::control::NewKey,
) -> Result<std::result::Result<String, crate::derived::control::NotMade>> {
    let details = age_request(
        socket,
        crate::derived::control::NEW_EXTENSION,
        crate::derived::control::new_request(key)?,
    )
    .await?;
    crate::derived::control::decode_new_key_reply(&details)
}

/// Unlocks the derived key `key` names (by fingerprint, descriptor or
/// public key line), or the only one that unlocks.
///
/// # Errors
///
/// Returns an error if the agent can't be reached or refuses, or answers
/// something else than an unlock's reply.
pub async fn ssh_unlock(
    socket: &Path,
    key: Option<&str>,
) -> Result<crate::derived::control::UnlockReply> {
    let details = age_request(
        socket,
        crate::derived::control::UNLOCK_EXTENSION,
        crate::derived::control::unlock_request(key)?,
    )
    .await?;
    crate::derived::control::decode_unlock_reply(&details)
}

/// Brings back the removed derived key `text` names (a descriptor, or a
/// public key line with one) and returns its public key line. A per-host
/// key unknown here needs the complete line to verify its identity.
///
/// # Errors
///
/// Returns an error if `text` names no key, the agent can't be reached or
/// refuses, or answers something else than a key line.
pub async fn ssh_recover(socket: &Path, text: &str) -> Result<String> {
    let details = age_request(
        socket,
        crate::derived::control::RECOVER_EXTENSION,
        crate::derived::control::recover_request(text)?,
    )
    .await?;
    crate::derived::control::decode_recover_reply(&details)
}

/// The age identities the agent knows: the recipient of each, where the
/// agent derived it on this machine already.
///
/// # Errors
///
/// Returns an error if the agent can't be reached, refuses, or answers
/// something else than a list.
pub async fn age_list(socket: &Path) -> Result<Vec<Option<Recipient>>> {
    let details = age_request(socket, LIST_EXTENSION, wire::simple_request()).await?;
    Ok(ListReply::decode(&details)?.identities)
}

/// What the agent holds, by security key (`skagent list`).
///
/// # Errors
///
/// Returns an error if the agent can't be reached, refuses, or answers
/// something else than a listing.
pub async fn list(socket: &Path) -> Result<crate::listing::Listing> {
    let details = age_request(socket, crate::listing::EXTENSION, wire::simple_request()).await?;
    serde_json::from_slice(&details).context("reading the agent's listing")
}

/// A batch the agent opened. It lasts while this is kept: dropping it
/// closes the connection, and the agent ends the batch.
pub struct Batch {
    _connection: Client<UnixStream>,
    lasts: Duration,
}

impl std::fmt::Debug for Batch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Batch")
            .field("lasts", &self.lasts)
            .finish_non_exhaustive()
    }
}

impl Batch {
    /// How long the batch lasts at most.
    #[must_use]
    pub fn lasts(&self) -> Duration {
        self.lasts
    }
}

/// Asks the agent for a batch for this process: decryptions and signatures
/// asked for by its descendants take one touch together for each key.
/// `lasting`: how long at most (`None`: as long as the agent allows).
/// `files`, `signatures`: how many at most (`None`: no number). `command`:
/// what the batch is for, shown to the user.
///
/// # Errors
///
/// Returns an error if the agent can't be reached, opens no batch, answers
/// something else, or doesn't say it keeps to `files` and `signatures`.
pub async fn open_batch(
    socket: &Path,
    lasting: Option<Duration>,
    files: Option<u32>,
    signatures: Option<u32>,
    command: &str,
) -> Result<Batch> {
    let seconds = u32::try_from(lasting.unwrap_or_default().as_secs())
        .context("the batch's duration is too long")?;
    let request = BatchRequest {
        seconds,
        command: command.to_owned(),
        files,
        signatures,
    };
    let mut connection = age_connection(socket).await?;
    let details =
        age_request_on(&mut connection, socket, BATCH_EXTENSION, request.encode()?).await?;
    let reply = BatchReply::decode(&details)?;
    ensure!(
        reply.files == files,
        "the agent opened a batch for {:?} files, not the {files:?} asked for",
        reply.files
    );
    ensure!(
        reply.signatures == signatures,
        "the agent opened a batch for {:?} signatures, not the {signatures:?} asked for",
        reply.signatures
    );
    Ok(Batch {
        _connection: connection,
        lasts: Duration::from_secs(u64::from(reply.seconds)),
    })
}

/// The content of an identity file for `recipient`: what `age -d -i` takes
/// to decrypt through the agent, and `age -e -i` to encrypt without it. The
/// comment is for people and for tools that read the recipient from it.
///
/// # Errors
/// Returns an error if the identity cannot be encoded.
pub fn identity_file(recipient: &Recipient) -> Result<String> {
    Ok(format!(
        "# skagent age identity: no secret in here, the key is on a security key.\n\
         # Recipient: {recipient}\n\
         {}\n",
        Identity::Named(recipient.clone()).encode()?
    ))
}

/// The content of an identity file for any of `recipients`, in that order:
/// `age -d -i` decrypts with whichever of their security keys is at hand.
/// In full, `age -e -i` encrypts to all of them without the agent;
/// `short` names them by hashes, which `age -e -i` refuses. The comments
/// name the recipients for people.
///
/// # Errors
///
/// Returns an error for no recipients, or more than an identity names.
pub fn any_of_identity_file(recipients: &[Recipient], short: bool) -> Result<String> {
    ensure!(!recipients.is_empty(), "no recipients to name");
    if let ([only], false) = (recipients, short) {
        return identity_file(only);
    }
    let entries = recipients
        .iter()
        .map(|recipient| {
            if short {
                Entry::Hashed(RecipientHash::of(recipient))
            } else {
                Entry::Full(recipient.clone())
            }
        })
        .collect();
    let identity = Identity::AnyOf(entries);
    // Encoded first: a line that can't be written is an error, not a
    // file without its identity.
    let line = identity.encode()?;
    let mut file = String::from(
        "# skagent age identity: no secret in here, the keys are on security keys.\n\
         # Decrypts with whichever of these is plugged in, tried in this order:\n",
    );
    for recipient in recipients {
        writeln!(file, "# Recipient: {recipient}").context("writing the identity file")?;
    }
    if short {
        file.push_str(
            "# It names them by hashes: encrypt to the recipients above with `age -r`.\n",
        );
    }
    file.push_str(&line);
    file.push('\n');
    Ok(file)
}
