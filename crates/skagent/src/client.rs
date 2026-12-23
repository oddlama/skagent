//! Local control client. Only batch owners keep the stream after a reply.
use anyhow::{Context as _, Result, ensure};
use skagent_age::wire::{self, ListReply, NewReply};
use skagent_age::{Entry, Identity, Recipient, RecipientHash};
use skagent_control::{
    MAX_REPLY, Operation,
    batch::{BatchReply, BatchRequest},
    length,
};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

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

pub use skagent_control::Loaded;

/// Asks the agent to select a device, prompt and load its resident SSH keys
/// and note its age identities. No PIN or credential handle is carried by
/// this request/reply.
///
/// # Errors
/// Refuses an unreachable agent, failed loading or malformed control reply.
pub async fn load_keys(socket: &Path) -> Result<Loaded> {
    let reply = request(socket, Operation::Load, Vec::new()).await?;
    decode_loaded_count(&reply)
}

/// The exact three u32 counts of a resident load.
///
/// # Errors
/// Refuses a truncated or extended reply.
pub fn decode_loaded_count(details: &[u8]) -> Result<Loaded> {
    Loaded::decode(details)
}

/// Drops all cached PINs without removing any keys.
///
/// # Errors
/// Returns an error on a refusal or malformed reply.
pub async fn forget_pins(socket: &Path) -> Result<()> {
    let answer = request(socket, Operation::Forget, Vec::new()).await?;
    ensure!(answer.is_empty(), "unexpected data in forget reply");
    Ok(())
}

async fn connect(socket: &Path) -> Result<UnixStream> {
    UnixStream::connect(socket).await.with_context(|| {
        format!(
            "connecting to the agent's control socket at {} (is skagent running?)",
            socket.display()
        )
    })
}

pub(crate) async fn request(socket: &Path, op: Operation, data: Vec<u8>) -> Result<Vec<u8>> {
    let mut stream = connect(socket).await?;
    exchange(&mut stream, op, &data)
        .await
        .with_context(|| format!("asking {} for {op:?}", socket.display()))
}

/// Sends a typed request on a connection that the caller owns.
///
/// # Errors
/// Refuses oversized frames, mismatched versions or operations and negative replies.
pub async fn exchange(stream: &mut UnixStream, op: Operation, data: &[u8]) -> Result<Vec<u8>> {
    stream
        .write_all(&op.frame(None, data)?)
        .await
        .context("writing the control request")?;
    let mut header = [0; 4];
    stream
        .read_exact(&mut header)
        .await
        .context("reading the control header")?;
    let mut body = vec![0; length(header, MAX_REPLY)?];
    stream
        .read_exact(&mut body)
        .await
        .context("reading the control reply")?;
    Ok(op.reply(&body)?.to_vec())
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
    let details = request(socket, Operation::AgeNew, wire::new_request(another)).await?;
    NewReply::decode(&details)
}

/// Enroll a native, resident SSH key and format only its public part. A
/// credential handle, PIN or private key never crosses this connection.
///
/// # Errors
/// Refuses an occupied application, a failed operation or a malformed reply.
pub async fn ssh_enroll(
    socket: &Path,
    application: &skagent_fido::ResidentApplication,
) -> Result<String> {
    use ssh_agent_lib::ssh_key::{
        PublicKey,
        public::{Ed25519PublicKey, KeyData, SkEd25519},
    };
    let name = application.as_str();
    let reply = request(socket, Operation::SshEnroll, name.as_bytes().to_vec()).await
        .context("enrolling a resident SSH key; if creation was interrupted, use `skagent load` on this device before trying again")?;
    ensure!(
        !reply.is_empty(),
        "the security key already holds a credential for {name}; nothing was replaced. Use `skagent load` or choose another application"
    );
    let bytes = reply
        .as_slice()
        .try_into()
        .context("expected a 32-byte resident Ed25519 public key")?;
    let key = SkEd25519::new(Ed25519PublicKey(bytes), name);
    PublicKey::new(KeyData::SkEd25519(key), name)
        .to_openssh()
        .context("encoding the new resident SSH public key")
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
    let details = request(
        socket,
        Operation::SshNew,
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
    let details = request(
        socket,
        Operation::SshUnlock,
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
    let details = request(
        socket,
        Operation::SshRecover,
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
    let details = request(socket, Operation::AgeList, wire::simple_request()).await?;
    Ok(ListReply::decode(&details)?.identities)
}

/// What the agent holds, by security key (`skagent status`).
///
/// # Errors
///
/// Returns an error if the agent can't be reached, refuses, or answers
/// something else than a listing.
pub async fn list(socket: &Path) -> Result<crate::listing::Listing> {
    let details = request(
        socket,
        Operation::Status,
        skagent_control::STATUS_REQUEST.to_vec(),
    )
    .await?;
    serde_json::from_slice(&details).context("reading the agent's listing")
}

/// A batch the agent opened. It lasts while this is kept: dropping it
/// closes the connection, and the agent ends the batch.
pub struct Batch {
    _connection: UnixStream,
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
    let mut connection = connect(socket).await?;
    let details = exchange(&mut connection, Operation::Batch, &request.encode()?).await?;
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
