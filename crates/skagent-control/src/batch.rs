//! The command and limits of a batch of file and/or signature requests.
use anyhow::{Context as _, Result, ensure};
/// Longest command line shown for a batch, in bytes.
pub const MAX_COMMAND_BYTES: usize = 256;

/// The version every message starts with.
const VERSION: u8 = 1;

/// Reads from a message, front to back.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self
            .0
            .split_at_checked(length)
            .with_context(|| format!("the message ends {length} bytes early or more"))?;
        self.0 = rest;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8> {
        self.take(1)?.first().copied().context("no byte")
    }

    fn u32(&mut self) -> Result<usize> {
        let bytes: [u8; 4] = self.take(4)?.try_into().context("no length")?;
        usize::try_from(u32::from_be_bytes(bytes)).context("a length beyond this machine")
    }

    fn string(&mut self) -> Result<&'a [u8]> {
        let length = self.u32()?;
        self.take(length)
    }

    fn version(&mut self) -> Result<()> {
        let version = self.byte()?;
        ensure!(
            version == VERSION,
            "message version {version}, this skagent speaks version {VERSION}"
        );
        Ok(())
    }

    /// The numbers of a batch that may follow at the end: none; a number
    /// of files, not zero; or a number of files (zero: none) and a number
    /// of signatures, not zero. Written so that a reader that knows only
    /// files refuses a batch with a number of signatures.
    fn numbers(&mut self) -> Result<(Option<u32>, Option<u32>)> {
        if self.0.is_empty() {
            return Ok((None, None));
        }
        let bytes: [u8; 4] = self.take(4)?.try_into().context("no number of files")?;
        let files = u32::from_be_bytes(bytes);
        if self.0.is_empty() {
            ensure!(files > 0, "a batch for no files");
            return Ok((Some(files), None));
        }
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .context("no number of signatures")?;
        let signatures = u32::from_be_bytes(bytes);
        ensure!(signatures > 0, "a batch for no signatures");
        Ok(((files > 0).then_some(files), Some(signatures)))
    }

    fn end(self) -> Result<()> {
        ensure!(
            self.0.is_empty(),
            "{} bytes after the end of the message",
            self.0.len()
        );
        Ok(())
    }
}

/// A batch's numbers, as [`Reader::numbers`] reads them.
fn put_numbers(out: &mut Vec<u8>, files: Option<u32>, signatures: Option<u32>) {
    match (files, signatures) {
        (None, None) => {}
        (Some(files), None) => out.extend_from_slice(&files.to_be_bytes()),
        (files, Some(signatures)) => {
            out.extend_from_slice(&files.unwrap_or(0).to_be_bytes());
            out.extend_from_slice(&signatures.to_be_bytes());
        }
    }
}

fn put_u32(out: &mut Vec<u8>, value: usize) -> Result<()> {
    let value = u32::try_from(value).context("a length that doesn't fit the protocol")?;
    out.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    put_u32(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
}

/// Asks for a batch: decryptions asked for by the requester's descendants
/// take one touch together, for a limited time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRequest {
    /// How long the batch may last at most. Zero: as long as the agent
    /// allows. The agent never grants more than it allows.
    pub seconds: u32,
    /// The command the batch is for, to show to the user. At most
    /// [`MAX_COMMAND_BYTES`] of UTF-8.
    pub command: String,
    /// How many files the batch decrypts at most (`skagent batch --files`).
    /// Only sent when given, at the end: an agent that doesn't know it
    /// refuses the request for the bytes after its end, instead of opening
    /// a batch without the limit.
    pub files: Option<u32>,
    /// How many SSH signatures it makes at most (`--signatures`). Sent
    /// after the files, then always given (zero for none), so that an agent
    /// that knows only files refuses the request.
    pub signatures: Option<u32>,
}

impl BatchRequest {
    /// The request's details.
    ///
    /// # Errors
    ///
    /// Returns an error if the command is longer than
    /// [`MAX_COMMAND_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        ensure!(
            self.command.len() <= MAX_COMMAND_BYTES,
            "a command of {} bytes; at most {MAX_COMMAND_BYTES} are shown",
            self.command.len()
        );
        ensure!(self.files != Some(0), "a batch for no files");
        ensure!(self.signatures != Some(0), "a batch for no signatures");
        let mut out = vec![VERSION];
        out.extend_from_slice(&self.seconds.to_be_bytes());
        put_string(&mut out, self.command.as_bytes())?;
        put_numbers(&mut out, self.files, self.signatures);
        Ok(out)
    }

    /// A request from its details.
    ///
    /// # Errors
    ///
    /// Returns an error for anything but one well-formed request.
    pub fn decode(details: &[u8]) -> Result<Self> {
        let mut reader = Reader(details);
        reader.version()?;
        let seconds: [u8; 4] = reader.take(4)?.try_into().context("no duration")?;
        let command = reader.string()?;
        ensure!(
            command.len() <= MAX_COMMAND_BYTES,
            "a command of {} bytes; at most {MAX_COMMAND_BYTES} are shown",
            command.len()
        );
        let command = std::str::from_utf8(command)
            .context("the command isn't UTF-8")?
            .to_owned();
        let (files, signatures) = reader.numbers()?;
        reader.end()?;
        Ok(Self {
            seconds: u32::from_be_bytes(seconds),
            command,
            files,
            signatures,
        })
    }
}

/// What the agent answers to a [`BatchRequest`] it grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchReply {
    /// How long the batch lasts at most.
    pub seconds: u32,
    /// How many files it decrypts at most: what the request asked for, said
    /// back so the tool knows the agent keeps to it. Absent when the request
    /// gave none.
    pub files: Option<u32>,
    /// How many signatures it makes at most, said back the same way.
    pub signatures: Option<u32>,
}

impl BatchReply {
    /// The reply's details.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![VERSION];
        out.extend_from_slice(&self.seconds.to_be_bytes());
        put_numbers(&mut out, self.files, self.signatures);
        out
    }

    /// A reply from its details.
    ///
    /// # Errors
    ///
    /// Returns an error for anything but one well-formed reply.
    pub fn decode(details: &[u8]) -> Result<Self> {
        let mut reader = Reader(details);
        reader.version()?;
        let seconds: [u8; 4] = reader.take(4)?.try_into().context("no duration")?;
        let (files, signatures) = reader.numbers()?;
        reader.end()?;
        Ok(Self {
            seconds: u32::from_be_bytes(seconds),
            files,
            signatures,
        })
    }
}
