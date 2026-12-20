//! Asking the user for the PIN: through pinentry (default) or an askpass
//! program, like OpenSSH's ssh-agent uses. Either way the answer goes
//! straight into locked memory and is checked to be a valid FIDO PIN.
//!
//! The same programs confirm what a touch grants beyond its own request
//! (a batch) when no PIN is asked for that could say it.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
pub use skagent_fido::{PIN_MAX_BYTES, PIN_MIN_BYTES};
use skagent_secret::SecretBuffer;
use tokio::io::AsyncReadExt as _;
use tokio::process::Command;
use zeroize::Zeroize as _;

use crate::pinentry::{Dialog, Pinentry};

/// At or below this many retries left, prompts warn about them.
pub const LOW_RETRIES: u32 = 3;

/// Longest a PIN prompt may stay open. The request holds its security key
/// (and shared access to all keys) while the prompt is open, so an abandoned
/// dialog would otherwise block touch selection, and through the
/// writer-preferring lock every other signature, indefinitely.
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(60);

/// What the user is asked about.
#[derive(Debug, Clone, Copy)]
pub struct PinRequest<'a> {
    /// The key as the user knows it, e.g. `alice@example.com yubikey:1 (SHA256:...)`.
    pub key: &'a str,
    /// PIN attempts the device has left, if known.
    pub retries: Option<u32>,
    /// What went wrong last time, e.g. a wrong PIN.
    pub error: Option<&'a str>,
    /// Whether a touch follows the PIN: yes for signatures, no for loading
    /// resident keys (credential management needs no touch).
    pub then_touch: bool,
    /// What the signature is for, e.g. `log in as "git" to …`.
    pub purpose: Option<&'a str>,
}

impl PinRequest<'_> {
    fn retries_warning(&self) -> Option<String> {
        self.retries
            .filter(|&retries| retries <= LOW_RETRIES)
            .map(|retries| format!("{retries} PIN attempts left before the key locks"))
    }

    /// One-line prompt for askpass programs.
    #[must_use]
    pub fn askpass_text(&self) -> String {
        let mut text = String::new();
        if let Some(error) = self.error {
            text.push_str(error);
            text.push_str(". ");
        }
        text.push_str("Enter PIN for ");
        text.push_str(self.key);
        if let Some(purpose) = self.purpose {
            text.push_str(" to ");
            text.push_str(purpose);
        }
        if self.then_touch {
            text.push_str(", then touch the key");
        }
        if let Some(warning) = self.retries_warning() {
            text.push_str(" (");
            text.push_str(&warning);
            text.push(')');
        }
        text
    }

    /// Description for the pinentry dialog: as long as one Assuan line
    /// takes, what the request is for shortened first, then the key's name
    /// ([`fitting_description`]). What follows them stays whole.
    #[must_use]
    pub fn pinentry_description(&self) -> String {
        fitting_description(self.key, self.purpose, |key, purpose| {
            self.description(key, purpose)
        })
    }

    fn description(&self, key: &str, purpose: Option<&str>) -> String {
        let mut text = format!("Enter the PIN of the security key holding\n{key}");
        if let Some(purpose) = purpose {
            text.push_str("\n\nRequest: ");
            text.push_str(purpose);
            text.push('.');
        }
        if self.then_touch {
            text.push_str("\n\nThen touch the key when it blinks.");
        }
        if let Some(warning) = self.retries_warning() {
            text.push_str("\n\n");
            text.push_str(&warning);
            text.push('.');
        }
        text
    }
}

/// What the user is asked to agree to before a touch that grants more than
/// its own request, e.g. a batch.
#[derive(Debug, Clone, Copy)]
pub struct ConfirmRequest<'a> {
    /// The key as the user knows it, like [`PinRequest::key`].
    pub key: &'a str,
    /// What the touch grants, e.g. `decrypt the files … (a batch)`.
    pub purpose: &'a str,
}

impl ConfirmRequest<'_> {
    /// One-line question for askpass programs.
    #[must_use]
    pub fn askpass_text(&self) -> String {
        format!("Use {} to {}? Then touch the key", self.key, self.purpose)
    }

    /// Description for the pinentry dialog, fitted to one Assuan line like
    /// [`PinRequest::pinentry_description`].
    #[must_use]
    pub fn pinentry_description(&self) -> String {
        fitting_description(self.key, Some(self.purpose), |key, purpose| {
            format!(
                "Use the security key holding\n{key}\n\nRequest: {}.\n\nThen touch the key \
                 when it blinks.",
                purpose.unwrap_or_default()
            )
        })
    }
}

/// The longest description `compose` makes of `key` and `purpose` that fits
/// one Assuan line (`SETDESC`): whole if it fits, else with `purpose` cut
/// short (`…`), and only if that isn't enough, `key` too. Text from another
/// machine can be long in bytes (names of up to 64 characters of up to 4
/// bytes each, up to 16 hops), and a line too long would fail the request.
/// If nothing fits, the shortest is returned, and sending it fails.
#[must_use]
pub fn fitting_description(
    key: &str,
    purpose: Option<&str>,
    compose: impl Fn(&str, Option<&str>) -> String,
) -> String {
    let fits = |text: &String| crate::pinentry::fits_line("SETDESC", text);
    let whole = compose(key, purpose);
    if fits(&whole) {
        return whole;
    }
    let shortened_purpose = |kept: usize| {
        let purpose = purpose.map(|purpose| cut(purpose, kept));
        compose(key, purpose.as_deref())
    };
    let purpose_chars = purpose.map_or(0, |purpose| purpose.chars().count());
    if let Some(text) = longest(purpose_chars, &shortened_purpose, &fits) {
        return text;
    }
    let shortened_key = |kept: usize| {
        let purpose = purpose.map(|purpose| cut(purpose, 0));
        compose(&cut(key, kept), purpose.as_deref())
    };
    let key_chars = key.chars().count();
    longest(key_chars, &shortened_key, &fits).unwrap_or_else(|| shortened_key(0))
}

/// `make(kept)` for the largest `kept` up to `most` whose text `fits`, if
/// any does. The texts grow with `kept`.
fn longest(
    most: usize,
    make: &impl Fn(usize) -> String,
    fits: &impl Fn(&String) -> bool,
) -> Option<String> {
    let (mut low, mut high) = (0_usize, most);
    let mut best = None;
    while low <= high {
        let middle = low.saturating_add(high.saturating_sub(low) / 2);
        let text = make(middle);
        if fits(&text) {
            best = Some(text);
            low = middle.saturating_add(1);
        } else if let Some(lower) = middle.checked_sub(1) {
            high = lower;
        } else {
            break;
        }
    }
    best
}

/// The first `kept` characters of `text`, and `…` if there were more.
fn cut(text: &str, kept: usize) -> String {
    let mut characters = text.chars();
    let mut shortened: String = characters.by_ref().take(kept).collect();
    if characters.next().is_some() {
        shortened.push('…');
    }
    shortened
}

/// The user didn't agree: they said no, closed the dialog, or let it time
/// out. The request ends; it isn't tried without what it asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declined;

impl fmt::Display for Declined {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the user didn't confirm")
    }
}

impl std::error::Error for Declined {}

/// Whether `error` says that the user didn't confirm.
#[must_use]
pub fn declined(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<Declined>().is_some())
}

/// Whether an askpass program's answer to a confirmation is yes, as OpenSSH
/// takes it (`ask_permission` in `readpass.c`): up to the first line break,
/// empty or `yes` in any case. A program that ignores the hint and asks for
/// a passphrase instead gets yes from an empty answer only.
#[must_use]
pub fn confirmed(answer: &[u8]) -> bool {
    let line = answer
        .iter()
        .position(|&byte| byte == b'\r' || byte == b'\n')
        .and_then(|end| answer.get(..end))
        .unwrap_or(answer);
    line.is_empty() || line.eq_ignore_ascii_case(b"yes")
}

/// How PINs are asked for.
#[derive(Debug, Clone)]
pub enum PinPrompt {
    /// A pinentry program (Assuan).
    Pinentry(Pinentry),
    /// An askpass program.
    Askpass(Askpass),
}

impl PinPrompt {
    /// Asks the user for the PIN described by `request`, for at most
    /// [`PROMPT_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// Returns an error if the prompt fails, is cancelled or times out, or
    /// the answer isn't a valid FIDO PIN.
    pub async fn ask(&self, request: &PinRequest<'_>) -> Result<SecretBuffer> {
        self.ask_within(request, PROMPT_TIMEOUT).await
    }

    /// [`PinPrompt::ask`] with an explicit time limit. On timeout the prompt
    /// program is killed (`kill_on_drop`), which closes its dialog.
    ///
    /// # Errors
    ///
    /// Like [`PinPrompt::ask`].
    pub async fn ask_within(
        &self,
        request: &PinRequest<'_>,
        timeout: Duration,
    ) -> Result<SecretBuffer> {
        tokio::time::timeout(timeout, self.ask_unbounded(request))
            .await
            .map_err(|_elapsed| {
                anyhow!(
                    "no PIN was entered within {} s, the prompt was closed",
                    timeout.as_secs()
                )
            })?
    }

    /// Asks the user to confirm `request`, for at most [`PROMPT_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// Returns [`Declined`] if the user says no, closes the dialog or lets it
    /// time out, and another error if the prompt can't be shown.
    pub async fn confirm(&self, request: &ConfirmRequest<'_>) -> Result<()> {
        self.confirm_within(request, PROMPT_TIMEOUT).await
    }

    /// [`PinPrompt::confirm`] with an explicit time limit. On timeout the
    /// prompt program is killed, which closes its dialog.
    ///
    /// # Errors
    ///
    /// Like [`PinPrompt::confirm`].
    pub async fn confirm_within(
        &self,
        request: &ConfirmRequest<'_>,
        timeout: Duration,
    ) -> Result<()> {
        let answered = tokio::time::timeout(timeout, async {
            match self {
                Self::Askpass(askpass) => askpass.confirm(&request.askpass_text()).await,
                Self::Pinentry(pinentry) => {
                    pinentry
                        .confirm("skagent", &request.pinentry_description())
                        .await
                }
            }
        })
        .await;
        answered.map_err(|_elapsed| {
            anyhow::Error::new(Declined).context(format!(
                "nothing was confirmed within {} s, the prompt was closed",
                timeout.as_secs()
            ))
        })?
    }

    async fn ask_unbounded(&self, request: &PinRequest<'_>) -> Result<SecretBuffer> {
        match self {
            Self::Askpass(askpass) => askpass.ask_pin(&request.askpass_text()).await,
            Self::Pinentry(pinentry) => {
                let description = request.pinentry_description();
                let answer = pinentry
                    .get_pin(&Dialog {
                        title: "skagent",
                        description: &description,
                        prompt: "PIN:",
                        error: request.error,
                    })
                    .await?;
                checked_pin(answer.expose())
            }
        }
    }
}

/// Room for the longest PIN plus a `\r\n`.
const ANSWER_CAPACITY: usize = PIN_MAX_BYTES + 2;

/// Runs askpass programs.
#[derive(Debug, Clone)]
pub struct Askpass {
    program: PathBuf,
}

impl Askpass {
    /// Uses `program` for prompts.
    #[must_use]
    pub fn new(program: PathBuf) -> Self {
        Self { program }
    }

    /// The askpass program.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Asks for a FIDO PIN with `prompt`.
    ///
    /// # Errors
    ///
    /// Returns an error if the program can't run, is cancelled (non-zero
    /// exit) or answers with something that isn't a valid PIN.
    pub async fn ask_pin(&self, prompt: &str) -> Result<SecretBuffer> {
        let mut child = prompt_command(&self.program)
            .arg(prompt)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("starting askpass program {}", self.program.display()))?;
        let mut stdout = child.stdout.take().with_context(|| {
            format!(
                "reading the answer of askpass program {}",
                self.program.display()
            )
        })?;

        let mut answer = SecretBuffer::with_capacity(ANSWER_CAPACITY)?;
        let mut chunk = [0_u8; 64];
        let read = read_into(&mut stdout, &mut chunk, &mut answer).await;
        chunk.zeroize();
        read.with_context(|| {
            format!(
                "reading the answer of askpass program {}",
                self.program.display()
            )
        })?;

        let status = child
            .wait()
            .await
            .with_context(|| format!("waiting for askpass program {}", self.program.display()))?;
        if !status.success() {
            bail!(
                "the PIN prompt was cancelled ({} exited with {status})",
                self.program.display()
            );
        }
        pin_from_answer(&answer)
    }

    /// Asks to confirm `prompt`, with `SSH_ASKPASS_PROMPT=confirm` like
    /// OpenSSH's agent. The hint says what to show; nothing proves that the
    /// program showed it. Yes is an exit status of 0 with an answer
    /// [`confirmed`] takes for yes.
    ///
    /// # Errors
    ///
    /// Returns [`Declined`] for anything but yes, and another error if the
    /// program can't run.
    pub async fn confirm(&self, prompt: &str) -> Result<()> {
        let mut child = prompt_command(&self.program)
            .arg(prompt)
            .env("SSH_ASKPASS_PROMPT", "confirm")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("starting askpass program {}", self.program.display()))?;
        let mut stdout = child.stdout.take().with_context(|| {
            format!(
                "reading the answer of askpass program {}",
                self.program.display()
            )
        })?;
        // A program that ignores the hint may answer with a PIN: whatever it
        // says goes into locked memory.
        let mut answer = SecretBuffer::with_capacity(ANSWER_CAPACITY)?;
        let mut chunk = [0_u8; 64];
        // More than a PIN's worth isn't yes, and isn't read on.
        let complete = read_into(&mut stdout, &mut chunk, &mut answer)
            .await
            .is_ok();
        chunk.zeroize();
        drop(stdout);
        let status = child
            .wait()
            .await
            .with_context(|| format!("waiting for askpass program {}", self.program.display()))?;
        if complete && status.success() && confirmed(answer.expose()) {
            return Ok(());
        }
        Err(anyhow::Error::new(Declined).context(format!(
            "askpass program {} didn't confirm ({status})",
            self.program.display()
        )))
    }
}

async fn read_into(
    stdout: &mut tokio::process::ChildStdout,
    chunk: &mut [u8; 64],
    answer: &mut SecretBuffer,
) -> Result<()> {
    loop {
        let count = stdout.read(chunk).await.context("reading from the pipe")?;
        if count == 0 {
            return Ok(());
        }
        let Some(bytes) = chunk.get(..count) else {
            bail!("read returned more bytes than the buffer holds");
        };
        answer
            .extend_from_slice(bytes)
            .context("the answer is longer than any valid PIN")?;
    }
}

/// Turns an askpass answer into a PIN: strips one trailing `\n` or `\r\n`
/// and checks the length (4 to 63 bytes).
///
/// # Errors
///
/// Returns an error if the PIN is too short or too long. The message never
/// contains the PIN.
pub fn pin_from_answer(answer: &SecretBuffer) -> Result<SecretBuffer> {
    let bytes = answer.expose();
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    checked_pin(bytes)
}

/// Checks that `bytes` is a valid FIDO PIN (4 to 63 bytes) and copies it
/// into locked memory.
///
/// # Errors
///
/// Returns an error if the length is off. The message never contains the PIN.
pub fn checked_pin(bytes: &[u8]) -> Result<SecretBuffer> {
    if bytes.len() < PIN_MIN_BYTES || bytes.len() > PIN_MAX_BYTES {
        bail!(
            "a FIDO PIN has {PIN_MIN_BYTES} to {PIN_MAX_BYTES} bytes, the answer had {}",
            bytes.len()
        );
    }
    SecretBuffer::from_slice(bytes).context("storing the PIN in locked memory")
}

/// The environment variable that makes libwayland-client log its protocol.
const WAYLAND_DEBUG: &str = "WAYLAND_DEBUG";

/// A command for a prompt program (pinentry, askpass, the popup): it gets
/// stdio and the agent's environment but for [`WAYLAND_DEBUG`], nothing else
/// of the agent's, and is killed when the request is dropped (a client that
/// disconnects takes its prompt along).
pub(crate) fn prompt_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command
        // systemd's socket activation variables are the agent's.
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_FDNAMES")
        // With it the Wayland client library writes every message it gets
        // to stderr, each key of a typed PIN among them, and a prompt's
        // stderr is the agent's: the journal.
        .env_remove(WAYLAND_DEBUG)
        .kill_on_drop(true);
    // Neither the agent socket nor an open security key.
    skagent_fds::inherit_stdio_only(command.as_std_mut());
    command
}
