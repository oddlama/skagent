//! skagent's files in `$XDG_STATE_HOME/skagent`: what it learned and keeps
//! across restarts (which security key holds which key, the keys to offer).
//! Nothing in them is secret. They're written privately (0600, in a 0700
//! directory) to a new file of a name of its own, which is then renamed over
//! the old one, and the directory synced: a crash leaves the old file or the
//! new one, and once [`write()`] returned, the new one.

use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use anyhow::{Context as _, Result, anyhow, ensure};
use serde::Serialize;
use serde::de::DeserializeOwned;

thread_local! {
    // Only the agent's own pool allows in-place blocking. A library caller
    // may use a current-thread runtime or a LocalSet that forbids it.
    static AGENT_WORKER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The agent's multi-thread runtime, with worker handoff during file commits.
/// Keep its worker threads for ordinary Tokio tasks, not local executors.
#[must_use]
pub fn runtime_builder() -> tokio::runtime::Builder {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder
        .enable_all()
        .on_thread_start(|| AGENT_WORKER.set(true));
    builder
}

/// Hand the executor's work to another thread, not the transaction. The
/// current writer keeps its locks until the durability result is known:
/// no cancellation point, background write or reordering across commits.
pub(crate) fn commit<T>(path: &Path, write: impl FnOnce() -> T) -> T {
    let started = std::time::Instant::now();
    let result = if AGENT_WORKER.get() {
        tokio::task::block_in_place(write)
    } else {
        write()
    };
    tracing::debug!(file = %path.display(), elapsed_ms = crate::logging::millis(started.elapsed()), "finished inventory write attempt");
    result
}

/// Whether an inventory can be trusted as a persistent snapshot, not just
/// used for the remainder of this agent's lifetime.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Health {
    /// A valid snapshot, including a new, empty store.
    #[default]
    Ready,
    /// No state directory or persistence disabled.
    Memory,
    /// The file could not be decoded and must not be overwritten.
    Unreadable,
    /// The writer lock couldn't be obtained.
    ReadOnly,
    /// The in-memory changes have not been saved.
    Pending,
    /// The replacement is visible but the directory sync failed.
    Uncertain,
}

impl Health {
    /// What an operator should do before treating the state as durable.
    #[must_use]
    pub const fn warning(self) -> Option<&'static str> {
        match self {
            Self::Ready => None,
            Self::Memory => Some("memory only; no persistent store"),
            Self::Unreadable => Some("unreadable; inspect the file and restart skagent"),
            Self::ReadOnly => Some("read only; check the writer lock and restart skagent"),
            Self::Pending => Some("changes not saved; check storage and retry before restarting"),
            Self::Uncertain => {
                Some("durability uncertain; inspect the file before restarting skagent")
            }
        }
    }
}

/// A best-effort inventory stays usable after a failed write. Keep the
/// failure visible and retry the whole snapshot even on an unchanged load.
#[derive(Debug)]
pub(crate) struct Snapshot {
    path: Option<std::path::PathBuf>,
    pub(crate) health: Health,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            path: None,
            health: Health::Memory,
        }
    }
}

impl Snapshot {
    pub(crate) fn at(path: std::path::PathBuf) -> Self {
        Self {
            path: Some(path),
            health: Health::Ready,
        }
    }

    pub(crate) fn unreadable() -> Self {
        Self {
            path: None,
            health: Health::Unreadable,
        }
    }

    pub(crate) fn pending(&self) -> bool {
        matches!(self.health, Health::Pending | Health::Uncertain)
    }

    pub(crate) fn save(
        &mut self,
        changed: bool,
        write: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<()> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        if !changed && !self.pending() {
            return Ok(());
        }
        let result = commit(path, || write(path));
        self.health = match &result {
            Ok(()) => Health::Ready,
            Err(error) if crate::errors::has::<DurabilityUnknown>(error) => Health::Uncertain,
            Err(_) => Health::Pending,
        };
        if let Err(error) = &result {
            tracing::warn!(file = %path.display(), error = %format!("{error:#}"), "inventory changes are not durable");
        }
        result
    }
}

/// The only supported on-disk schema. The version is mandatory.
pub const FORMAT_VERSION: u32 = 1;

/// A visible replacement whose durability could not be established.
#[derive(Debug)]
pub struct DurabilityUnknown;

impl std::fmt::Display for DurabilityUnknown {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("file replaced, durability uncertain; inspect the file before restarting")
    }
}

impl std::error::Error for DurabilityUnknown {}

/// Sync the parent of each newly created directory, including the first
/// instance directory created for the lock before a store is written.
pub(crate) fn create_directory(path: &Path) -> Result<()> {
    let mut missing = Vec::new();
    for directory in path.ancestors().take_while(|p| !p.as_os_str().is_empty()) {
        if directory
            .try_exists()
            .with_context(|| format!("checking {}", directory.display()))?
        {
            break;
        }
        missing.push(directory);
    }
    for directory in missing.into_iter().rev() {
        let parent = directory
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let opened =
            fs::File::open(parent).with_context(|| format!("opening {}", parent.display()))?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)
            .with_context(|| format!("creating {}", directory.display()))?;
        opened.sync_all().with_context(|| {
            format!(
                "syncing {} after creating {}",
                parent.display(),
                directory.display()
            )
        })?;
    }
    Ok(())
}

/// `text`, what `file` holds, as `T`, if it is of [`FORMAT_VERSION`].
///
/// # Errors
///
/// Returns an error if `text` isn't TOML, is of another format version, or
/// isn't a `T`.
pub fn parse<T: DeserializeOwned>(file: &Path, text: &str) -> Result<T> {
    /// The version alone, whatever else the file holds.
    #[derive(serde::Deserialize)]
    struct Format {
        version: u32,
    }
    let Format { version } =
        toml::from_str(text).with_context(|| format!("parsing {}", file.display()))?;
    ensure!(
        version == FORMAT_VERSION,
        "{} is of format version {version}, and this skagent reads {FORMAT_VERSION} only: \
         written by a newer one?",
        file.display()
    );
    toml::from_str(text).with_context(|| format!("parsing {}", file.display()))
}

/// The text of a state file: `header` (comments), then `contents` as TOML.
///
/// # Errors
///
/// Returns an error if `contents` can't be written as TOML.
pub fn text<T: Serialize>(header: &str, contents: &T) -> Result<String> {
    let body = toml::to_string(contents).context("writing a state file as TOML")?;
    Ok(format!("{header}\n{body}"))
}

/// The file's text, or `None` if there is no such file.
///
/// # Errors
///
/// Returns an error if the file exists and can't be read as UTF-8 text.
pub fn read(file: &Path) -> Result<Option<String>> {
    match fs::read_to_string(file) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", file.display())),
    }
}

/// Takes the lock of `file` for as long as the returned file is open: an
/// exclusive `flock` on `<file>.lock` next to it (private, made with its
/// directory if missing). `None` if another process holds it. The lock
/// isn't on `file` itself, which [`write`] replaces.
///
/// # Errors
///
/// Returns an error if the directory or the lock file can't be made or
/// opened, or locking fails for another reason.
pub(crate) fn lock(file: &Path) -> Result<Option<fs::File>> {
    let directory = file
        .parent()
        .with_context(|| format!("{} has no parent directory", file.display()))?;
    create_directory(directory)?;
    let mut name = file
        .file_name()
        .with_context(|| format!("{} has no file name", file.display()))?
        .to_owned();
    name.push(".lock");
    let path = file.with_file_name(name);
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    match rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(lock)),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
        Err(error) => Err(error).with_context(|| format!("locking {}", path.display())),
    }
}

/// Replaces `file` with `text`: written to a new, private file of a name of
/// its own first (so two writers never write into one file), synced, renamed
/// over the old one, and the rename synced through the directory. When this
/// returns, `file` holds `text` across a crash.
///
/// # Errors
///
/// Returns an error if the directory can't be made, or writing, syncing or
/// renaming fails. Only [`DurabilityUnknown`] means the new file is visible.
pub fn write(file: &Path, text: &str) -> Result<()> {
    write_with(file, text, fs::File::sync_all)
}

pub(crate) fn write_with(
    file: &Path,
    text: &str,
    sync: fn(&fs::File) -> std::io::Result<()>,
) -> Result<()> {
    let directory = file
        .parent()
        .with_context(|| format!("{} has no parent directory", file.display()))?;
    create_directory(directory)?;
    let opened =
        fs::File::open(directory).with_context(|| format!("opening {}", directory.display()))?;
    let mut prefix = std::ffi::OsString::from(".");
    prefix.push(
        file.file_name()
            .with_context(|| format!("{} has no file name", file.display()))?,
    );
    prefix.push(".");
    let mut new = tempfile::Builder::new()
        .prefix(&prefix)
        .suffix(".new")
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile_in(directory)
        .with_context(|| format!("creating a new file next to {}", file.display()))?;
    new.write_all(text.as_bytes())
        .and_then(|()| new.as_file().sync_all())
        .with_context(|| format!("writing {}", new.path().display()))?;
    new.persist(file)
        .map_err(|error| error.error)
        .with_context(|| format!("renaming the new file over {}", file.display()))?;
    sync(&opened)
        .with_context(|| {
            format!(
                "syncing {} after replacing {}",
                directory.display(),
                file.display()
            )
        })
        .context(DurabilityUnknown)
}

/// `bytes` as lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut text, byte| {
            // Writing to a String can't fail.
            let _ = write!(text, "{byte:02x}");
            text
        },
    )
}

/// Hex of 1 to `max` bytes.
pub(crate) fn parse_hex(text: &str, max: usize) -> Result<Vec<u8>> {
    ensure!(
        !text.is_empty()
            && text.len().is_multiple_of(2)
            && text.len() <= max.saturating_mul(2)
            && text.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{text:?} is not hex of 1 to {max} bytes"
    );
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).context("hex")?;
            u8::from_str_radix(pair, 16).context("hex")
        })
        .collect()
}

/// Hex of exactly `N` bytes.
pub(crate) fn parse_fixed<const N: usize>(text: &str) -> Result<[u8; N]> {
    parse_hex(text, N)?
        .try_into()
        .map_err(|bytes: Vec<u8>| anyhow!("{} bytes instead of {N}", bytes.len()))
}
