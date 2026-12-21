//! skagent's files in `$XDG_STATE_HOME/skagent`: what it learned and keeps
//! across restarts (which security key holds which key, the keys to offer).
//! Nothing in them is secret. They're written privately (0600, in a 0700
//! directory) to a new file of a name of its own, which is then renamed over
//! the old one, and the directory synced: a crash leaves the old file or the
//! new one, and once [`write()`] returned, the new one.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, ensure};
use serde::Serialize;
use serde::de::DeserializeOwned;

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

/// Where skagent's file `name` lives: `$XDG_STATE_HOME/skagent/name`, else
/// `$HOME/.local/state/skagent/name`.
///
/// # Errors
///
/// Returns an error if neither variable gives an absolute path.
pub fn state_path(
    name: &str,
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Result<PathBuf> {
    let absolute = |value: Option<&OsStr>| {
        value
            .map(Path::new)
            .filter(|path| path.is_absolute())
            .map(Path::to_path_buf)
    };
    let base = absolute(xdg_state_home)
        .or_else(|| absolute(home).map(|home| home.join(".local").join("state")))
        .context("neither XDG_STATE_HOME nor HOME is an absolute path")?;
    Ok(base.join("skagent").join(name))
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
