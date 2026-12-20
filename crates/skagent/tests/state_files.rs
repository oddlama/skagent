//! Writing skagent's state files: private, whole, and nothing left behind.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize};
use skagent::state_files::{FORMAT_VERSION, parse, read, text, write};

/// The names in `directory`, sorted.
fn names(directory: &Path) -> Result<Vec<String>> {
    let mut names = fs::read_dir(directory)
        .context("listing the directory")?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}

#[test]
fn writes_a_private_file_in_a_private_directory() -> Result<()> {
    let base = tempfile::tempdir()?;
    let file = base.path().join("skagent").join("bindings.toml");
    write(&file, "a = 1\n")?;
    ensure!(read(&file)?.as_deref() == Some("a = 1\n"));
    let mode =
        |path: &Path| -> Result<u32> { Ok(fs::metadata(path)?.permissions().mode() & 0o777) };
    ensure!(mode(&file)? == 0o600, "file mode {:o}", mode(&file)?);
    let directory = base.path().join("skagent");
    ensure!(
        mode(&directory)? == 0o700,
        "directory mode {:o}",
        mode(&directory)?
    );
    Ok(())
}

#[test]
fn replaces_the_file_and_leaves_nothing_else() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("keys.toml");
    write(&file, "old\n")?;
    write(&file, "new\n")?;
    ensure!(read(&file)?.as_deref() == Some("new\n"));
    let names = names(directory.path())?;
    ensure!(names == ["keys.toml"], "left behind: {names:?}");
    Ok(())
}

#[test]
fn a_missing_file_reads_as_none() -> Result<()> {
    let directory = tempfile::tempdir()?;
    ensure!(read(&directory.path().join("age.toml"))?.is_none());
    Ok(())
}

/// Two agents writing one file at once: each write is whole, and the file
/// ends up as one of them, never a mix of both or a file one of them
/// was still writing.
#[test]
fn concurrent_writers_never_mix() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let file = directory.path().join("bindings.toml");
    let texts: Vec<String> = (0..8_u8)
        .map(|writer| format!("{}\n", char::from(b'a'.saturating_add(writer))).repeat(4096))
        .collect();
    std::thread::scope(|scope| -> Result<()> {
        let writers: Vec<_> = texts
            .iter()
            .map(|text| {
                let file = &file;
                scope.spawn(move || -> Result<()> {
                    for _round in 0..20 {
                        write(file, text)?;
                    }
                    Ok(())
                })
            })
            .collect();
        for writer in writers {
            writer
                .join()
                .map_err(|_panic| anyhow::anyhow!("a writer panicked"))??;
        }
        Ok(())
    })?;
    let written = read(&file)?.context("the file is gone")?;
    ensure!(
        texts.contains(&written),
        "the file is none of the writes ({} bytes)",
        written.len()
    );
    let names = names(directory.path())?;
    ensure!(names == ["bindings.toml"], "left behind: {names:?}");
    Ok(())
}

/// A state file's shape, as the stores declare theirs.
#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Entries {
    #[serde(default = "first")]
    version: u32,
    #[serde(default)]
    entry: Vec<Entry>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Entry {
    comment: String,
}

fn first() -> u32 {
    FORMAT_VERSION
}

#[test]
fn a_file_from_before_versions_is_of_the_first() -> Result<()> {
    let file = Path::new("keys.toml");
    let read: Entries = parse(file, "# skagent\n\n[[entry]]\ncomment = \"a\"\n")?;
    ensure!(read.version == 1 && read.entry.len() == 1);
    let read: Entries = parse(file, "version = 1\n")?;
    ensure!(read.entry.is_empty());
    Ok(())
}

#[test]
fn a_file_of_another_version_is_refused() -> Result<()> {
    let refused = parse::<Entries>(Path::new("ssh.toml"), "version = 2\n\n[[entry]]\nnew = 1\n")
        .err()
        .context("read a newer file")?;
    let said = format!("{refused:#}");
    ensure!(said.contains("format version 2"), "{said}");
    Ok(())
}

/// What a key comment may hold comes back as it was: quotes, backslashes,
/// line breaks and other controls.
#[test]
fn what_is_written_reads_back_as_it_was() -> Result<()> {
    let written = Entries {
        version: FORMAT_VERSION,
        entry: vec![
            Entry {
                comment: "plain".to_owned(),
            },
            Entry {
                comment: "\"quoted\" \\ back\nslash\ttab\u{1b}[31m\u{7f}".to_owned(),
            },
        ],
    };
    let header = "# skagent's test file\n# two lines\n";
    let text = text(header, &written)?;
    ensure!(text.starts_with(header), "{text}");
    ensure!(text.contains("version = 1"), "{text}");
    let read: Entries = parse(Path::new("test.toml"), &text)?;
    ensure!(read == written, "{read:?}");
    Ok(())
}
