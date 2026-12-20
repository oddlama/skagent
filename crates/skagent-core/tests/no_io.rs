//! The crate's sources name no API that reads files, starts processes or
//! opens sockets: what the agent does with the outside world stays in the
//! agent, and what is here can be tested with nothing but values.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::path::Path;

use anyhow::{Context as _, Result, ensure};

/// What doing I/O starts with in a path. `tokio` is in the crate for its
/// synchronization alone (its I/O features aren't even enabled).
const FORBIDDEN: [&str; 9] = [
    "std::fs",
    "std::net",
    "std::process",
    "std::os::unix::net",
    "std::os::fd",
    "tokio::fs",
    "tokio::net",
    "tokio::process",
    "rustix",
];

#[test]
fn the_sources_do_no_io() -> Result<()> {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut checked = 0_usize;
    for entry in std::fs::read_dir(&sources).context("listing the sources")? {
        let path = entry.context("listing the sources")?.path();
        if path.extension().is_none_or(|extension| extension != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        for (number, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            for forbidden in FORBIDDEN {
                ensure!(
                    !code.contains(forbidden),
                    "{}:{}: {forbidden} is I/O, which belongs in the agent",
                    path.display(),
                    number.saturating_add(1)
                );
            }
        }
        checked = checked.saturating_add(1);
    }
    ensure!(
        checked >= 10,
        "only {checked} sources found in {}",
        sources.display()
    );
    Ok(())
}
