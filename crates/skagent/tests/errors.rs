//! Finding a typed error wherever it is in an `anyhow::Error`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::fmt;

use anyhow::{Context as _, anyhow};
use skagent::errors::{find, has};

/// What is looked for.
#[derive(Debug, PartialEq, Eq)]
struct Wanted(u32);

impl fmt::Display for Wanted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "wanted {}", self.0)
    }
}

impl std::error::Error for Wanted {}

/// A library's error whose source is what is looked for.
#[derive(Debug)]
struct Wrapping(Wanted);

impl fmt::Display for Wrapping {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("something failed")
    }
}

impl std::error::Error for Wrapping {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Something else of the same shape.
#[derive(Debug)]
struct Other;

impl fmt::Display for Other {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("other")
    }
}

impl std::error::Error for Other {}

fn failing() -> anyhow::Result<()> {
    Err(anyhow!("the device refused"))
}

#[test]
fn finds_the_error_itself() {
    let error = anyhow::Error::new(Wanted(1)).context("signing");
    assert_eq!(find::<Wanted>(&error), Some(&Wanted(1)));
}

/// What anyhow's chain misses: it yields a context's wrapper.
#[test]
fn finds_a_context_under_further_contexts() {
    let error = failing()
        .context(Wanted(2))
        .context("asking the security key")
        .context("signing")
        .err();
    assert_eq!(error.as_ref().and_then(find::<Wanted>), Some(&Wanted(2)));
}

/// What anyhow's downcast misses: it doesn't look below a library's error.
#[test]
fn finds_a_source_below_another_error() {
    let error = anyhow::Error::new(Wrapping(Wanted(3))).context("reading the file");
    assert_eq!(find::<Wanted>(&error), Some(&Wanted(3)));
}

#[test]
fn finds_nothing_where_there_is_nothing() {
    let error = anyhow::Error::new(Other).context("signing");
    assert!(!has::<Wanted>(&error));
    assert!(has::<Other>(&error));
}
