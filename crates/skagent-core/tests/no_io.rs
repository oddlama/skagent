//! A source tripwire for direct file, process and socket APIs. Not a proof:
//! macros and transitive dependencies can still perform I/O.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use syn::UseTree;
use syn::visit::{self, Visit};

/// The first direct I/O reference in a source file, including grouped imports.
#[derive(Default)]
struct Check(Option<String>);

impl Check {
    fn path(&mut self, path: &str) {
        for prefix in [
            "std::fs",
            "std::net",
            "std::process",
            "std::os::unix::net",
            "std::os::fd",
            "tokio::fs",
            "tokio::net",
            "tokio::process",
            "rustix",
        ] {
            if path == prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|tail| tail.starts_with("::"))
            {
                self.0.get_or_insert_with(|| path.to_owned());
            }
        }
    }

    fn import(&mut self, prefix: &str, tree: &UseTree) {
        match tree {
            UseTree::Group(group) => {
                for item in &group.items {
                    self.import(prefix, item);
                }
            }
            UseTree::Path(path) => self.import(&format!("{prefix}{}::", path.ident), &path.tree),
            UseTree::Name(name) => self.path(&format!("{prefix}{}", name.ident)),
            UseTree::Rename(name) => self.path(&format!("{prefix}{}", name.ident)),
            UseTree::Glob(_) => self.path(prefix),
        }
    }
}

impl<'ast> Visit<'ast> for Check {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.import("", &item.tree);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        self.path(
            &path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::"),
        );
        visit::visit_path(self, path);
    }
}

fn check(text: &str) -> Result<()> {
    let mut check = Check::default();
    check.visit_file(&syn::parse_file(text)?);
    if let Some(api) = check.0 {
        anyhow::bail!("{api} is I/O, which belongs in the agent");
    }
    Ok(())
}

fn walk(directory: &Path) -> Result<()> {
    for entry in
        std::fs::read_dir(directory).with_context(|| format!("listing {}", directory.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            walk(&path)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            check(&std::fs::read_to_string(&path)?)
                .with_context(|| format!("checking {}", path.display()))?;
        }
    }
    Ok(())
}

#[test]
fn grouped_and_direct_paths_are_checked() -> Result<()> {
    for text in [
        "use std::{fmt, fs::{File as F}};",
        "use tokio::{sync, net};",
        "fn f() { std::process::exit(1); }",
        "use rustix::fs::*;",
    ] {
        ensure!(check(text).is_err(), "missed {text}");
    }
    check("use std::{fmt, time::Instant}; // std::fs")
}

#[test]
fn the_sources_do_no_io() -> Result<()> {
    walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"))
}
