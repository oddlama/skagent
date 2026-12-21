//! Configuration as read by startup and by the installed command.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::fs;
use std::process::Command;
use std::time::Duration;

use anyhow::{Result, ensure};
use skagent::config::settings::AgeAccess;
use skagent::serve::load_config;

#[test]
fn only_the_optional_missing_path_is_a_default() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let parent = directory.path().join("skagent");
    let path = parent.join("config.toml");
    let check = |explicit: bool| -> Result<bool> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_skagent"));
        command
            .env_remove("SKAGENT_CONFIG")
            .env("XDG_CONFIG_HOME", directory.path())
            .arg("check-config");
        if explicit {
            command.arg("--config").arg(&path);
        }
        Ok(command.output()?.status.success())
    };
    ensure!(check(false)? && !check(true)?);
    fs::write(&parent, "not a directory")?;
    ensure!(!check(false)? && !check(true)? && load_config(Some(&path)).is_err());
    fs::remove_file(&parent)?;
    fs::create_dir(&parent)?;
    for bad in [
        "[",
        "[age]\nenable=false\nforwarding=true",
        "[cache]\nidle='bad'",
        "[[cache.rules]]\napplication='ssh:'",
        "[batch]\nlifetime='9999999999s'",
    ] {
        fs::write(&path, bad)?;
        ensure!(
            !check(false)? && !check(true)? && load_config(Some(&path)).is_err(),
            "accepted {bad}"
        );
    }
    fs::write(&path, "[popup]\nunknown=true")?;
    ensure!(!check(false)? && !load_config(Some(&path))?.warnings().is_empty());
    fs::write(
        &path,
        "[agent]\npairing=false\n[age]\nenable=false\n[cache]\nlifetime='8h'\n[[cache.rules]]\napplication='ssh:one,two'\nidle='5m'\n[batch]\nlifetime='3m'",
    )?;
    ensure!(check(true)? && check(false)?);
    let settings = load_config(Some(&path))?.settings;
    ensure!(settings.age == AgeAccess::Disabled && !settings.pairing);
    ensure!(settings.batch_lifetime == Duration::from_secs(180));
    ensure!(settings.rules.len() == 1);
    Ok(())
}
