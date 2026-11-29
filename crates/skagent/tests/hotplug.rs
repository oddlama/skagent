//! Noticing hidraw nodes coming and going, in a directory standing in for
//! `/dev`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use skagent::hotplug::{Changes, Watcher};

const SOON: Duration = Duration::from_secs(5);

async fn next(watcher: &mut Watcher) -> Result<Changes> {
    tokio::time::timeout(SOON, watcher.next())
        .await
        .context("no change noticed")?
}

#[tokio::test]
async fn hidraw_nodes_coming_and_going_are_noticed() -> Result<()> {
    let dev = tempfile::tempdir()?;
    let mut watcher = Watcher::new(dev.path())?;
    let node = dev.path().join("hidraw3");

    fs::write(&node, "")?;
    let plugged = next(&mut watcher).await?;
    ensure!(plugged.appeared && !plugged.gone, "{plugged:?}");

    // udev granting access to a node changes its permissions.
    fs::set_permissions(&node, fs::Permissions::from_mode(0o660))?;
    let granted = next(&mut watcher).await?;
    ensure!(granted.appeared && !granted.gone, "{granted:?}");

    fs::remove_file(&node)?;
    let unplugged = next(&mut watcher).await?;
    ensure!(unplugged.gone && !unplugged.appeared, "{unplugged:?}");
    Ok(())
}

#[tokio::test]
async fn a_burst_is_one_change() -> Result<()> {
    let dev = tempfile::tempdir()?;
    let mut watcher = Watcher::new(dev.path())?;
    // A replug: the old node goes, the new one comes.
    fs::write(dev.path().join("hidraw4"), "")?;
    fs::remove_file(dev.path().join("hidraw4"))?;
    fs::write(dev.path().join("hidraw5"), "")?;
    let replugged = next(&mut watcher).await?;
    ensure!(replugged.appeared && replugged.gone, "{replugged:?}");
    let later = tokio::time::timeout(Duration::from_millis(300), watcher.next()).await;
    ensure!(later.is_err(), "the burst was told twice: {later:?}");
    Ok(())
}

#[tokio::test]
async fn other_nodes_are_left_alone() -> Result<()> {
    let dev = tempfile::tempdir()?;
    let mut watcher = Watcher::new(dev.path())?;
    fs::write(dev.path().join("ttyUSB0"), "")?;
    fs::remove_file(dev.path().join("ttyUSB0"))?;
    let noticed = tokio::time::timeout(Duration::from_millis(300), watcher.next()).await;
    ensure!(noticed.is_err(), "{noticed:?}");
    Ok(())
}

#[tokio::test]
async fn a_directory_that_goes_away_ends_the_watch() -> Result<()> {
    let dev = tempfile::tempdir()?;
    let mut watcher = Watcher::new(dev.path())?;
    let path = dev.path().to_owned();
    dev.close()?;
    let ended = next(&mut watcher).await;
    ensure!(
        ended.is_err(),
        "still watching {}: {ended:?}",
        path.display()
    );
    Ok(())
}
