//! Cancellation while the control service is still opening a batch.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Context as _, Result, ensure};
use rustix::process::{Pid, Signal, kill_process};
use std::time::Duration;
use tokio::io::AsyncReadExt as _;
use tokio::net::UnixListener;
use tokio::process::Command;

#[tokio::test]
async fn interruption_before_the_reply_never_runs_the_command() -> Result<()> {
    let root = tempfile::tempdir()?;
    let directory = root.path().join("skagent/test");
    std::fs::create_dir_all(&directory)?;
    let listener = UnixListener::bind(directory.join("control.sock"))?;
    let marker = root.path().join("ran");
    for (signal, code) in [
        (Signal::INT, 130),
        (Signal::QUIT, 131),
        (Signal::TERM, 143),
        (Signal::HUP, 129),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_skagent"))
            .env("XDG_RUNTIME_DIR", root.path())
            .args(["batch", "--instance", "test", "--", "touch"])
            .arg(&marker)
            .kill_on_drop(true)
            .spawn()?;
        tokio::time::timeout(Duration::from_secs(10), async {
            let (mut stream, _) = listener.accept().await?;
            let _length = stream.read_u32().await?;
            let pid = Pid::from_raw(i32::try_from(child.id().context("missing batch PID")?)?)
                .context("invalid batch PID")?;
            kill_process(pid, signal)?;
            ensure!(child.wait().await?.code() == Some(code));
            ensure!(!marker.try_exists()?);
            anyhow::Ok(())
        })
        .await
        .context("waiting for batch cancellation")??;
    }
    Ok(())
}
