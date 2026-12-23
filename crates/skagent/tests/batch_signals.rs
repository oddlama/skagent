//! Cancellation while the control service is still opening a batch.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Context as _, Result, ensure};
use rustix::process::{Pid, Signal, kill_process, kill_process_group};
use skagent_control::{Operation, Outcome, batch::BatchReply};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::process::Command;

#[tokio::test]
async fn direct_and_group_signals_end_a_running_command() -> Result<()> {
    let root = tempfile::tempdir()?;
    let directory = root.path().join("skagent/test");
    std::fs::create_dir_all(&directory)?;
    let listener = UnixListener::bind(directory.join("control.sock"))?;
    let reply = BatchReply {
        seconds: 60,
        files: None,
        signatures: None,
    }
    .encode();
    let frame = Operation::Batch.frame(Some(Outcome::Answer), &reply)?;
    for group in [false, true] {
        for (signal, code) in [
            (Signal::INT, 130),
            (Signal::QUIT, 131),
            (Signal::TERM, 143),
            (Signal::HUP, 129),
        ] {
            let mut child = Command::new(env!("CARGO_BIN_EXE_skagent"))
                .env("XDG_RUNTIME_DIR", root.path())
                .args(["batch", "--instance", "test", "--", "cat"])
                .process_group(0)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            tokio::time::timeout(Duration::from_secs(10), async {
                let (mut stream, _) = listener.accept().await?;
                let length = usize::try_from(stream.read_u32().await?)?;
                ensure!(length <= skagent_control::MAX_REQUEST);
                stream.read_exact(&mut vec![0; length]).await?;
                stream.write_all(&frame).await?;
                // The actual command must have exec'd and be reading before
                // signalling. Keep stdin alive across wait(), which would
                // otherwise close it and give the command an ordinary EOF.
                let mut input = child.stdin.take().context("missing input")?;
                input.write_all(b"x\n").await?;
                ensure!(
                    child
                        .stdout
                        .as_mut()
                        .context("missing output")?
                        .read_u8()
                        .await?
                        == b'x'
                );
                let pid = Pid::from_raw(i32::try_from(child.id().context("missing batch PID")?)?)
                    .context("invalid batch PID")?;
                if group {
                    kill_process_group(pid, signal)?;
                } else {
                    kill_process(pid, signal)?;
                }
                ensure!(
                    child.wait().await?.code() == Some(code),
                    "{signal:?}, group: {group}"
                );
                anyhow::Ok(())
            })
            .await
            .with_context(|| format!("waiting for {signal:?} cancellation, group: {group}"))??;
        }
    }
    Ok(())
}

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
