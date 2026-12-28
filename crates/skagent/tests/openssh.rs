//! Stock ssh-add against an isolated agent. No login session, devices or VM.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::path::Path;
use std::process::Stdio;

use anyhow::{Context as _, Result, bail, ensure};
use skagent::agent::SkAgent;
use skagent::serve::remembered_at;
use skagent::signer::Signer;
use ssh_agent_lib::proto::PrivateCredential;
use ssh_agent_lib::ssh_key::{LineEnding, PrivateKey};
use support::{RunningAgent, TIMEOUT};
use tokio::process::Command;

async fn ssh_add(socket: &Path, args: &[&str], expected: i32) -> Result<String> {
    let program = std::env::var_os("SKAGENT_TEST_SSH_ADD")
        .context("run in nix develop for SKAGENT_TEST_SSH_ADD")?;
    let output = tokio::time::timeout(
        TIMEOUT,
        Command::new(program)
            .env_clear()
            .env("SSH_AUTH_SOCK", socket)
            .env("SSH_ASKPASS_REQUIRE", "never")
            .current_dir(socket.parent().context("missing socket directory")?)
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .with_context(|| format!("timeout running ssh-add {args:?}"))?
    .context("running ssh-add")?;
    ensure!(
        output.status.code() == Some(expected),
        "ssh-add {args:?}: {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).context("decoding ssh-add output")
}

async fn start(socket: &Path, state: &Path) -> Result<RunningAgent> {
    let (keys, age, derived) = remembered_at(Some(state), true);
    let signer = Signer::default().without_security_keys();
    RunningAgent::start_with(
        socket,
        SkAgent::with_stores(signer, keys, age, derived, None),
    )
    .await
}

#[tokio::test]
async fn openssh_loads_restricts_and_removes_a_remembered_stub() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("agent.sock");
    let PrivateCredential::Key { privkey, comment } = support::sk_credential(1, "smoke")? else {
        bail!("expected a plain sk stub");
    };
    let key = PrivateKey::new(privkey, comment)?;
    key.write_openssh_file(dir.path().join("stub"), LineEnding::LF)?;
    let public = key.public_key().to_openssh()?;
    let agent = start(&socket, dir.path()).await?;
    ssh_add(&socket, &["-c", "stub"], 1).await?;
    ssh_add(&socket, &["-L"], 1).await?;
    ssh_add(&socket, &["stub"], 0).await?;
    agent.stop().await?;

    let agent = start(&socket, dir.path()).await?;
    ensure!(ssh_add(&socket, &["-L"], 0).await?.trim() == public);
    ssh_add(&socket, &["-t", "600", "stub"], 0).await?;
    ensure!(ssh_add(&socket, &["-L"], 0).await?.trim() == public);
    agent.stop().await?;

    let agent = start(&socket, dir.path()).await?;
    ssh_add(&socket, &["-L"], 1).await?;
    ssh_add(&socket, &["stub"], 0).await?;
    ssh_add(&socket, &["-d", "stub"], 0).await?;
    ssh_add(&socket, &["-L"], 1).await?;
    agent.stop().await
}
