//! Open a batch tied to a control connection and its pinned tool.
use super::{AgentSession, OpenBatch};
use crate::peer::Program;
use anyhow::{Context as _, Result, ensure};
use skagent_control::batch::{BatchReply, BatchRequest};
use skagent_core::batch::{Command, Numbers};
use skagent_core::display::{self, MAX_COMMAND_CHARS};
use std::sync::Arc;
use std::time::Duration;

impl AgentSession {
    /// Answers `Batch`: opens a batch for the command line
    /// tool at the other end. It lasts as long as this connection at most.
    pub(super) async fn open_batch(&mut self, details: &[u8]) -> Result<Vec<u8>> {
        let peer = self.control_peer(Program::Agent)?;
        let request = BatchRequest::decode(details).context("decoding the request for a batch")?;
        ensure!(self.batch.is_none(), "the connection has its batch already");
        // Without a pidfd nothing ties the batch to its tool, and no
        // process could be proven to descend from it.
        let tool = peer
            .pidfd()
            .context(
                "batches need a kernel that pins the peer of a connection (SO_PEERPIDFD, \
                 Linux 6.5)",
            )?
            .try_clone()
            .context("keeping a pidfd of the batch's tool")?;
        let tool_pid = peer.pid();
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        let command = Command {
            words: display::plain(&request.command, MAX_COMMAND_CHARS),
            directory: peer.directory(home.as_deref()),
        };
        let opened = {
            let (state, _now) = self.shared.state_now().await;
            ensure!(state.lock.is_none(), "the agent is locked");
            self.shared
                .signer
                .open_batch(
                    (tool_pid, tool),
                    command,
                    Duration::from_secs(u64::from(request.seconds)),
                    Numbers {
                        files: request.files.map(u64::from),
                        signatures: request.signatures.map(u64::from),
                    },
                )
                .await?
        };
        let seconds = u32::try_from(opened.lasts.as_secs()).unwrap_or(u32::MAX);
        tracing::info!(
            batch = %opened.id,
            command = %opened.command,
            directory = opened.directory.as_deref(),
            seconds,
            files = opened.numbers.files,
            signatures = opened.numbers.signatures,
            pid = tool_pid,
            "opened a batch: the first decryption or signature with each key its command asks \
             for takes the PIN and a touch, the following ones neither"
        );
        self.batch = Some(OpenBatch {
            id: opened.id,
            shared: Arc::clone(&self.shared),
        });
        let shared = Arc::clone(&self.shared);
        drop(tokio::spawn(async move {
            shared.signer.watch_batch(opened).await;
        }));
        Ok(BatchReply {
            seconds,
            files: request.files,
            signatures: request.signatures,
        }
        .encode())
    }
}
