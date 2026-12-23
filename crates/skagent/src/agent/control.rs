//! Local control transport. The peer is identified before any command is
//! dispatched. A batch belongs to this stream, never to the listener.

use super::{AgentSession, Channel, SkAgent};
use crate::peer::{Peer, Program};
use crate::socket::PeerCheckedListener;
use crate::{cancel::Hangup, errors, state_files::DurabilityUnknown};
use anyhow::{Context as _, Result, ensure};
use skagent_control::{MAX_REQUEST, Operation, Outcome, length};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

impl SkAgent {
    pub(crate) async fn serve_control(&self, listener: PeerCheckedListener) -> Result<()> {
        loop {
            let stream = listener
                .accept_checked()
                .await
                .context("accepting a control connection")?;
            let agent = self.clone();
            drop(tokio::spawn(async move {
                if let Err(error) = agent.control(stream).await {
                    tracing::debug!(error = %format!("{error:#}"), "control connection ended");
                }
            }));
        }
    }

    async fn control(&self, mut stream: UnixStream) -> Result<()> {
        let own = self
            .shared
            .own
            .as_ref()
            .context("missing local program identities")?;
        let channel = match Peer::inspect(&stream, own) {
            Ok(peer) if peer.program() != Program::Other => Channel::Control(peer),
            Ok(peer) => {
                tracing::warn!(
                    pid = peer.pid(),
                    "refusing a control connection from another program; restart skagent after updates"
                );
                Channel::Refused
            }
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "refusing a control connection: can't tell who it is");
                Channel::Refused
            }
        };
        let mut session = AgentSession {
            shared: self.shared.clone(),
            hangup: Some(Hangup::watch(&stream).context("watching the control connection")?),
            bindings: super::SessionBindings::default(),
            channel,
            client: None,
            batch: None,
            offered: super::Offered::default(),
        };
        loop {
            let mut header = [0; 4];
            if let Err(error) = stream.read_exact(&mut header).await {
                if error.kind() == std::io::ErrorKind::UnexpectedEof {
                    return Ok(());
                }
                return Err(error).context("reading control header");
            }
            let mut request = vec![0; length(header, MAX_REQUEST)?];
            stream
                .read_exact(&mut request)
                .await
                .context("reading control request")?;
            let (op, payload) = Operation::decode(&request)?;
            let (outcome, reply) = match session.dispatch(op, payload).await {
                Ok(data) => (Outcome::Answer, data),
                Err(error) => {
                    tracing::warn!(?op, reason = %format!("{error:#}"), "refused control request");
                    let code = if errors::has::<DurabilityUnknown>(&error) {
                        Outcome::Uncertain
                    } else if errors::has::<AgeDisabled>(&error) {
                        Outcome::AgeDisabled
                    } else {
                        Outcome::Refused
                    };
                    (code, Vec::new())
                }
            };
            let reply = Zeroizing::new(reply);
            let frame = Zeroizing::new(op.frame(Some(outcome), &reply)?);
            stream
                .write_all(&frame)
                .await
                .context("sending control reply")?;
        }
    }
}

/// The selected instance provides SSH only.
#[derive(Debug)]
struct AgeDisabled;
impl std::fmt::Display for AgeDisabled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("age is disabled")
    }
}
impl std::error::Error for AgeDisabled {}

impl AgentSession {
    async fn dispatch(&mut self, op: Operation, payload: &[u8]) -> Result<Vec<u8>> {
        if matches!(
            op,
            Operation::AgeNew | Operation::AgeList | Operation::Unwrap
        ) && !self.shared.signer.age_enabled()
        {
            return Err(AgeDisabled.into());
        }
        if op != Operation::Unwrap {
            self.control_peer(Program::Agent)?;
        }
        match op {
            Operation::Status => self.list(payload).await,
            Operation::Devices => {
                ensure!(payload.is_empty(), "devices takes no arguments");
                {
                    let (state, _) = self.shared.state_now().await;
                    ensure!(state.lock.is_none(), "the agent is locked");
                }
                let devices =
                    Hangup::unless_closed(self.hangup.as_ref(), self.shared.signer.devices())
                        .await?;
                serde_json::to_vec(&devices).context("encoding device capabilities")
            }
            Operation::Load => self.load_resident(payload).await,
            Operation::Forget => {
                ensure!(payload.is_empty(), "forget takes no arguments");
                let forgotten = self.shared.signer.forget_all().await;
                tracing::info!(forgotten, reason = "forget request", "dropped cached PINs");
                Ok(Vec::new())
            }
            Operation::GitKey => self.key_at_hand(payload).await,
            Operation::Batch => self.open_batch(payload).await,
            Operation::SshNew => self.ssh_new(payload).await,
            Operation::SshEnroll => Box::pin(self.ssh_enroll(payload)).await,
            Operation::SshRecover => self.ssh_recover(payload).await,
            Operation::SshUnlock => Box::pin(self.ssh_unlock(payload)).await,
            Operation::AgeNew => self.age_new(payload).await,
            Operation::AgeList => self.age_list(payload).await,
            Operation::Unwrap => self.age_unwrap(payload).await,
        }
    }
}
