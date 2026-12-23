//! Create a resident OpenSSH credential and prepare just that identity for
//! the ordinary authenticated load commit. No derived credential or seed.

use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context as _, Result};
use skagent_fido::ResidentApplication;
use skagent_popup::{CommandLine, Key, Queued, Request, SecurityKey, State as Shown};

use super::create::{Creating, Opened, Touches};
use super::{Signer, SigningTicket, final_state, show_best_effort};
use crate::identities::SkIdentity;
use crate::loading::PreparedLoad;
use crate::popup::PopupSession;
use skagent_core::display::{self, MAX_COMMENT_CHARS};

/// The credential exists on the selected device. Its verified PIN, binding
/// and public identity are still pending the agent's commit.
pub(crate) struct Enrollment {
    pub(crate) load: PreparedLoad,
    public: [u8; 32],
    key: Key,
    request: Request,
}

impl Enrollment {
    /// A success receipt and public key only after the load commit succeeds.
    pub(crate) fn finish(mut self, result: Result<()>) -> Result<Vec<u8>> {
        if let Some(session) = self.load.popup.as_mut() {
            let security_key = self.load.security_key;
            let state = match &result {
                Ok(()) => Some(Shown::Signed {
                    key: self.key,
                    request: self.request,
                    security_key,
                    grant: None,
                }),
                Err(error) => final_state(
                    error,
                    &self.load.ticket,
                    Some(self.key),
                    security_key,
                    Some(self.request),
                ),
            };
            if let Some(state) = state {
                show_best_effort(session, state);
            }
        }
        result.map(|()| self.public.to_vec())
    }
}

impl Signer {
    pub(crate) async fn prepare_enrollment(
        &self,
        application: ResidentApplication,
        command: Option<CommandLine>,
        ticket: SigningTicket,
    ) -> Result<Enrollment> {
        let key = Key {
            emoji: None,
            label: display::plain(
                &format!("On-device {}", application.as_str()),
                MAX_COMMENT_CHARS,
            ),
            fingerprint: String::new(),
            kind: Some(Self::resident_kind()),
        };
        let request = Request::CreateSshKey { command };
        let mut session = self
            .popup_session(
                &ticket,
                Queued {
                    key: Some(key.clone()),
                },
            )
            .await?;
        if let Some(session) = session.as_mut() {
            show_best_effort(
                session,
                Shown::Finding {
                    key: key.clone(),
                    request: request.clone(),
                    security_key: None,
                },
            );
        }
        let mut security_key = None;
        match self
            .enroll_on_device(
                application,
                &key,
                &request,
                &ticket,
                session.as_mut(),
                &mut security_key,
            )
            .await
        {
            Ok((mut load, public)) => {
                load.security_key = security_key;
                load.popup = session;
                Ok(Enrollment {
                    load,
                    public,
                    key,
                    request,
                })
            }
            Err(error) => {
                if let Some(session) = session.as_mut()
                    && let Some(state) =
                        final_state(&error, &ticket, Some(key), security_key, Some(request))
                {
                    show_best_effort(session, state);
                }
                Err(error)
            }
        }
    }

    async fn enroll_on_device(
        &self,
        application: ResidentApplication,
        key: &Key,
        request: &Request,
        ticket: &SigningTicket,
        mut session: Option<&mut PopupSession>,
        security_key: &mut Option<SecurityKey>,
    ) -> Result<(PreparedLoad, [u8; 32])> {
        let what = format!("a resident ed25519-sk key for {}", application.as_str());
        let creating = Creating {
            request: request.clone(),
            what: &what,
            doing: "creating",
            done: "created",
            wanted: "to create an on-device SSH key on",
            purpose: "create it on the security key (touch each time it blinks)",
        };
        let check = application.clone();
        let Opened {
            routed,
            pin,
            pairing,
            listed: (),
        } = self
            .open_to_create(
                ticket,
                session.as_deref_mut(),
                key,
                &creating,
                security_key,
                None,
                Arc::new(move |device, pin| device.check_ssh_enrollment(&check, pin)),
                |()| true,
            )
            .await?;
        let shown = Touches {
            ticket,
            key,
            creating: &creating,
            security_key: security_key.clone(),
        };
        let (routed, pin, (credential, retries)) = shown
            .run(session, false, routed, pin, move |device, pin| {
                let credential = device.enroll_ssh(&application, pin)?;
                let retries = device
                    .pin_retries()
                    .context("reading PIN retries after SSH enrollment")?;
                Ok((credential, retries))
            })
            .await?;
        let load = PreparedLoad {
            identities: vec![SkIdentity::from_resident(&credential)],
            age: Vec::new(),
            ssh: Vec::new(),
            pin,
            pairing,
            routed,
            retries,
            accepted_at: Instant::now(),
            ticket: ticket.clone(),
            popup: None,
            security_key: None,
        };
        Ok((load, *credential.public_key()))
    }
}
