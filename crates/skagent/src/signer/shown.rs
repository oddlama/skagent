//! What the popup shows of a request besides its steps: who asks and for
//! what, and how a request that failed ended.

use std::fmt;

use skagent_fido::{ErrorKind, error_kind};
use skagent_popup::{
    Caller, Failure, Forwarded, Host, Key, ReplugStep, Request, SecurityKey, State as Shown,
};

use crate::age::AnswerMismatch;
use crate::bindings::{NotPluggedIn, SerialClaimedTwice, Unrecognized};
use crate::destination::{Destination, Purpose, Remote};
use crate::device::DeviceGone;
use crate::errors;
use crate::popup::{PopupSession, cancelled_in_popup};

use super::pin::TriesLeft;
use super::{SigningTicket, batch, ssh};

/// Shows a final state; the request's outcome doesn't depend on it.
pub(super) fn show_best_effort(session: &mut PopupSession, state: Shown) {
    if let Err(error) = session.show(state) {
        tracing::debug!(error = %format!("{error:#}"), "showing the result in the popup failed");
    }
}

/// Failure of a device request. The local explanation may name the device
/// or boot state; the remote reason must never reveal those details.
pub(crate) struct Diagnostic {
    kind: Option<ErrorKind>,
    reason: Failure,
    silent: bool,
    pub(crate) refusal: skagent_age::wire::Refusal,
}

impl Diagnostic {
    pub(crate) fn of(error: &anyhow::Error, ticket: &SigningTicket) -> Self {
        use skagent_age::wire::Refusal;
        let kind = error_kind(error);
        let silent = ticket.check().is_err() || cancelled_in_popup(error);
        let absent = errors::has::<NotPluggedIn>(error);
        let refusal = if silent || crate::prompt::declined(error) {
            Refusal::Cancelled
        } else if errors::has::<skagent_core::batch::UsedUp>(error) {
            Refusal::UsedUp
        } else {
            match kind {
                Some(ErrorKind::Cancelled) => Refusal::Cancelled,
                Some(ErrorKind::TouchTimeout) => Refusal::TimedOut,
                _ if absent => Refusal::TimedOut,
                _ => Refusal::Failed,
            }
        };
        Self {
            kind,
            reason: failure(error, kind, absent),
            silent: silent || said_already(error),
            refusal,
        }
    }
}

/// What the popup shows after a request failed with `error`: nothing if it
/// was revoked or cancelled in the popup (it closes or moves on).
pub(super) fn final_state(
    error: &anyhow::Error,
    ticket: &SigningTicket,
    key: Option<Key>,
    security_key: Option<SecurityKey>,
    request: Option<Request>,
) -> Option<Shown> {
    let diagnostic = Diagnostic::of(error, ticket);
    if diagnostic.silent {
        return None;
    }
    let tries_left = errors::find::<TriesLeft>(error).map(|tries| tries.0);
    Some(match (diagnostic.kind, tries_left) {
        (Some(ErrorKind::PinBlocked), _) | (_, Some(0)) => Shown::Locked {
            key,
            security_key,
            request,
        },
        (Some(ErrorKind::PinAuthBlocked), tries_left) => Shown::Replug {
            key,
            security_key,
            tries_left,
            request,
            step: ReplugStep::Unplug,
            wait: None,
        },
        (Some(ErrorKind::PinPolicyViolation), _) => Shown::NewPin {
            key,
            security_key,
            request,
        },
        (Some(ErrorKind::TouchTimeout), _) => Shown::Timeout {
            key,
            security_key,
            request,
        },
        _ => Shown::Failed {
            key,
            security_key,
            reason: diagnostic.reason,
            request,
            // The security key the user agreed to, where another came.
            named: errors::find::<self::ssh::OtherThanNamed>(error)
                .map(|other| SecurityKey::named(other.named.clone())),
            // The batch whose number was reached.
            used_up: errors::find::<self::batch::Spent>(error).map(self::batch::Spent::shown),
        },
    })
}

/// Whether `error` ended a request the popup has nothing to say about: a
/// wait that ran out a moment ago said so for it, and a login that gave way
/// goes on in the next request.
pub(super) fn said_already(error: &anyhow::Error) -> bool {
    errors::has::<crate::bindings::RanOutAMomentAgo>(error)
        || errors::has::<crate::bindings::GaveWay>(error)
}

/// Why a request failed, as far as the popup can tell the user. The first
/// that applies, in this order.
fn failure(error: &anyhow::Error, kind: Option<ErrorKind>, absent: bool) -> Failure {
    if errors::has::<NotReplugged>(error) {
        return Failure::NotReplugged;
    }
    if errors::has::<DeviceGone>(error) {
        return Failure::Unplugged;
    }
    if absent {
        return Failure::NotPluggedIn;
    }
    if errors::has::<SerialClaimedTwice>(error) {
        return Failure::Duplicate;
    }
    if errors::has::<Unrecognized>(error) {
        return Failure::Unrecognized;
    }
    if errors::has::<crate::popup::NoRoom>(error) {
        return Failure::NoRoom;
    }
    if let Some(failure) = to_act_on(error) {
        return failure;
    }
    match kind {
        Some(ErrorKind::Transport) => Failure::Unplugged,
        Some(ErrorKind::NoCredentials) => Failure::NotOnKey,
        Some(ErrorKind::PinNotSet) => Failure::NoPin,
        _ => Failure::Other,
    }
}

/// Why a request failed where the user has to do something about it:
/// the popup says what (design v7.2), and the failure stays until closed.
pub(super) fn to_act_on(error: &anyhow::Error) -> Option<Failure> {
    if errors::has::<self::ssh::MachineKeyChanged>(error) {
        return Some(Failure::TpmOtherKey);
    }
    // A key made with Secure Boot on and used without it is one in another
    // state.
    if errors::has::<skagent_tpm::BootStateChanged>(error)
        || errors::has::<skagent_tpm::NoSecureBoot>(error)
    {
        return Some(Failure::BootStateChanged);
    }
    if errors::has::<TpmUnavailable>(error) {
        return Some(Failure::TpmUnavailable);
    }
    if errors::has::<self::ssh::OtherThanNamed>(error) {
        return Some(Failure::OtherSecurityKey);
    }
    if errors::has::<self::ssh::NoCredentialOn>(error) {
        return Some(Failure::NoCredential);
    }
    if errors::has::<self::batch::Spent>(error) {
        return Some(Failure::BatchUsedUp);
    }
    (errors::find::<AnswerMismatch>(error) == Some(&AnswerMismatch::Signature))
        .then_some(Failure::AnswerChanged)
}

/// This machine's TPM, which a per-host key is derived with, couldn't be
/// asked: nothing was asked of the user or the security key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TpmUnavailable;

impl std::error::Error for TpmUnavailable {}

impl fmt::Display for TpmUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "a per-host key: this machine's TPM couldn't be asked, so nothing was asked of the \
             security key",
        )
    }
}

/// A security key that wanted reinserting after three wrong PINs in a row
/// wasn't unplugged and plugged back in while the popup waited for it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NotReplugged;

impl fmt::Display for NotReplugged {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "the security key wasn't unplugged and plugged back in in time after three wrong \
             PINs in a row",
        )
    }
}

impl std::error::Error for NotReplugged {}

/// A host as the popup shows it.
#[must_use]
pub fn popup_host(destination: &Destination) -> Host {
    match destination {
        Destination::Named(name) => Host::Named {
            name: name.clone(),
            others: 0,
        },
        Destination::Known { name, others } => Host::Named {
            name: name.clone(),
            others: u32::try_from(*others).unwrap_or(u32::MAX),
        },
        Destination::HostKey(fingerprint) => Host::HostKey {
            fingerprint: fingerprint.clone(),
        },
        Destination::Unverified => Host::Unverified,
    }
}

/// Where a forwarded request comes from, as the popup shows it.
#[must_use]
pub fn popup_remote(remote: &Remote) -> Forwarded {
    Forwarded {
        host: popup_host(&remote.host),
        via: remote.via.as_ref().map(popup_host),
        further: remote.further.iter().map(popup_host).collect(),
    }
}

/// What a signature is for, as the popup shows it: `purpose`, and who
/// asks for it.
#[must_use]
pub fn popup_request(purpose: &Purpose, caller: Option<&Caller>) -> Request {
    let host = popup_host;
    match purpose {
        Purpose::Login {
            user,
            destination,
            forwarded_to,
            further,
        } => Request::Login {
            user: user.clone(),
            host: host(destination),
            via: forwarded_to.as_ref().map(host),
            further: further.iter().map(host).collect(),
            by: caller.cloned(),
        },
        Purpose::SignData { namespace, from } => Request::Sign {
            namespace: namespace.clone(),
            by: caller.cloned(),
            from: from.as_ref().map(popup_remote),
        },
        Purpose::Unknown { from } => Request::Unknown {
            from: from.as_ref().map(popup_remote),
        },
    }
}
