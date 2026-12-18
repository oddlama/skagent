//! Permits to create the credential SSH keys are derived from on one plug-in
//! of a security key: what a refusal for want of it hands out, and what a
//! request that the user confirmed for that security key brings back
//! (`skagent new`). The confirmation named a security key: the credential
//! is created on that one plug-in or not at all. A state machine over
//! explicit time, free of I/O.

use std::time::{Duration, Instant};

use crate::derived::Permit;
use crate::device::DeviceIdentity;

/// How long a permit lasts: as long as a question waits for its answer.
pub const PERMIT_LIFETIME: Duration = Duration::from_mins(10);

/// The most permits kept: the oldest goes first.
pub const MAX_PERMITS: usize = 16;

/// The permits the agent handed out, each for one plug-in.
#[derive(Debug, Default)]
pub struct Permits {
    granted: Vec<(Permit, DeviceIdentity, Instant)>,
}

impl Permits {
    /// Keeps `permit` for `device` from `now` on.
    pub fn grant(&mut self, permit: Permit, device: DeviceIdentity, now: Instant) {
        self.granted
            .retain(|(_, _, granted)| now.saturating_duration_since(*granted) < PERMIT_LIFETIME);
        if self.granted.len() >= MAX_PERMITS {
            self.granted.remove(0);
        }
        self.granted.push((permit, device, now));
    }

    /// The plug-in `permit` was handed out for, if it was and it lasts at
    /// `now`. A permit is used once: it goes either way.
    pub fn take(&mut self, permit: &Permit, now: Instant) -> Option<DeviceIdentity> {
        let position = self
            .granted
            .iter()
            .position(|(granted, _, _)| granted == permit)?;
        let (_, device, granted) = self.granted.remove(position);
        (now.saturating_duration_since(granted) < PERMIT_LIFETIME).then_some(device)
    }
}
