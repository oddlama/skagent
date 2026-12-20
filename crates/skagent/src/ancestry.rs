//! Proof that one process descends from another (`skagent_core::ancestry`),
//! for the processes of this machine.

use std::fs;
use std::os::fd::OwnedFd;

use rustix::process::{Pid, PidfdFlags, pidfd_open};
pub use skagent_core::ancestry::{MAX_GENERATIONS, NotProven, Pinned, Processes, descends};

use crate::peer::parse_stat;

/// The processes of this machine, as `/proc` and pidfds show them.
#[derive(Debug, Clone, Copy, Default)]
pub struct Proc;

impl Processes for Proc {
    type Pinned = OwnedFd;

    fn parent_of(&self, pid: u32) -> Option<u32> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_stat(&stat).map(|(_name, parent)| parent)
    }

    fn pin(&self, pid: u32) -> Option<OwnedFd> {
        let pid = Pid::from_raw(i32::try_from(pid).ok()?)?;
        pidfd_open(pid, PidfdFlags::empty()).ok()
    }

    fn exists(&self, pinned: &OwnedFd) -> bool {
        // A pidfd that can't be asked proves nothing.
        skagent_fds::has_exited(pinned).is_ok_and(|exited| !exited)
    }
}
