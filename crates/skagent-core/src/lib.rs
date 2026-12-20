//! skagent's state and rules that need no I/O: the PIN cache, batches and
//! unlocked keys as state machines over time and processes given to them,
//! when a key signs without a touch, the keys ssh is offered on a
//! connection, the proof that a process descends from another, a device
//! plug-in's identity, a derived key's seed, and text made safe to show.
//!
//! Nothing here reads a file, starts a process or opens a socket: the agent
//! (`skagent`) does, and hands in what it found. `tests/no_io.rs` holds the
//! sources to that.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod ancestry;
pub mod batch;
pub mod device;
pub mod display;
pub mod offered;
pub mod pin_cache;
pub mod reach;
pub mod seed;
pub mod touchless;
pub mod unlocked;
