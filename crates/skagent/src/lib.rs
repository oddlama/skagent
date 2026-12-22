//! skagent: an ssh-agent for FIDO2 (`sk-ssh-ed25519@openssh.com`) keys that
//! caches the FIDO2 PIN for a bounded time while the authenticator still
//! requires a touch for every signature, unless the user granted a key to
//! sign without one (`touchless`).
//!
//! See `docs/design.md` for the architecture and the caching rules. What
//! needs no I/O (the PIN cache, batches, unlocked keys, touchless signing)
//! lives in `skagent-core`; import those modules there directly.
//!
//! # Modules
//!
//! - **The way to a security key.** `signer` takes a request to its
//!   security key's answer, for any `Job`: signing with an sk key
//!   (`signer/sk.rs`), deriving an age identity's secret (`signer/age.rs`,
//!   which also creates identities), signing with or creating a derived key
//!   (`signer/ssh.rs`: a derivation per signature, checked before it
//!   signs). Its steps are modules of their own: the PIN (`signer/pin.rs`),
//!   waiting for a security key (`waits.rs`), pairing (`pairing.rs`), what
//!   the popup says of a failure (`shown.rs`), `skagent load` (`load.rs`),
//!   what creating asks of a security key (`create.rs`: picked and opened
//!   like a load, then the touches). It keeps batches (`signer/batch.rs`)
//!   and unlocked keys (`signer/unlocked.rs`) next to the PINs and watches
//!   each, with a standing notification and Stop (`signer/indicator.rs`),
//!   and grants to sign without a touch (`signer/granted.rs`).
//! - **Which device.** `routing` holds per-device and per-credential locks,
//!   waiting for a plug-in and exclusive touch selection; `bindings` decides
//!   which device a request goes to (plug-in, pairing, YubiKey serial,
//!   touch, or a wait) and remembers bindings with a serial or a pairing in
//!   `bindings.toml`; `pairing` explains pairing (trust on first use, then a
//!   silent challenge before any typed PIN) and verifies the challenge;
//!   `hotplug` notices hidraw nodes coming and going in `/dev` (inotify, on
//!   a thread of its own: tokio's `AsyncFd` takes `unsafe`), so a plug-in's
//!   serial and pairing proof are read at once and an unplugged key's PINs
//!   dropped at once; `device` reads a plug-in's identity from its node.
//! - **The protocol.** `agent` answers both sockets (`SshSession` and
//!   the `skagent-control` dispatcher); `frames` bounds messages; `socket` binds and checks
//!   peers; `destination` decodes session binds and destination
//!   constraints and says what a signature is for; `known_hosts` names a
//!   host by what the user's `known_hosts` files call the host key its
//!   session was bound to, and gives configured destinations of derived keys
//!   their host keys when the agent starts (`KnownHosts::keys_for`).
//! - **Who asks.** `peer` tells who is on the control socket
//!   (skagent's plugin or command line, by their executable; anything else
//!   is refused) and who asks for a signature (`Client::caller`: the
//!   program, what started it unless that was a shell, git's subcommand,
//!   where ssh connects and what it runs there, a shared connection's
//!   socket, and the command line with its wrappers passed over,
//!   `peer::asked`, never logged); for a decryption the file age decrypts
//!   (`Peer::decrypting`). A hint from `/proc`: shown apart from what was
//!   verified, never a reason to refuse. `ancestry::Proc` proves descent
//!   for batches.
//! - **What is kept.** `identities` holds sk keys and remembers those added
//!   here without a lifetime or destinations (`keys.toml`); `age` holds age
//!   identities (`age.toml`); `derived` is SSH keys derived from a security
//!   key (`docs/ssh-derived.md`): policies, modes (portable, or per host
//!   with this machine's TPM behind `MachineKey`), random derivation ids,
//!   the salt and mix (`Descriptor::inputs`, labels that never change once
//!   a key exists), the recovery descriptor and `ssh.toml`, recovery data
//!   that keeps removed keys, marked; `state_files` writes all of them
//!   (private, atomic, synced, versioned).
//! - **Commands.** `cli` and `client`; `batch_tool` is `skagent batch` (a
//!   child subreaper that runs the command, not hardened since the command
//!   would inherit it); `at_hand` and `git_signing` are `skagent
//!   git-signing-key`; `wizard` is `skagent new` (`cliclack`, ending with
//!   the command that does the same without questions; a credential created
//!   after a refusal goes to the plug-in the refusal named, through a
//!   permit, `permits`); `listing` is `skagent status`, as text or JSON (text
//!   from elsewhere goes through `display::plain` before it reaches a
//!   terminal).
//! - **The user.** `prompt` and `pinentry` ask for PINs and confirmations,
//!   `popup` drives skagent's own popup and `sound` plays its sounds,
//!   `notify` shows notifications, `logind` watches lock and sleep, `config`
//!   reads the configuration.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod age;
pub mod agent;
pub mod ancestry;
pub mod at_hand;
pub mod batch_tool;
pub mod bindings;
pub mod cancel;
pub mod cli;
pub mod client;
pub mod config;
pub mod derived;
pub mod destination;
pub mod device;
pub mod devices;
pub mod errors;
pub mod frames;
pub mod git_signing;
pub mod hardening;
pub mod hotplug;
pub mod identities;
pub mod known_hosts;
pub mod listing;
mod loading;
pub mod logging;
pub mod logind;
pub mod notify;
pub mod output;
pub mod pairing;
pub mod peer;
pub mod permits;
pub mod pinentry;
pub mod popup;
pub mod prompt;
pub mod routing;
pub mod serve;
pub mod signer;
pub mod socket;
pub mod sound;
pub mod state_files;
pub mod wizard;
