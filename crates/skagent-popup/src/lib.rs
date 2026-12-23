//! The protocol between skagent and its popup (`skagent-pinentry`).
//!
//! The agent starts the popup and talks to it over the popup's stdin and
//! stdout. The agent decides what to show, the popup only renders it and
//! reports what the user did.
//!
//! - **Popup → agent, first:** `READY <version>` once it can show states.
//! - **Agent → popup:** one JSON object per line, a [`Message`]: first how to
//!   look ([`Message::Style`]), then the states to show and which other
//!   requests wait for the popup. Never a secret.
//! - **Popup → agent:** text lines, each an [`Intent`]: `SHOWN <seq>`,
//!   `PIN <seq> <data>`, `CANCEL <seq>` or `RETRY <seq>`. `seq` names the
//!   state the user acted on, so the agent can ignore answers to states it
//!   already replaced. The PIN is percent-escaped like Assuan data (`%`, CR
//!   and LF become `%25`, `%0D` and `%0A`), and the agent reads the line
//!   into locked memory.
//! - **`SHOWN <seq>`** says that state `seq` is on the screen: drawn, faded
//!   in, and that frame taken by the display server. The agent waits for it
//!   before it lets a security key blink or takes an answer, so nobody is
//!   asked to touch for a prompt that isn't there. A popup that can't say
//!   it within a few seconds is taken for broken.
//! - **The agent closes stdin** when it doesn't need the popup any more. The
//!   popup then exits, after showing a final state such as
//!   [`State::Signed`] for a moment. Until the first state arrives the popup
//!   shows nothing.
//!
//! Text fields come from the agent, which sanitized them: control and
//! invisible formatting characters are already replaced. A popup must still
//! render them as plain text.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use skagent_secret::SecretBuffer;

pub mod style;

/// The protocol version in `READY`. Changes that alter the meaning of a
/// message bump it; new optional fields don't. Version 2 has `SHOWN`,
/// which the agent waits for; version 3 the state [`State::Finding`];
/// version 4 what agreeing also grants ([`Grant`]), which a popup has to
/// show wherever the agent sends it, and design v7.2's other data. The
/// agent refuses a popup of another version: one that doesn't know
/// grants would take a PIN or a touch for more than it says.
pub const VERSION: u32 = 5;

/// The longest a popup keeps a final state up after the agent closed its
/// input: a failure stays that long, to be read. The agent waits this long
/// and a little more before it takes a popup for stuck.
pub const LONGEST_LINGER: std::time::Duration = std::time::Duration::from_secs(5);

/// Longest line the popup may send, without the newline.
pub const MAX_INTENT_LINE: usize = 1000;

/// Longest decoded PIN accepted. The agent checks the FIDO limits itself.
pub const MAX_PIN_BYTES: usize = 256;

/// A message from the agent to the popup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Message {
    /// How to look: sent once, right after `READY`. A popup that gets none
    /// uses the design's presets.
    Style {
        /// Colours, fonts and size.
        style: Box<style::Style>,
    },
    /// Show `state`. Replaces whatever was shown before.
    Show {
        /// Names this state in the popup's answers.
        seq: u64,
        /// The other requests waiting for the popup, oldest first.
        waiting: Vec<Queued>,
        /// What to show.
        state: Box<State>,
    },
    /// The requests waiting for the popup changed.
    Queue {
        /// The other requests waiting for the popup, oldest first.
        waiting: Vec<Queued>,
    },
}

/// A request waiting for the popup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queued {
    /// The SSH key it signs with; none for loading resident keys.
    pub key: Option<Key>,
}

/// What the popup shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "name", rename_all = "kebab-case")]
pub enum State {
    /// A request's first state, while the agent looks for the security key
    /// and asks it how many PIN tries are left: the popup opens at once,
    /// and what the request is about is on the screen before the PIN field
    /// or the touch follows. Nothing waits for it to be shown.
    Finding {
        /// The SSH key, or the age identity.
        key: Key,
        /// What is asked.
        request: Request,
        /// The security key it is looked for on, if skagent knows which one
        /// holds the key. `None`: looking for whichever does.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        security_key: Option<SecurityKey>,
    },
    /// The key has never been used and several security keys are plugged
    /// in: each one blinks, and the user touches the one holding the key.
    /// Without a key: choosing the security key to load resident keys from.
    Select {
        /// The SSH key, if this is for a signature.
        key: Option<Key>,
        /// How many security keys blink.
        devices: usize,
        /// How long the selection waits for a touch.
        timeout_ms: u64,
        /// The security keys that blink, one each, in the order they were
        /// found: `null` for one nothing names. Empty from an agent that
        /// doesn't say.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        security_keys: Vec<Option<SecurityKey>>,
        /// What is asked, to show with it. Absent from an agent that
        /// doesn't say, and when loading.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<Request>,
    },
    /// Enter the PIN for a signature. Answered with `PIN` or `CANCEL`.
    Pin {
        /// The SSH key.
        key: Key,
        /// What is signed.
        request: Request,
        /// The YubiKey, if it reports a serial.
        security_key: Option<SecurityKey>,
        /// Set after a wrong PIN.
        mistake: Option<Mistake>,
        /// What typing the PIN also grants: the popup says it with the PIN
        /// field, and the PIN agrees to it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant: Option<Grant>,
        /// What the user has to see before they agree to the request.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        warning: Option<Warning>,
    },
    /// Enter the PIN to load the resident keys of a security key. Answered
    /// with `PIN` or `CANCEL`.
    LoadPin {
        /// The YubiKey, if it reports a serial.
        security_key: Option<SecurityKey>,
        /// Set after a wrong PIN.
        mistake: Option<Mistake>,
    },
    /// Touch the security key to sign.
    Touch {
        /// The SSH key.
        key: Key,
        /// What is signed.
        request: Request,
        /// The YubiKey, if it reports a serial.
        security_key: Option<SecurityKey>,
        /// About how long the key waits for the touch.
        timeout_ms: u64,
        /// The key was just selected by touch, so this is the second one.
        again: bool,
        /// What the touch also grants: the popup says it with the touch,
        /// and the touch agrees to it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant: Option<Grant>,
        /// What the user has to see before they touch.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        warning: Option<Warning>,
    },
    /// Touch the security key once more: skagent pairs with it, once, to
    /// tell it from a device claiming to be it later. Comes right after a
    /// signature or loading succeeded; answered with `CANCEL` to skip it.
    Pair {
        /// The YubiKey, if it reports a serial.
        security_key: Option<SecurityKey>,
        /// About how long the key waits for the touch.
        timeout_ms: u64,
    },
    /// Signed. Final.
    Signed {
        /// The SSH key.
        key: Key,
        /// What was signed.
        request: Request,
        /// The security key that did it, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        security_key: Option<SecurityKey>,
        /// What the request granted, now in place: the popup says until
        /// when, and how to end it sooner.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        grant: Option<Grant>,
    },
    /// Resident keys loaded. Final.
    Loaded {
        /// The YubiKey, if it reports a serial.
        security_key: Option<SecurityKey>,
        /// Resident SSH keys loaded, already loaded ones included.
        keys: Vec<Key>,
        /// Newly imported configured SSH keys (not represented by tiles).
        #[serde(default)]
        derived_keys: u32,
        /// Identities discovered, including previously known ones.
        #[serde(default)]
        age_identities: u32,
    },
    /// The YubiKey known to hold the key isn't plugged in, another one is.
    /// Moves on by itself once the right one appears.
    WrongKey {
        /// The SSH key.
        key: Key,
        /// The YubiKey that holds it.
        security_key: Option<SecurityKey>,
        /// The YubiKey that is plugged in instead.
        other: Option<SecurityKey>,
        /// What is asked, to show with it. Absent from an agent that
        /// doesn't say, and when loading.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<Request>,
        /// How long the wait lasts, the same one as `no-key`'s: switching
        /// between the two doesn't start it again. Absent from an agent
        /// that doesn't say.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait: Option<Wait>,
    },
    /// None of several security keys is plugged in, and any of them will
    /// do: the one to sign a git commit with (`skagent git-signing-key`),
    /// or to decrypt a file for an identity line naming several. Moves on
    /// by itself once one appears.
    AnyKey {
        /// The keys (SSH keys or age identities) any of which will do, in
        /// the order they are asked for. Their labels may repeat: every age
        /// identity is "age identity".
        keys: Vec<Key>,
        /// The YubiKeys known to hold them, in that order, each once. Empty
        /// unless every key's is known: some names alone would leave the
        /// others out.
        security_keys: Vec<SecurityKey>,
        /// For each of `keys`, the YubiKey known to hold it: a picture of
        /// the security key with its keys under it. Empty from an agent that
        /// doesn't say.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        holders: Vec<Option<SecurityKey>>,
        /// What they are asked for. Absent from an agent that doesn't say.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<Request>,
        /// How long the wait lasts. Absent from an agent that doesn't say.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait: Option<Wait>,
    },
    /// No security key is plugged in. Moves on by itself once one appears.
    NoKey {
        /// The SSH key, unless loading.
        key: Option<Key>,
        /// The YubiKey known to hold the key, if any.
        security_key: Option<SecurityKey>,
        /// What is asked, to show with it. Absent from an agent that
        /// doesn't say, and when loading.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<Request>,
        /// How long the wait lasts, the same one as `wrong-key`'s. Absent
        /// from an agent that doesn't say.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait: Option<Wait>,
    },
    /// Too many wrong PINs in a row: the key accepts no PIN until it was
    /// unplugged and plugged back in. While the agent waits for that, it
    /// moves on by itself (`wait`), first to the step `plug-in`, then to the
    /// PIN; without a wait it ends the request.
    Replug {
        /// The SSH key, unless loading.
        key: Option<Key>,
        /// The YubiKey, if it reports a serial.
        security_key: Option<SecurityKey>,
        /// PIN tries left, if known.
        tries_left: Option<u32>,
        /// What is asked, to show with it. Absent from an agent that
        /// doesn't say, and when loading.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<Request>,
        /// What the user does now: unplug the key, or plug it back in.
        #[serde(default)]
        step: ReplugStep,
        /// How long the agent waits for both steps, if it does: one wait
        /// across them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wait: Option<Wait>,
    },
    /// No PIN tries left: only a reset, which wipes the key, helps. Final.
    Locked {
        /// The SSH key, unless loading.
        key: Option<Key>,
        /// The YubiKey, if it reports a serial.
        security_key: Option<SecurityKey>,
        /// What is asked, to show with it. Absent from an agent that
        /// doesn't say, and when loading.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<Request>,
    },
    /// The key wants a new PIN before it accepts this one. Final.
    NewPin {
        /// The SSH key, unless loading.
        key: Option<Key>,
        /// The YubiKey, if it reports a serial.
        security_key: Option<SecurityKey>,
        /// What is asked, to show with it. Absent from an agent that
        /// doesn't say, and when loading.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<Request>,
    },
    /// Nobody touched the key in time. Answered with `RETRY` (touch again,
    /// the PIN was kept) or `CANCEL`.
    Timeout {
        /// The SSH key.
        key: Option<Key>,
        /// The YubiKey, if it reports a serial.
        security_key: Option<SecurityKey>,
        /// What is asked, to show with it. Absent from an agent that
        /// doesn't say, and when loading.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<Request>,
    },
    /// Anything else went wrong. Final.
    Failed {
        /// The key (SSH key or age identity), unless loading, or any of
        /// several would have done.
        key: Option<Key>,
        /// The YubiKey, if it reports a serial.
        security_key: Option<SecurityKey>,
        /// What went wrong.
        reason: Failure,
        /// What was asked, unless loading: a decryption that failed isn't
        /// a signature that failed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<Request>,
        /// The security key the request was for, where another one was
        /// touched or plugged in ([`Failure::OtherSecurityKey`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        named: Option<SecurityKey>,
        /// The batch whose number was reached ([`Failure::BatchUsedUp`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        used_up: Option<UsedUp>,
    },
}

impl State {
    /// Whether it stays on the screen until the user closes it: a failure
    /// to act on, a locked PIN, one to change (design v7.2). The agent
    /// keeps such a popup running after its request ended.
    #[must_use]
    pub fn stays(&self) -> bool {
        match self {
            Self::Failed { reason, .. } => reason.to_act_on(),
            Self::Locked { .. } | Self::NewPin { .. } => true,
            _ => false,
        }
    }

    /// Whether it is the last a request shows, how it ended; every other
    /// state asks for something or waits. A popup that holds a state back
    /// behind a final screen still shows it after its input ended only if
    /// it is one of these: nobody answers the others any more.
    #[must_use]
    pub const fn ends_request(&self) -> bool {
        match self {
            Self::Replug { wait, .. } => wait.is_none(),
            Self::Signed { .. }
            | Self::Loaded { .. }
            | Self::Locked { .. }
            | Self::NewPin { .. }
            | Self::Failed { .. } => true,
            Self::Finding { .. }
            | Self::Select { .. }
            | Self::Pin { .. }
            | Self::LoadPin { .. }
            | Self::Touch { .. }
            | Self::Pair { .. }
            | Self::WrongKey { .. }
            | Self::AnyKey { .. }
            | Self::NoKey { .. }
            | Self::Timeout { .. } => false,
        }
    }

    /// Whether the user cancelling it (Esc) ends its request: nothing more
    /// is shown for it then, and a popup nobody else waits for can leave at
    /// once. Esc on `pair` declines pairing, and the request goes on.
    #[must_use]
    pub const fn cancel_ends_request(&self) -> bool {
        !matches!(self, Self::Pair { .. })
    }

    /// The one key (SSH key or age identity) it is about, if there is one:
    /// not where any of several will do, nor when loading.
    #[must_use]
    pub const fn key(&self) -> Option<&Key> {
        match self {
            Self::Finding { key, .. }
            | Self::Pin { key, .. }
            | Self::Touch { key, .. }
            | Self::Signed { key, .. }
            | Self::WrongKey { key, .. } => Some(key),
            Self::Select { key, .. }
            | Self::NoKey { key, .. }
            | Self::Replug { key, .. }
            | Self::Locked { key, .. }
            | Self::NewPin { key, .. }
            | Self::Timeout { key, .. }
            | Self::Failed { key, .. } => key.as_ref(),
            Self::LoadPin { .. }
            | Self::Pair { .. }
            | Self::Loaded { .. }
            | Self::AnyKey { .. } => None,
        }
    }

    /// What is asked, where the state says it: not when loading or pairing.
    #[must_use]
    pub const fn request(&self) -> Option<&Request> {
        match self {
            Self::Finding { request, .. }
            | Self::Pin { request, .. }
            | Self::Touch { request, .. }
            | Self::Signed { request, .. } => Some(request),
            Self::Select { request, .. }
            | Self::WrongKey { request, .. }
            | Self::AnyKey { request, .. }
            | Self::NoKey { request, .. }
            | Self::Replug { request, .. }
            | Self::Locked { request, .. }
            | Self::NewPin { request, .. }
            | Self::Timeout { request, .. }
            | Self::Failed { request, .. } => request.as_ref(),
            Self::LoadPin { .. } | Self::Pair { .. } | Self::Loaded { .. } => None,
        }
    }

    /// The state's name on the wire (its `name` field), for logs.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Finding { .. } => "finding",
            Self::Select { .. } => "select",
            Self::Pin { .. } => "pin",
            Self::LoadPin { .. } => "load-pin",
            Self::Touch { .. } => "touch",
            Self::Pair { .. } => "pair",
            Self::Signed { .. } => "signed",
            Self::Loaded { .. } => "loaded",
            Self::WrongKey { .. } => "wrong-key",
            Self::AnyKey { .. } => "any-key",
            Self::NoKey { .. } => "no-key",
            Self::Replug { .. } => "replug",
            Self::Locked { .. } => "locked",
            Self::NewPin { .. } => "new-pin",
            Self::Timeout { .. } => "timeout",
            Self::Failed { .. } => "failed",
        }
    }
}

/// A wait for a security key to be plugged in: how long it lasts in all,
/// and how much of it was left when the agent sent the state. The popup
/// counts down from there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wait {
    /// The whole wait, in milliseconds.
    pub total_ms: u64,
    /// What is left of it, in milliseconds: at most `total_ms`.
    pub left_ms: u64,
}

impl Wait {
    /// A wait of `total` with `left` to go, in milliseconds (saturated).
    #[must_use]
    pub fn of(total: std::time::Duration, left: std::time::Duration) -> Self {
        let millis =
            |duration: std::time::Duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        Self {
            total_ms: millis(total),
            left_ms: millis(left.min(total)),
        }
    }
}

/// An SSH key as the user knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Key {
    /// The configured emoji, if any.
    pub emoji: Option<String>,
    /// The configured label, else the key's comment.
    pub label: String,
    /// `SHA256:…`, as `ssh-add -l` shows it.
    pub fingerprint: String,
    /// What kind of key it is, where the agent says: the popup marks a
    /// post-quantum key and one bound to this machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<KeyKind>,
}

impl Key {
    /// A key of no kind the agent says, as an age identity is.
    #[must_use]
    pub fn new(
        emoji: Option<String>,
        label: impl Into<String>,
        fingerprint: impl Into<String>,
    ) -> Self {
        Self {
            emoji,
            label: label.into(),
            fingerprint: fingerprint.into(),
            kind: None,
        }
    }
}

/// What kind of SSH key a key is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyKind {
    /// OpenSSH's name of its algorithm: `sk-ssh-ed25519@openssh.com`,
    /// `ssh-ed25519`, `ssh-mldsa44-ed25519`.
    pub algorithm: String,
    /// Post-quantum: a signature has to pass ML-DSA as well.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub post_quantum: bool,
    /// Derived with this machine's TPM as well: no other machine has it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub this_machine: bool,
    /// Of this machine, in any boot of it: not bound to its Secure Boot
    /// state, which a key of this machine is unless the user asked for
    /// this by name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any_boot: bool,
    /// When a key derived from a security key takes a touch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub touch: Option<TouchPolicy>,
}

/// When a key derived from a security key takes a touch: its policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TouchPolicy {
    /// For every signature.
    EverySignature,
    /// Once, then the key is unlocked until its PIN is forgotten.
    Unlocked,
    /// Once, then unlocked, also while the security key is unplugged.
    UnlockedDetached,
}

/// What agreeing to a request also does, or did: the popup shows it on a
/// card under the request, and the PIN or the touch that agrees to the
/// request agrees to it. The agent sends it only where it keeps what the
/// user agrees to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// What is granted.
    pub what: Granted,
    /// How long it lasts at most, in milliseconds from when the agent sent
    /// the state: what is left of the PIN's lifetime, of the unlock's, of
    /// the batch's. Locking the screen and unplugging the security key end
    /// it sooner.
    pub lasts_ms: u64,
}

/// What a request grants beyond itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Granted {
    /// The SSH key signs what `scope` names without a touch until its PIN
    /// is forgotten: an sk key made with `no-touch-required`.
    NoTouch {
        /// What it signs without a touch.
        scope: Scope,
    },
    /// The key derived from the security key stays unlocked in memory,
    /// and signs what `scope` names without a touch until its PIN is
    /// forgotten.
    Unlock {
        /// What it signs without a touch.
        scope: Scope,
        /// Also while the security key is unplugged.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        detached: bool,
    },
    /// A batch (`skagent batch`): what its command asks for goes without a
    /// touch.
    Batch {
        /// Signatures, or decryptions.
        of: Batched,
        /// How many at most, the first included, if it was started with a
        /// number.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at_most: Option<u64>,
        /// The command `skagent batch` runs.
        command: CommandLine,
    },
}

/// What a batch does without a touch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Batched {
    /// Signatures with the request's key.
    Signatures {
        /// Which.
        scope: Scope,
    },
    /// Decryptions with the request's identity.
    Files,
}

/// What a grant covers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    /// SSH logins.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub logins: bool,
    /// Signed data: git commits and tags, `ssh-keygen -Y sign`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signatures: bool,
    /// Also when a remote host asks through a forwarded agent: the popup
    /// says it in amber.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forwarded: bool,
}

/// What the user has to see before they agree to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Warning {
    /// A remote host, through a forwarded agent, uses a key held unlocked
    /// in this machine's memory. The touch only confirms it.
    RemoteUsesUnlocked,
}

/// A batch that made what it was started for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsedUp {
    /// What it counted.
    pub of: Counted,
    /// How many it was started for.
    pub count: u64,
    /// The command `skagent batch` runs.
    pub command: CommandLine,
}

/// What a batch counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Counted {
    /// Signatures.
    Signatures,
    /// Decrypted files.
    Files,
}

/// A YubiKey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityKey {
    /// The configured name, else `YubiKey 12 345 678` (its serial), else
    /// what its maker calls it (`Nitrokey 3`, as the key says over USB).
    pub name: String,
    /// What its maker calls the model, where that isn't the name already:
    /// `YubiKey 5C NFC` for a YubiKey, from its device info.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// A YubiKey's serial: where the name isn't the user's own, the popup
    /// shows it under the model, or alone in a row. `None` for security
    /// keys that aren't YubiKeys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<u32>,
    /// Whether `name` is the user's own, from the configuration.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_name: bool,
    /// The emoji the user gave it, its picture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emoji: Option<String>,
}

impl SecurityKey {
    /// A security key that is shown by `name` alone.
    #[must_use]
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            model: None,
            serial: None,
            own_name: false,
            emoji: None,
        }
    }
}

/// A wrong PIN was entered, or the key was reinserted after too many in a
/// row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mistake {
    /// PIN tries the key has left.
    pub tries_left: u32,
    /// The PIN is asked again after the key was unplugged and plugged back
    /// in: no PIN was wrong just now, and the popup says the tries left
    /// alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replugged: bool,
}

impl Mistake {
    /// A wrong PIN, with `tries_left`.
    #[must_use]
    pub const fn wrong(tries_left: u32) -> Self {
        Self {
            tries_left,
            replugged: false,
        }
    }
}

/// What the user does while a security key wants to be reinserted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReplugStep {
    /// Unplug it: it is still plugged in.
    #[default]
    Unplug,
    /// Plug it back in: it went.
    PlugIn,
}

/// What a request is for: a signature, or a decryption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Request {
    /// Logging in over SSH.
    Login {
        /// The user to log in as.
        user: String,
        /// Where.
        host: Host,
        /// The first host the agent was forwarded to, for forwarded requests.
        via: Option<Host>,
        /// The hosts the agent was forwarded to after `via`, in that order,
        /// before `host`: forwarded on and on (`ssh -A`, again from there).
        /// This machine's ssh connected to `via`; each further host is the
        /// word of the one before it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        further: Vec<Host>,
        /// Who asks, as far as the process list tells.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<Caller>,
    },
    /// An SSHSIG signature (`ssh-keygen -Y sign`, git commits and tags).
    Sign {
        /// What kind of data, e.g. `git` or `file`.
        namespace: String,
        /// Who asks, as far as the process list tells.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        by: Option<Caller>,
        /// Another machine, through a forwarded agent: a popup has to say
        /// so. `by` is then this machine's ssh that forwards it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<Forwarded>,
    },
    /// Decrypting an age file. The [`Key`] of the state is then an age
    /// identity: its label, and its recipient cut short where an SSH key has
    /// its fingerprint. Which file isn't known: what age sends says nothing
    /// about the content.
    Decrypt {
        /// Who asks.
        by: Requester,
    },
    /// Setting up an age identity on a security key: the PIN, a touch for
    /// the credential and one more to read its recipient. The [`Key`] of
    /// the state stands for the identity to be.
    Create {
        /// Whether it is finished rather than created: the security key
        /// holds an identity this machine has no recipient for (a touch was
        /// missed), so one touch reads it and nothing is created. `None`
        /// until skagent knows, which takes the PIN: "Set up".
        #[serde(default, skip_serializing_if = "Option::is_none")]
        finish: Option<bool>,
        /// The command the user ran, as the process list has it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<CommandLine>,
    },
    /// Creating an SSH key derived from a security key: the PIN, a touch for
    /// the credential it is derived from if the security key holds none
    /// yet, and one more to derive the key. The [`Key`] of the state stands
    /// for the key to be.
    CreateSshKey {
        /// The command the user ran, as the process list has it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<CommandLine>,
    },
    /// Recovering an SSH key derived from a security key, by its
    /// descriptor (`skagent ssh recover`): the PIN and a touch, which derive
    /// it again. The [`Key`] of the state stands for the key to be.
    RecoverSshKey {
        /// The command the user ran, as the process list has it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<CommandLine>,
    },
    /// Unlocking a key derived from a security key without signing
    /// anything (`skagent ssh unlock`): the PIN and a touch. What it
    /// grants is the state's [`Grant`].
    Unlock {
        /// The command the user ran, as the process list has it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<CommandLine>,
    },
    /// Data of no known kind.
    Unknown {
        /// Another machine, through a forwarded agent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<Forwarded>,
    },
}

impl Request {
    /// Whether it is this machine's own, as far as the agent can tell:
    /// nothing says that it came through a forwarded agent, and a login is
    /// for a host that proved its key. One nothing vouches for isn't.
    #[must_use]
    pub const fn is_local(&self) -> bool {
        match self {
            Self::Login { host, via, .. } => via.is_none() && !matches!(host, Host::Unverified),
            Self::Sign { from, .. } | Self::Unknown { from } => from.is_none(),
            Self::Decrypt { by } => matches!(by, Requester::Program { .. }),
            Self::Create { .. }
            | Self::CreateSshKey { .. }
            | Self::RecoverSshKey { .. }
            | Self::Unlock { .. } => true,
        }
    }
}

/// Where a signature request comes from when that is another machine:
/// through the agent forwarded to `via`, then `further`, then `host`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forwarded {
    /// The host the agent was forwarded to last, or
    /// [`Host::Unverified`] where nothing vouches for it.
    pub host: Host,
    /// The first host the agent was forwarded to, if `host` isn't it: the
    /// one this machine's ssh connected to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<Host>,
    /// The hosts between `via` and `host`, in order, each the word of the
    /// one before it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub further: Vec<Host>,
}

/// Who asks for a signature: what the process list says about the program
/// on the other end of the agent's socket. A hint, nothing the agent can
/// verify (a program names itself); a popup shows it apart from the
/// request, which the agent checked.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Caller {
    /// The program that asked: `git` for `git push` from a shell, `ssh`
    /// for `ssh` itself.
    pub program: String,
    /// What started that program, unless it was a shell or the like:
    /// `code` for git run by an editor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_by: Option<String>,
    /// For a login: where ssh was told to connect, as typed (`xyz`,
    /// `git@github.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    /// For data signed: the program's working directory, the home directory
    /// as `~` (the repository a commit is signed in).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    /// The request came through a connection ssh shares between its
    /// sessions (`ControlMaster`): the file name of its control socket.
    /// Who opened that connection, the process list doesn't tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<String>,
    /// What the program does, as its command line says: git's subcommand
    /// (`commit`, `tag`, `push`), or for git over ssh run by another
    /// program, whether it pushes or fetches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// For git over ssh: the repository on the host, as git names it to
    /// ssh (`oddlama/skagent.git`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    /// For a login by ssh: what ssh was told to run on the host, as typed
    /// (`sudo nixos-rebuild switch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_command: Option<String>,
    /// The command the user ran, as far as the process list tells: `git
    /// push origin main` for the ssh that git started, `timeout 40` in
    /// front of `ssh build01 uptime`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<CommandLine>,
}

/// A command line as the process list has it: the program the user ran,
/// with its arguments, and what it was run with. Every word sanitized by
/// the agent, and a hint like everything a process says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CommandLine {
    /// What stands in front of the program, as typed: `timeout 40`,
    /// `sudo`, `nix develop -c`, word by word. Empty for nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wrappers: Vec<String>,
    /// The program, by its file name, and its arguments: `git`, `push`,
    /// `origin`, `main`. Never empty from the agent.
    pub words: Vec<String>,
}

/// Who asks for a decryption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Requester {
    /// A program on this machine. Everything about it is a hint from the
    /// process list, nothing the agent can verify.
    Program {
        /// The program that started age, e.g. `agenix`.
        name: Option<String>,
        /// The file age decrypts: the one its command line names, or its
        /// standard input, the home directory as `~`
        /// (`~/nixos-config/secrets/db.age`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file: Option<String>,
        /// Where age runs, the home directory as `~`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        directory: Option<String>,
        /// The command line of the program named `name`: `agenix -e
        /// secrets/wifi.age`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<CommandLine>,
    },
    /// Another machine, through a forwarded agent. A popup has to say so
    /// with the PIN and with the touch: which file that machine wants
    /// opened, nobody here can see.
    Forwarded {
        /// The host the request comes from: the last one the agent was
        /// forwarded to.
        host: Host,
        /// The first host the agent was forwarded to, if `host` is a
        /// further one. Only that first host is one this machine's ssh
        /// connected to; `host` is its word.
        via: Option<Host>,
        /// The hosts the agent was forwarded to after `via`, in that order,
        /// before `host`, each the word of the one before it.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        further: Vec<Host>,
    },
}

/// A host as far as the agent can tell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Host {
    /// A host name.
    Named {
        /// E.g. `github.com`.
        name: String,
        /// How many other hosts the user's `known_hosts` holds the same host
        /// key for: the session could be with any of them ("or 2 others").
        #[serde(default, skip_serializing_if = "is_zero")]
        others: u32,
    },
    /// Only the host key that signed the session is known.
    HostKey {
        /// `SHA256:…`.
        fingerprint: String,
    },
    /// The session isn't bound to a verified host key.
    Unverified,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_zero(number: &u32) -> bool {
    *number == 0
}

/// Why a request failed, where the agent knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Failure {
    /// The security key was unplugged, replaced or stopped answering.
    Unplugged,
    /// The security key refused the operation. The agent doesn't send it:
    /// a security key answers a touch that was declined like one that
    /// never came, and both are shown as `timeout`.
    Refused,
    /// The security key doesn't hold the SSH key, e.g. another one was
    /// touched, or it was reset since.
    NotOnKey,
    /// The security key has no PIN set.
    NoPin,
    /// The security key wasn't plugged in while the request waited for it.
    NotPluggedIn,
    /// The security key wasn't unplugged and plugged back in while the
    /// request waited for it after too many wrong PINs in a row.
    NotReplugged,
    /// Two plugged-in security keys report the serial of the YubiKey holding
    /// the SSH key: one of them pretends to be it. Neither got the PIN.
    Duplicate,
    /// A device reports the serial of the paired YubiKey but can't prove
    /// skagent's pairing: a fake, or the key was reset. It got no PIN.
    Unrecognized,
    /// The file isn't encrypted to the age identity: the security key did
    /// its part, and none of the file's stanzas opened.
    NotForIdentity,
    /// The security key's age identity is another one than the identity
    /// file names.
    AnotherIdentity,
    /// A new SSH key needs the security key's credential for SSH keys,
    /// which it doesn't hold, and creating it wasn't asked for. Nothing was
    /// put on the key.
    NoCredential,
    /// Another security key than the one the user agreed to was touched
    /// or plugged in ([`State::Failed`]'s `named`). Nothing was asked of
    /// it.
    OtherSecurityKey,
    /// The security key's answer was changed on its way: the credential's
    /// signature over it doesn't verify. Nothing of it was used.
    AnswerChanged,
    /// This machine's TPM gives another key than the one known: it was
    /// cleared, or the key was made on another machine.
    TpmOtherKey,
    /// The batch made what it was started for ([`State::Failed`]'s
    /// `used_up`).
    BatchUsedUp,
    /// The key is bound to this machine, and its TPM can't be opened.
    /// Nothing was asked of the security key.
    TpmUnavailable,
    /// The key is bound to this machine's Secure Boot state, which changed
    /// since it was made (an update of its databases or the firmware,
    /// Secure Boot turned off, other keys, a dock at boot). Nothing was
    /// asked of the security key.
    BootStateChanged,
    /// The popup had no room to show what agreeing to the request also
    /// does (its window couldn't grow for the card): nothing was asked.
    NoRoom,
    /// Something else; the agent's log says what. Also any reason this
    /// popup doesn't know yet.
    #[serde(other)]
    Other,
}

impl Failure {
    /// Whether the user has to do something about it, which the popup's
    /// card says: it stays until closed. Those a retry fixes close by
    /// themselves.
    #[must_use]
    pub const fn to_act_on(self) -> bool {
        matches!(
            self,
            Self::NoCredential
                | Self::OtherSecurityKey
                | Self::AnswerChanged
                | Self::TpmOtherKey
                | Self::BatchUsedUp
                | Self::TpmUnavailable
                | Self::BootStateChanged
        )
    }
}

/// A message from the popup to the agent.
#[derive(Debug)]
pub enum Intent {
    /// The popup speaks protocol `version`.
    Ready {
        /// [`VERSION`] of the popup.
        version: u32,
    },
    /// State `seq` is on the screen for the user to read.
    Shown {
        /// The state that is shown.
        seq: u64,
    },
    /// The user entered `pin` in state `seq`.
    Pin {
        /// The state the PIN was entered in.
        seq: u64,
        /// The PIN, in locked memory.
        pin: SecretBuffer,
    },
    /// The user cancelled in state `seq`, and the popup stays: for `pair`,
    /// whose request goes on, and for the requests in line, the next of
    /// which takes the window.
    Cancel {
        /// The state the user cancelled in.
        seq: u64,
    },
    /// The user cancelled in state `seq` (or closed it), and the popup
    /// leaves at once: nothing waits in line. It is never handed to another
    /// request, also before it is gone. One line, so that whoever reads it
    /// knows the popup leaves before it hears of the cancel.
    Leave {
        /// The state the user cancelled in.
        seq: u64,
    },
    /// The user asked to try again in state `seq`.
    Retry {
        /// The state the user retried in.
        seq: u64,
    },
    /// State `seq` can't be shown whole: its window couldn't grow for the
    /// card that says what agreeing also does. It is never said to be
    /// shown.
    NoRoom {
        /// The state that had no room.
        seq: u64,
    },
}

/// `message` as a line for the popup's stdin.
///
/// # Errors
///
/// Returns an error if the message can't be serialized.
pub fn encode_message(message: &Message) -> Result<Vec<u8>> {
    let mut line = serde_json::to_vec(message).context("encoding a popup message")?;
    line.push(b'\n');
    Ok(line)
}

/// One line from the agent, without its newline.
///
/// # Errors
///
/// Returns an error if the line isn't a message of this protocol version.
pub fn decode_message(line: &str) -> Result<Message> {
    serde_json::from_str(line).context("decoding a message from the agent")
}

/// One line from the popup, without its newline. A PIN is decoded into
/// locked memory.
///
/// # Errors
///
/// Returns an error if the line is malformed. The message never contains the
/// line's content.
pub fn parse_intent(line: &[u8]) -> Result<Intent> {
    let (verb, rest) = split_word(line);
    match verb {
        b"READY" => Ok(Intent::Ready {
            version: parse_number(rest).context("a READY line without a version")?,
        }),
        b"SHOWN" => Ok(Intent::Shown {
            seq: parse_number(rest).context("a SHOWN line without a sequence number")?,
        }),
        b"CANCEL" => Ok(Intent::Cancel {
            seq: parse_number(rest).context("a CANCEL line without a sequence number")?,
        }),
        b"LEAVE" => Ok(Intent::Leave {
            seq: parse_number(rest).context("a LEAVE line without a sequence number")?,
        }),
        b"RETRY" => Ok(Intent::Retry {
            seq: parse_number(rest).context("a RETRY line without a sequence number")?,
        }),
        b"NOROOM" => Ok(Intent::NoRoom {
            seq: parse_number(rest).context("a NOROOM line without a sequence number")?,
        }),
        b"PIN" => {
            let (seq, data) = split_word(rest);
            let seq = parse_number(seq).context("a PIN line without a sequence number")?;
            let mut pin = SecretBuffer::with_capacity(MAX_PIN_BYTES)?;
            unescape(data, &mut pin)?;
            ensure!(!pin.is_empty(), "a PIN line without a PIN");
            Ok(Intent::Pin { seq, pin })
        }
        _ => bail!("an unknown line from the popup (contents redacted)"),
    }
}

/// The `READY` line, with its newline.
#[must_use]
pub fn ready_line() -> String {
    format!("READY {VERSION}\n")
}

/// The `SHOWN` line for state `seq`, with its newline.
#[must_use]
pub fn shown_line(seq: u64) -> String {
    format!("SHOWN {seq}\n")
}

/// The `CANCEL` line for state `seq`, with its newline.
#[must_use]
pub fn cancel_line(seq: u64) -> String {
    format!("CANCEL {seq}\n")
}

/// The `LEAVE` line for state `seq`, with its newline.
#[must_use]
pub fn leave_line(seq: u64) -> String {
    format!("LEAVE {seq}\n")
}

/// The `NOROOM` line for state `seq`, with its newline.
#[must_use]
pub fn no_room_line(seq: u64) -> String {
    format!("NOROOM {seq}\n")
}

/// The `RETRY` line for state `seq`, with its newline.
#[must_use]
pub fn retry_line(seq: u64) -> String {
    format!("RETRY {seq}\n")
}

/// The `PIN` line for `pin` in state `seq`, with its newline, in locked
/// memory.
///
/// # Errors
///
/// Returns an error if `pin` is empty or too long.
pub fn pin_line(seq: u64, pin: &[u8]) -> Result<SecretBuffer> {
    ensure!(
        !pin.is_empty() && pin.len() <= MAX_PIN_BYTES,
        "a PIN has 1 to {MAX_PIN_BYTES} bytes"
    );
    let head = format!("PIN {seq} ");
    // Every byte may become three, plus the newline.
    let capacity = pin
        .len()
        .checked_mul(3)
        .and_then(|escaped| escaped.checked_add(head.len()))
        .and_then(|line| line.checked_add(1))
        .context("the PIN line is too long")?;
    let mut line = SecretBuffer::with_capacity(capacity)?;
    line.extend_from_slice(head.as_bytes())?;
    for &byte in pin {
        match byte {
            b'%' => line.extend_from_slice(b"%25")?,
            b'\r' => line.extend_from_slice(b"%0D")?,
            b'\n' => line.extend_from_slice(b"%0A")?,
            _ => line.extend_from_slice(&[byte])?,
        }
    }
    line.extend_from_slice(b"\n")?;
    Ok(line)
}

/// The first word of `line` and the rest after one space.
fn split_word(line: &[u8]) -> (&[u8], &[u8]) {
    match line.iter().position(|&byte| byte == b' ') {
        Some(space) => (
            line.get(..space).unwrap_or_default(),
            line.get(space.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (line, &[]),
    }
}

fn parse_number<T: std::str::FromStr>(text: &[u8]) -> Result<T> {
    ensure!(
        !text.is_empty() && text.iter().all(u8::is_ascii_digit),
        "not a number"
    );
    std::str::from_utf8(text)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(|| anyhow!("a number out of range"))
}

/// Appends the percent-decoded `data` to `out`.
fn unescape(data: &[u8], out: &mut SecretBuffer) -> Result<()> {
    let mut bytes = data.iter();
    while let Some(&byte) = bytes.next() {
        let decoded = if byte == b'%' {
            let (Some(&high), Some(&low)) = (bytes.next(), bytes.next()) else {
                bail!("a truncated percent escape in a PIN line");
            };
            let (Some(high), Some(low)) = (hex_value(high), hex_value(low)) else {
                bail!("an invalid percent escape in a PIN line");
            };
            high.checked_mul(16)
                .and_then(|value| value.checked_add(low))
                .context("a percent escape out of range")?
        } else {
            byte
        };
        out.extend_from_slice(&[decoded])
            .map_err(|_| anyhow!("a PIN longer than {MAX_PIN_BYTES} bytes"))?;
    }
    Ok(())
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => digit.checked_sub(b'0'),
        b'a'..=b'f' => digit
            .checked_sub(b'a')
            .and_then(|value| value.checked_add(10)),
        b'A'..=b'F' => digit
            .checked_sub(b'A')
            .and_then(|value| value.checked_add(10)),
        _ => None,
    }
}
