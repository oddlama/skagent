//! SSH keys derived from a security key (`docs/ssh-derived.md`): each from
//! the answer of the security key's `skagent:ssh` credential for a salt of
//! its own, with the PIN and a touch. The agent makes these keys and never
//! takes or gives one: nothing here reads or writes a private key.
//!
//! ```text
//! id   = 16 random bytes, drawn when the key is made
//! salt = SHA-256("skagent/ssh/v1/<policy>/" ‖ hex(id))                   ssh-ed25519
//! salt = SHA-256("skagent/ssh/v1/<policy>/<type>/" ‖ hex(id))            composites
//! out  = hmac-secret(salt)                  the PIN and a touch
//! seed = HKDF-SHA-256(ikm = out, salt = "", info = "skagent/ssh/v1/<type>")
//! ```
//!
//! A per-host key chains this machine's TPM into the salt and mixes it into
//! the seed ([`machine::MachineKey`]), the type in both labels as above, `<mode>`
//! `host` or `host-any-boot`:
//!
//! ```text
//! s    = HMAC_TPM("skagent/ssh/v1/<mode>/salt/<policy>/" ‖ hex(id))   to the security key
//! m    = HMAC_TPM("skagent/ssh/v1/<mode>/mix/<policy>/" ‖ hex(id))    never crosses USB
//! out  = hmac-secret(s)
//! seed = HKDF-SHA-256(ikm = out, salt = m, info = "skagent/ssh/v1/<type>")
//! ```
//!
//! A key of the mode `host` takes the TPM's key bound to this machine's
//! Secure Boot state (PCR 7), whose value when the key was made is kept
//! with it; one of `host-any-boot` the TPM's key for any boot.
//!
//! One expansion: 32 bytes for Ed25519, 64 for ML-DSA-44 and Ed25519, or
//! 80 for ML-DSA-87 and a fixed-width P-384 scalar. The labels decide every
//! public key and never change. See `docs/briefs/` for the derivations.
//!
//! Known keys are remembered in `$XDG_STATE_HOME/skagent/<instance>/ssh.toml`: the
//! credential's id and public key, the key's recovery descriptor, its public
//! key and comment. Nothing secret.

pub mod control;
pub mod descriptor;
pub mod export;
pub mod host_check;
pub mod machine;
pub mod store;
