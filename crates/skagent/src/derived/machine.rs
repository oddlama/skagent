//! Machine inputs to a descriptor. TPM results never enter the recovery codec.
use super::descriptor::{Descriptor, Mode};
use crate::state_files::hex;
use anyhow::{Context as _, Result, anyhow, ensure};
use sha2::{Digest as _, Sha256};
use skagent_core::seed::KeyType;
use skagent_fido::DERIVED_SECRET_BYTES;
use skagent_secret::SecretBuffer;
use skagent_tpm::Binding;
use std::fmt;
use zeroize::Zeroizing;

/// What every salt label starts with.
const SALT_PREFIX: &str = "skagent/ssh/v1/";

/// What the labels of a per-host key's salt and mix start with, which the
/// TPM answers: a key bound to the Secure Boot state.
const HOST_PREFIXES: (&str, &str) = ("skagent/ssh/v1/host/salt/", "skagent/ssh/v1/host/mix/");

/// The same for a per-host key of any boot.
const HOST_ANY_BOOT_PREFIXES: (&str, &str) = (
    "skagent/ssh/v1/host-any-boot/salt/",
    "skagent/ssh/v1/host-any-boot/mix/",
);

/// The bytes of a salt, and of a per-host key's mix.
const SALT_BYTES: usize = 32;

// A derived key's seed is derived from what the FIDO layer returns.
const _: () = assert!(skagent_core::seed::DEVICE_OUTPUT_BYTES == DERIVED_SECRET_BYTES);
// A per-host key's mix is one of the salts this module asks the TPM for.
const _: () = assert!(skagent_core::seed::MIX_BYTES == SALT_BYTES);

/// The PCR a key of the mode `host` is bound to (PCR 7, the Secure Boot
/// state; another only with `--tpm-boot-pcr-for-tests`) and the value it
/// held when the key was made: what the TPM's key for it is made from, and
/// what tells a changed boot state before anything else is asked. Not
/// secret; kept with the key in `ssh.toml`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BootState {
    /// The PCR's index.
    pub pcr: u8,
    /// Its value.
    pub value: [u8; 32],
}

impl fmt::Debug for BootState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "BootState(PCR {}: {})",
            self.pcr,
            hex(&self.value)
        )
    }
}

/// A key bound to the boot state of another PCR than this agent binds keys
/// to: one made with `--tpm-boot-pcr-for-tests`, bound to nothing, which
/// only an agent with the same override uses. Nothing was asked of the
/// TPM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtherBootPcr {
    /// The PCR the key is bound to.
    pub key: u8,
    /// The PCR this agent binds keys to.
    pub agent: u8,
}

impl fmt::Display for OtherBootPcr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the key is bound to PCR {}, and this agent binds per-host keys to PCR {}: a key made \
             with --tpm-boot-pcr-for-tests is bound to nothing and works only with the same \
             override",
            self.key, self.agent
        )
    }
}

impl std::error::Error for OtherBootPcr {}

/// What a machine adds to its per-host keys: HMAC-SHA-256 under a key that
/// only its TPM computes (`skagent_tpm::Tpm`; a stand-in in tests), for
/// any boot or bound to its boot state.
pub trait MachineKey: Send + Sync + fmt::Debug {
    /// The HMAC of each of `labels`, in their order, 32 bytes each, under
    /// the key for `binding`, and the boot state it is bound to.
    ///
    /// # Errors
    ///
    /// Returns an error if the machine can't be asked, or isn't in the
    /// boot state `binding` expects (`skagent_tpm::BootStateChanged`), or
    /// is to make a key bound to a boot state without Secure Boot
    /// (`skagent_tpm::NoSecureBoot`).
    fn hmacs(&self, labels: &[&[u8]], binding: Binding) -> Result<skagent_tpm::Answers>;

    /// The PCR keys bound to the boot state are bound to: 7, the Secure
    /// Boot state.
    fn boot_pcr(&self) -> u8;
}

impl MachineKey for skagent_tpm::Tpm {
    fn hmacs(&self, labels: &[&[u8]], binding: Binding) -> Result<skagent_tpm::Answers> {
        skagent_tpm::Tpm::hmacs(self, labels, binding)
    }

    fn boot_pcr(&self) -> u8 {
        skagent_tpm::Tpm::boot_pcr(self).index()
    }
}

/// What a key's derivation needs besides its security key.
pub struct Inputs {
    /// What the security key is asked for: the SHA-256 of the key's label,
    /// or for a per-host key the TPM's HMAC of its salt label.
    pub salt: Zeroizing<[u8; SALT_BYTES]>,
    /// For a per-host key: the TPM's HMAC of its mix label, HKDF's salt,
    /// which never leaves this machine.
    pub mix: Option<SecretBuffer>,
    /// For a key bound to the boot state: the value of the PCR it is bound
    /// to, which the TPM answered under.
    pub boot: Option<BootState>,
}

impl fmt::Debug for Inputs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Inputs")
            .field("salt", &"<redacted>")
            .field("mix", &self.mix)
            .field("boot", &self.boot)
            .finish()
    }
}

impl Mode {
    /// What the labels of the salt and the mix start with, for a per-host
    /// key.
    fn host_prefixes(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Portable => None,
            Self::Host => Some(HOST_PREFIXES),
            Self::HostAnyBoot => Some(HOST_ANY_BOOT_PREFIXES),
        }
    }
}

impl Descriptor {
    /// What the key's labels end with, after their prefix: `<policy>/`,
    /// `<type>/` for a type other than `ssh-ed25519`, so that two types of
    /// one id never share the security key's answer, and `hex(id)`.
    fn label(&self, prefix: &str) -> String {
        let mut label = format!("{prefix}{}/", self.policy.label());
        if self.key_type != KeyType::Ed25519 {
            label.push_str(self.key_type.label());
            label.push('/');
        }
        label.push_str(&self.id.to_string());
        label
    }

    /// What deriving the key needs besides its security key. A portable
    /// key's salt is `SHA-256("skagent/ssh/v1/<policy>/[<type>/]" ‖
    /// hex(id))`. A per-host key's salt and mix are `machine`'s HMACs of
    /// `"skagent/ssh/v1/<mode>/salt/<policy>/[<type>/]" ‖ hex(id)` and of
    /// `"skagent/ssh/v1/<mode>/mix/…"`, asked for together: for the mode
    /// `host` under the TPM's key bound to the boot state `boot` (where the
    /// key was made, if it is known; else the one the machine is in), for
    /// `host-any-boot` under its key for any boot.
    ///
    /// # Errors
    ///
    /// Returns an error for a per-host key without a machine to ask, a boot
    /// state for a key that isn't bound to one, or if the machine fails,
    /// isn't in the boot state `boot`, or answers something else than two
    /// HMACs.
    pub fn inputs(
        &self,
        machine: Option<&dyn MachineKey>,
        boot: Option<BootState>,
    ) -> Result<Inputs> {
        ensure!(
            boot.is_none() || self.mode == Mode::Host,
            "{self} isn't bound to a boot state"
        );
        let Some((salt, mix)) = self.mode.host_prefixes() else {
            return Ok(Inputs {
                salt: Zeroizing::new(Sha256::digest(self.label(SALT_PREFIX)).into()),
                mix: None,
                boot: None,
            });
        };
        let machine = machine
            .with_context(|| format!("{self} is a per-host key, which takes this machine's TPM"))?;
        if let Some(boot) = boot
            && boot.pcr != machine.boot_pcr()
        {
            return Err(anyhow::Error::new(OtherBootPcr {
                key: boot.pcr,
                agent: machine.boot_pcr(),
            }));
        }
        let binding = match self.mode {
            Mode::Host => Binding::Boot {
                expected: boot.map(|boot| boot.value),
            },
            Mode::Portable | Mode::HostAnyBoot => Binding::AnyBoot,
        };
        let (salt, mix) = (self.label(salt), self.label(mix));
        let answers = machine
            .hmacs(&[salt.as_bytes(), mix.as_bytes()], binding)
            .with_context(|| format!("asking this machine's TPM for {self}"))?;
        ensure!(
            answers.boot.is_some() == matches!(binding, Binding::Boot { .. }),
            "the TPM's answers are bound to another boot state than asked"
        );
        let boot = answers.boot.map(|value| BootState {
            pcr: machine.boot_pcr(),
            value,
        });
        let [salt, mix] = <[SecretBuffer; 2]>::try_from(answers.hmacs)
            .map_err(|answers| anyhow!("the TPM gave {} answers for two labels", answers.len()))?;
        ensure!(
            salt.len() == SALT_BYTES && mix.len() == SALT_BYTES,
            "the TPM's answers aren't {SALT_BYTES} bytes each"
        );
        let salt: [u8; SALT_BYTES] = salt
            .expose()
            .try_into()
            .map_err(|_short| anyhow!("a salt has {SALT_BYTES} bytes"))?;
        Ok(Inputs {
            salt: Zeroizing::new(salt),
            mix: Some(mix),
            boot,
        })
    }
}
