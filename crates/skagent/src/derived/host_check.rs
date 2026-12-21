//! `skagent ssh check-host`: a read-only snapshot, not an authorization
//! decision. In particular, never infer what will boot from an event log.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result};
use skagent_tpm::{Pcr, SecureBoot};

use super::descriptor::Mode;
use super::store::{DerivedKey, read_remembered};
use crate::state_files::{hex, parse_fixed};
use skagent_core::display::{MAX_COMMENT_CHARS, plain};

/// Public observations made as the caller, independent of the running agent.
/// The kernel exposes PCRs even to users who cannot open the TPM itself.
pub struct HostCheck {
    /// Whether this user has read and write access to `/dev/tpmrm0`.
    pub tpm_access: bool,
    /// UEFI's report, independently of what the PCR holds.
    pub secure_boot: SecureBoot,
    /// SHA-256 PCR 7, if the kernel exposes a valid reading.
    pub pcr: Option<[u8; 32]>,
    /// Whether the firmware log can be opened, not whether it is complete.
    pub log_readable: bool,
}

impl HostCheck {
    /// Reads only public kernel interfaces. No TPM commands or agent request.
    #[must_use]
    pub fn observe() -> Self {
        let pcr = std::fs::read_to_string("/sys/class/tpm/tpm0/pcr-sha256/7")
            .ok()
            .and_then(|value| parse_fixed(value.trim()).ok());
        Self {
            tpm_access: skagent_tpm::usable(),
            secure_boot: skagent_tpm::secure_boot(),
            pcr,
            log_readable: std::fs::File::open("/sys/kernel/security/tpm0/binary_bios_measurements")
                .is_ok(),
        }
    }

    /// Compares active per-host keys in `file` with this snapshot. No lock
    /// file is created; a concurrent atomic replacement leaves a whole file.
    ///
    /// # Errors
    ///
    /// Returns an error if the existing state cannot be read or decoded.
    pub fn report(&self, file: &Path) -> Result<String> {
        let (keys, _, _) = read_remembered(file)
            .with_context(|| format!("checking per-host keys in {}", file.display()))?;
        let access = if self.tpm_access {
            "allowed"
        } else {
            "unavailable"
        };
        let boot = match self.secure_boot {
            SecureBoot::Enabled => "enabled",
            SecureBoot::Disabled => "disabled",
            SecureBoot::Unknown => "unknown (no readable, valid UEFI variable)",
        };
        let pcr = match self.pcr {
            None => "unavailable through sysfs".to_owned(),
            Some(value) if value == [0; 32] => "unmeasured (all zeros)".to_owned(),
            Some(value) => hex(&value),
        };
        let log = if self.log_readable {
            "readable"
        } else {
            "unavailable to this user"
        };
        let mut report = format!(
            "     TPM access: {access} (/dev/tpmrm0)\n    Secure Boot: {boot}\nPCR 7 (SHA-256): {pcr}\n      Event log: {log}\n"
        );
        let mut found = false;
        for key in keys.iter().filter(|key| key.descriptor().mode.per_host()) {
            if !found {
                report.push_str("\nPer-host keys in ssh.toml (measurement comparison only):\n");
                found = true;
            }
            let label = plain(key.user_comment().unwrap_or_default(), MAX_COMMENT_CHARS);
            writeln!(
                report,
                "  {}  {}  {label}",
                self.comparison(key),
                key.fingerprint()
            )?;
        }
        if !found {
            report.push_str("\nNo active per-host keys in ssh.toml.\n");
        }
        report.push_str(
            "No keys tested. A matching PCR does not identify an OS or detect a cleared TPM.\n",
        );
        Ok(report)
    }

    fn comparison(&self, key: &DerivedKey) -> &'static str {
        if key.descriptor().mode == Mode::HostAnyBoot {
            return "any boot";
        }
        let Some(boot) = key.boot() else {
            return "no stored measurement";
        };
        if boot.pcr != Pcr::SECURE_BOOT.index() {
            return "test PCR (not compared)";
        }
        match self.pcr {
            None => "PCR 7 unavailable",
            Some(value) if value == [0; 32] => "PCR 7 unmeasured",
            Some(value) if value == boot.value => "PCR 7 matches",
            Some(_) => "PCR 7 differs",
        }
    }
}
