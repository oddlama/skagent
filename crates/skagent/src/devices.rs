//! Local, on-demand device diagnostics. Device-reported features are not
//! proof of identity, authorization, firmware authenticity or SSH support.

use std::io::Write;
use std::path::Path;

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use skagent_control::Operation;
use skagent_core::display::plain;
use skagent_fido::Capabilities;

/// One USB attachment, deliberately without serial, pairing or credential IDs.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// A node, not a persistent identity.
    pub path: String,
    /// A sanitized, self-reported product or recognized model.
    pub product: Option<String>,
    /// What a bounded getInfo query returned.
    pub observation: Observation,
}

/// One failure doesn't hide capabilities of the other devices.
#[derive(Debug, Serialize, Deserialize)]
#[serde(
    tag = "state",
    content = "info",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum Observation {
    /// Public getInfo fields only.
    Reported(Capabilities),
    /// Another request is using the key or selecting a device.
    Busy,
    /// Not a CTAP2 authenticator.
    Unsupported,
    /// The attachment changed during the query.
    Missing,
    /// Inaccessible, timed out or unreadable.
    Unknown,
}

/// Read the devices through the local agent, never the forwarding socket.
///
/// # Errors
/// Refuses a failed request or malformed response.
pub async fn list(socket: &Path) -> Result<Vec<Report>> {
    decode(&crate::client::request(socket, Operation::Devices, Vec::new()).await?)
}

/// Decode an already bounded control reply.
///
/// # Errors
/// Refuses malformed JSON or a different schema.
pub fn decode(details: &[u8]) -> Result<Vec<Report>> {
    serde_json::from_slice(details).context("reading the agent's device report")
}

fn facts<T: ToString>(values: &[T]) -> String {
    if values.is_empty() {
        return "not reported".to_owned();
    }
    values
        .iter()
        .map(|value| plain(&value.to_string(), 96))
        .collect::<Vec<_>>()
        .join(", ")
}

fn yes(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn describe(out: &mut impl Write, devices: &[Report]) -> std::io::Result<()> {
    if devices.is_empty() {
        return writeln!(
            out,
            "No accessible USB security key found. Check the connection and hidraw permissions."
        );
    }
    for device in devices {
        writeln!(
            out,
            "{} ({})",
            plain(device.product.as_deref().unwrap_or("Security key"), 96),
            plain(&device.path, 128)
        )?;
        let info = match &device.observation {
            Observation::Reported(info) => info,
            other => {
                writeln!(out, "  {other:?}")?;
                continue;
            }
        };
        writeln!(
            out,
            "         Firmware: {}",
            info.firmware
                .map_or_else(|| "unknown".to_owned(), |n| format!("0x{n:x}"))
        )?;
        writeln!(out, "             CTAP: {}", facts(&info.versions))?;
        writeln!(out, "  COSE algorithms: {}", facts(&info.algorithms))?;
        writeln!(out, "       Extensions: {}", facts(&info.extensions))?;
        writeln!(out, "    PIN protocols: {}", facts(&info.pin_protocols))?;
        writeln!(out, "          PIN set: {}", yes(info.pin_set))?;
        writeln!(
            out,
            "    Resident keys: {}",
            info.resident_keys.map_or("unknown", yes)
        )?;
        writeln!(
            out,
            "  Cred management: {}",
            yes(info.credential_management)
        )?;
    }
    writeln!(
        out,
        "Reported, not tested. Resident ed25519-sk and pairing need EdDSA (-8), resident keys and credProtect. Loading and pairing need credential management. Derived SSH and age also need a PIN and hmac-secret; the computer performs PQ operations."
    )
}

/// Write the typed snapshot without interpreting device strings as terminal control.
///
/// # Errors
/// Reports failure to encode or write the report.
pub fn write(out: &mut impl Write, devices: &[Report], json: bool) -> Result<()> {
    if json {
        serde_json::to_writer_pretty(&mut *out, devices).context("encoding device report")?;
        writeln!(out).context("finishing device report")
    } else {
        describe(out, devices).context("writing device report")
    }
}
