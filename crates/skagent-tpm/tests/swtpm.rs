//! The machine's key against swtpm's TPM 2.0 simulator: the same HMACs from
//! one TPM every time, other ones from another TPM or after a clear, and a
//! template that never changes.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use skagent_secret::SecretBuffer;
use skagent_tpm::{HMAC_BYTES, MAX_LABEL_BYTES, Tcti, Tpm};

/// `TPMT_PUBLIC` of the HMAC key, worked out by hand from TPM 2.0's
/// structures: `KEYEDHASH`, SHA-256 names, fixedTPM | fixedParent |
/// sensitiveDataOrigin | userWithAuth | noDA | sign, no policy, HMAC with
/// SHA-256, unique `SHA-256("skagent/ssh/v1/host/key")`. Every per-host key
/// rests on it.
const HMAC_TEMPLATE: &str = "0008000b0004047200000005000b0020892e3154daecbd9aa1f2e599799aafe2b597dadbae0c0004cd115dd9a02ed041";

/// A running swtpm with a TPM of its own, ended when dropped.
struct Swtpm {
    child: Child,
    port: u16,
    _state: tempfile::TempDir,
}

impl Swtpm {
    fn start() -> Result<Self> {
        let binary = std::env::var_os("SKAGENT_TEST_SWTPM")
            .map(PathBuf::from)
            .context("SKAGENT_TEST_SWTPM names swtpm, which these tests run (the devshell and the nix builds set it)")?;
        for _ in 0..20 {
            let state = tempfile::tempdir()?;
            let port = free_ports()?;
            let control = port.checked_add(1).context("no port after the TPM's")?;
            let mut child = Command::new(&binary)
                .args(["socket", "--tpm2"])
                .arg(format!("--server=type=tcp,port={port},bindaddr=127.0.0.1"))
                .arg(format!("--ctrl=type=tcp,port={control},bindaddr=127.0.0.1"))
                .arg(format!("--tpmstate=dir={}", state.path().display()))
                .arg("--flags=not-need-init,startup-clear")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .with_context(|| format!("starting {}", binary.display()))?;
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(10) {
                if child.try_wait()?.is_some() {
                    break;
                }
                if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
                    return Ok(Self {
                        child,
                        port,
                        _state: state,
                    });
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(child.kill());
            drop(child.wait());
        }
        bail!("swtpm didn't start")
    }

    fn tpm(&self) -> Tpm {
        Tpm::new(Tcti::Swtpm(self.port))
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// A free port whose next one is free too, as far as can be told.
fn free_ports() -> Result<u16> {
    for _ in 0..50 {
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        if let Some(control) = port.checked_add(1)
            && TcpListener::bind((Ipv4Addr::LOCALHOST, control)).is_ok()
        {
            return Ok(port);
        }
    }
    bail!("no two free ports in a row")
}

fn bytes(answers: &[SecretBuffer]) -> Vec<Vec<u8>> {
    answers
        .iter()
        .map(|answer| answer.expose().to_vec())
        .collect()
}

#[test]
fn the_template_never_changes() -> Result<()> {
    let template = skagent_tpm::hmac_template_bytes()?
        .iter()
        .try_fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").map(|()| text)
        })?;
    ensure!(
        template == HMAC_TEMPLATE,
        "the template changed: {template}"
    );
    Ok(())
}

#[test]
fn one_tpm_gives_the_same_hmacs_every_time() -> Result<()> {
    let swtpm = Swtpm::start()?;
    let labels: [&[u8]; 3] = [b"salt", b"mix", &[7; MAX_LABEL_BYTES]];
    let first = bytes(&swtpm.tpm().hmacs(&labels)?);
    ensure!(first.len() == 3 && first.iter().all(|answer| answer.len() == HMAC_BYTES));
    ensure!(
        first.first() != first.get(1) && first.get(1) != first.get(2),
        "two labels, one answer"
    );
    // Asked again, one label at a time, in another session: the same.
    for (label, expected) in labels.iter().zip(&first) {
        ensure!(bytes(&swtpm.tpm().hmacs(&[label])?) == std::slice::from_ref(expected));
    }
    Ok(())
}

#[test]
fn another_tpm_or_a_cleared_one_gives_other_hmacs() -> Result<()> {
    let (one, two) = (Swtpm::start()?, Swtpm::start()?);
    let labels: [&[u8]; 1] = [b"skagent/ssh/v1/host/salt/touch/00"];
    let mine = bytes(&one.tpm().hmacs(&labels)?);
    ensure!(
        bytes(&two.tpm().hmacs(&labels)?) != mine,
        "two TPMs, one key"
    );
    // Clearing gives the owner hierarchy a new seed.
    let mut context = tss_esapi::Context::new(tss_esapi::tcti_ldr::TctiNameConf::Swtpm(
        format!("host=127.0.0.1,port={}", one.port)
            .parse()
            .map_err(|error| anyhow::anyhow!("{error}"))?,
    ))
    .map_err(|error| anyhow::anyhow!("opening swtpm: {error}"))?;
    context
        .execute_with_nullauth_session(|context| {
            context.clear(tss_esapi::handles::AuthHandle::Lockout)
        })
        .map_err(|error| anyhow::anyhow!("clearing swtpm: {error}"))?;
    drop(context);
    let cleared = bytes(&one.tpm().hmacs(&labels)?);
    ensure!(cleared != mine, "a cleared TPM, the same key");
    ensure!(bytes(&one.tpm().hmacs(&labels)?) == cleared);
    Ok(())
}

#[test]
fn what_cant_be_asked_is_refused_before_the_tpm_is() -> Result<()> {
    // Not a TPM: neither is opened.
    let nowhere = Tpm::new(Tcti::Device(PathBuf::from("/nonexistent/tpmrm0")));
    let refused = nowhere.hmacs(&[b"x"]).err().context("opened nothing")?;
    ensure!(format!("{refused:#}").contains("tss group"), "{refused:#}");
    ensure!(nowhere.hmacs(&[]).is_err(), "no label");
    ensure!(nowhere.hmacs(&[b""]).is_err(), "an empty label");
    ensure!(
        nowhere.hmacs(&[&[7; MAX_LABEL_BYTES + 1]]).is_err(),
        "a label too long"
    );
    Ok(())
}
