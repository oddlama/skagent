//! The machine's key against swtpm's TPM 2.0 simulator: the same HMACs from
//! one TPM every time, other ones from another TPM or after a clear, and a
//! template that never changes. Bound to the boot state, the TPM's key
//! works while its PCR holds the value it was made under, and never through
//! a password.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use skagent_secret::SecretBuffer;
use skagent_tpm::Binding::{AnyBoot, Boot};
use skagent_tpm::{
    BootStateChanged, HMAC_BYTES, MAX_LABEL_BYTES, NoSecureBoot, Pcr, Tcti, Tpm, boot_policy,
};
use tss_esapi::handles::PcrHandle;
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::structures::{Digest, DigestValues};

/// `TPMT_PUBLIC` of the HMAC key, worked out by hand from TPM 2.0's
/// structures: `KEYEDHASH`, SHA-256 names, fixedTPM | fixedParent |
/// sensitiveDataOrigin | userWithAuth | noDA | sign, no policy, HMAC with
/// SHA-256, unique `SHA-256("skagent/ssh/v1/host/key")`. Every per-host key
/// rests on it.
const HMAC_TEMPLATE: &str = "0008000b0004047200000005000b0020892e3154daecbd9aa1f2e599799aafe2b597dadbae0c0004cd115dd9a02ed041";

/// The template of a key bound to PCR 7 holding 32 zero bytes: the same
/// but for userWithAuth, which is off, and the policy
/// `8b5682d8…0130a8b` (`TPM2_PolicyPCR` on PCR 7 of the SHA-256 bank), both
/// worked out by hand.
const BOOT_TEMPLATE: &str = "0008000b0004043200208b5682d81b29435d08d79278150611dc7e5923b2fefcce684a09577b40130a8b0005000b0020892e3154daecbd9aa1f2e599799aafe2b597dadbae0c0004cd115dd9a02ed041";

/// `TPM2_PolicyPCR` on PCR 7 holding 32 zero bytes, worked out by hand.
const BOOT_POLICY: &str = "8b5682d81b29435d08d79278150611dc7e5923b2fefcce684a09577b40130a8b";

/// The PCR the tests bind to: resettable, unlike PCR 7.
fn test_pcr() -> Result<Pcr> {
    Pcr::new(16).context("PCR 16")
}

/// A running swtpm with a TPM of its own, ended when dropped.
struct Swtpm {
    child: Child,
    port: u16,
    _state: tempfile::TempDir,
}

/// Held while a swtpm starts. The tests run in parallel: without it two of
/// them could pick the same free port, one swtpm fail to bind it, and its
/// test take the other's for its own, which answered the check below.
static STARTING: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl Swtpm {
    /// Starts a swtpm on two free ports, and returns once it listens. Only
    /// one starts at a time, and one that exited isn't taken for listening.
    fn start() -> Result<Self> {
        let _starting = STARTING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
                // Ours listens, and is still running after it did.
                if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok()
                    && child.try_wait()?.is_none()
                {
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
    let template = skagent_tpm::hmac_template_bytes(None)?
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
    let first = bytes(&swtpm.tpm().hmacs(&labels, AnyBoot)?.hmacs);
    ensure!(first.len() == 3 && first.iter().all(|answer| answer.len() == HMAC_BYTES));
    ensure!(
        first.first() != first.get(1) && first.get(1) != first.get(2),
        "two labels, one answer"
    );
    // Asked again, one label at a time, in another session: the same.
    for (label, expected) in labels.iter().zip(&first) {
        ensure!(
            bytes(&swtpm.tpm().hmacs(&[label], AnyBoot)?.hmacs) == std::slice::from_ref(expected)
        );
    }
    Ok(())
}

#[test]
fn another_tpm_or_a_cleared_one_gives_other_hmacs() -> Result<()> {
    let (one, two) = (Swtpm::start()?, Swtpm::start()?);
    let labels: [&[u8]; 1] = [b"skagent/ssh/v1/host/salt/touch/00"];
    let mine = bytes(&one.tpm().hmacs(&labels, AnyBoot)?.hmacs);
    ensure!(
        bytes(&two.tpm().hmacs(&labels, AnyBoot)?.hmacs) != mine,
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
    let cleared = bytes(&one.tpm().hmacs(&labels, AnyBoot)?.hmacs);
    ensure!(cleared != mine, "a cleared TPM, the same key");
    ensure!(bytes(&one.tpm().hmacs(&labels, AnyBoot)?.hmacs) == cleared);
    Ok(())
}

#[test]
fn what_cant_be_asked_is_refused_before_the_tpm_is() -> Result<()> {
    // Not a TPM: neither is opened.
    let nowhere = Tpm::new(Tcti::Device(PathBuf::from("/nonexistent/tpmrm0")));
    let refused = nowhere
        .hmacs(&[b"x"], AnyBoot)
        .err()
        .context("opened nothing")?;
    ensure!(format!("{refused:#}").contains("tss group"), "{refused:#}");
    ensure!(nowhere.hmacs(&[], AnyBoot).is_err(), "no label");
    ensure!(nowhere.hmacs(&[b""], AnyBoot).is_err(), "an empty label");
    ensure!(
        nowhere
            .hmacs(&[&[7; MAX_LABEL_BYTES + 1]], AnyBoot)
            .is_err(),
        "a label too long"
    );
    Ok(())
}

fn hex(bytes: &[u8]) -> Result<String> {
    Ok(bytes.iter().try_fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").map(|()| text)
    })?)
}

/// A context of its own on `swtpm`, for what the agent never does.
fn context(swtpm: &Swtpm) -> Result<tss_esapi::Context> {
    tss_esapi::Context::new(tss_esapi::tcti_ldr::TctiNameConf::Swtpm(
        format!("host=127.0.0.1,port={}", swtpm.port)
            .parse()
            .map_err(|error| anyhow::anyhow!("{error}"))?,
    ))
    .map_err(|error| anyhow::anyhow!("opening swtpm: {error}"))
}

/// Extends PCR 16, as another boot would leave PCR 7 another value.
fn extend(swtpm: &Swtpm) -> Result<()> {
    let mut values = DigestValues::new();
    values.set(
        HashingAlgorithm::Sha256,
        Digest::try_from(vec![0x42; 32]).map_err(|error| anyhow::anyhow!("{error}"))?,
    );
    context(swtpm)?
        .execute_with_nullauth_session(|context| context.pcr_extend(PcrHandle::Pcr16, values))
        .map_err(|error| anyhow::anyhow!("extending PCR 16: {error}"))
}

/// Resets PCR 16: the boot state the keys were made under, again.
fn reset(swtpm: &Swtpm) -> Result<()> {
    context(swtpm)?
        .execute_with_nullauth_session(|context| context.pcr_reset(PcrHandle::Pcr16))
        .map_err(|error| anyhow::anyhow!("resetting PCR 16: {error}"))
}

#[test]
fn a_key_bound_to_the_boot_state_has_a_template_of_its_own() -> Result<()> {
    let policy = boot_policy(Pcr::SECURE_BOOT, &[0; 32]);
    ensure!(hex(&policy)? == BOOT_POLICY, "{}", hex(&policy)?);
    let template = hex(&skagent_tpm::hmac_template_bytes(Some(policy))?)?;
    ensure!(
        template == BOOT_TEMPLATE,
        "the template changed: {template}"
    );
    // The TPM computes the same policy: a trial session agrees.
    let swtpm = Swtpm::start()?;
    let mut context = context(&swtpm)?;
    let trial = context
        .start_auth_session(
            None,
            None,
            None,
            tss_esapi::constants::SessionType::Trial,
            tss_esapi::structures::SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .context("no trial session")?;
    let trial = tss_esapi::interface_types::session_handles::PolicySession::try_from(trial)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let value = [0x5a; 32];
    let values: [u8; 32] = sha2::Digest::finalize(sha2::Digest::chain_update(
        <sha2::Sha256 as sha2::Digest>::new(),
        value,
    ))
    .into();
    let selection = tss_esapi::structures::PcrSelectionList::builder()
        .with_selection(
            HashingAlgorithm::Sha256,
            &[tss_esapi::structures::PcrSlot::Slot16],
        )
        .build()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    context
        .policy_pcr(
            trial,
            Digest::try_from(values.to_vec()).map_err(|error| anyhow::anyhow!("{error}"))?,
            selection,
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let digest = context
        .policy_get_digest(trial)
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    ensure!(
        digest.value() == boot_policy(test_pcr()?, &value),
        "another policy"
    );
    Ok(())
}

#[test]
fn a_key_bound_to_the_boot_state_works_in_that_state_alone() -> Result<()> {
    let swtpm = Swtpm::start()?;
    let tpm = swtpm.tpm().bound_to_pcr(test_pcr()?);
    let labels: [&[u8]; 2] = [b"salt", b"mix"];
    // At its reset value the PCR measured nothing: no key is bound to it.
    let unmeasured = tpm
        .hmacs(&labels, Boot { expected: None })
        .err()
        .context("bound to a PCR nothing was measured into")?;
    ensure!(
        unmeasured
            .chain()
            .find_map(|cause| cause.downcast_ref::<NoSecureBoot>())
            == Some(&NoSecureBoot::Unmeasured { pcr: 16 }),
        "{unmeasured:#}"
    );
    // The boot state the key is made in.
    extend(&swtpm)?;
    let made = tpm.hmacs(&labels, Boot { expected: None })?;
    let state = made.boot.context("no boot state")?;
    let bound = bytes(&made.hmacs);
    ensure!(bound.len() == 2 && bound.first() != bound.get(1));
    // Another key than any boot's.
    ensure!(
        bytes(&tpm.hmacs(&labels, AnyBoot)?.hmacs) != bound,
        "not bound"
    );
    // The same in the same state, said ahead or not.
    let again = tpm.hmacs(
        &labels,
        Boot {
            expected: Some(state),
        },
    )?;
    ensure!(bytes(&again.hmacs) == bound && again.boot == Some(state));
    // Another boot state: refused before the key is used, saying why.
    extend(&swtpm)?;
    let refused = tpm
        .hmacs(
            &labels,
            Boot {
                expected: Some(state),
            },
        )
        .err()
        .context("used in another boot state")?;
    ensure!(
        refused
            .chain()
            .any(<dyn std::error::Error>::is::<BootStateChanged>),
        "{refused:#}"
    );
    // Not said ahead: another key, of that state.
    let other = tpm.hmacs(&labels, Boot { expected: None })?;
    ensure!(bytes(&other.hmacs) != bound && other.boot != Some(state));
    // Any boot's doesn't care.
    ensure!(bytes(&tpm.hmacs(&labels, AnyBoot)?.hmacs) != bound);
    // Back in the state it was made in: the same key.
    reset(&swtpm)?;
    extend(&swtpm)?;
    ensure!(
        bytes(
            &tpm.hmacs(
                &labels,
                Boot {
                    expected: Some(state)
                }
            )?
            .hmacs
        ) == bound
    );
    Ok(())
}

/// The TPM keeps the policy: a key bound to the boot state is never used
/// with a password (userWithAuth off), whoever creates it from its template.
#[test]
fn the_tpm_uses_a_bound_key_through_its_policy_alone() -> Result<()> {
    let swtpm = Swtpm::start()?;
    let mut context = context(&swtpm)?;
    let template = skagent_tpm::hmac_template(Some(boot_policy(test_pcr()?, &[0; 32])))
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let key = context
        .execute_with_nullauth_session(|context| {
            context.create_primary(
                tss_esapi::interface_types::resource_handles::Hierarchy::Owner,
                template,
                None,
                None,
                None,
                None,
            )
        })
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .key_handle;
    let label = tss_esapi::structures::MaxBuffer::try_from(b"salt".to_vec())
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let used = context.execute_with_nullauth_session(|context| {
        context.hmac(key.into(), label, HashingAlgorithm::Sha256)
    });
    ensure!(used.is_err(), "used with an empty password");
    Ok(())
}

/// A key is bound to a PCR a selection of three octets holds, PCR 0 to 23,
/// and to no other: a policy over no PCR would be bound to nothing.
#[test]
fn only_a_pcr_a_selection_holds_binds_a_key() -> Result<()> {
    ensure!(Pcr::new(0).is_some() && Pcr::new(23).is_some());
    ensure!(Pcr::new(24).is_none() && Pcr::new(u8::MAX).is_none());
    ensure!(Pcr::SECURE_BOOT.index() == 7);
    // Each PCR has a policy of its own.
    let policies: Vec<[u8; 32]> = (0..24)
        .filter_map(Pcr::new)
        .map(|pcr| boot_policy(pcr, &[0; 32]))
        .collect();
    let mut distinct = policies.clone();
    distinct.sort_unstable();
    distinct.dedup();
    ensure!(policies.len() == 24 && distinct.len() == 24);
    Ok(())
}

/// One try at an HMAC with `key`, through a policy session whose
/// `TPM2_PolicyPCR` on PCR 16 names `digest` (empty: the PCR's value now):
/// whether the TPM computed it.
fn hmac_through_policy(
    context: &mut tss_esapi::Context,
    key: tss_esapi::handles::KeyHandle,
    digest: Vec<u8>,
) -> Result<bool> {
    use tss_esapi::interface_types::session_handles::PolicySession;
    use tss_esapi::structures::{MaxBuffer, PcrSelectSize, PcrSelectionList, PcrSlot};
    let session = context
        .start_auth_session(
            None,
            None,
            None,
            tss_esapi::constants::SessionType::Policy,
            tss_esapi::structures::SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .context("no policy session")?;
    let policy = PolicySession::try_from(session).map_err(|error| anyhow::anyhow!("{error}"))?;
    let selection = PcrSelectionList::builder()
        .with_size_of_select(PcrSelectSize::ThreeOctets)
        .with_selection(HashingAlgorithm::Sha256, &[PcrSlot::Slot16])
        .build()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let digest = Digest::try_from(digest).map_err(|error| anyhow::anyhow!("{error}"))?;
    let label =
        MaxBuffer::try_from(b"salt".to_vec()).map_err(|error| anyhow::anyhow!("{error}"))?;
    let computed = context.policy_pcr(policy, digest, selection).is_ok()
        && context
            .execute_with_session(Some(session), |context| {
                context.hmac(key.into(), label, HashingAlgorithm::Sha256)
            })
            .is_ok();
    context
        .flush_context(tss_esapi::handles::SessionHandle::from(session).into())
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    Ok(computed)
}

/// The TPM itself keeps a key bound to the boot state to that state,
/// whoever asks it with their own code: once the PCR holds another value,
/// neither a policy naming the value the key was made with nor one naming
/// the value now authorizes its HMAC. Not the agent's check before asking,
/// which a program of its own wouldn't make.
#[test]
fn the_tpm_refuses_a_bound_key_in_another_boot_state() -> Result<()> {
    let swtpm = Swtpm::start()?;
    let mut context = context(&swtpm)?;
    // PCR 16 holds zeros after a reset: the key is made for that.
    let value = [0_u8; 32];
    let template = skagent_tpm::hmac_template(Some(boot_policy(test_pcr()?, &value)))
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let key = context
        .execute_with_nullauth_session(|context| {
            context.create_primary(
                tss_esapi::interface_types::resource_handles::Hierarchy::Owner,
                template,
                None,
                None,
                None,
                None,
            )
        })
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .key_handle;
    let made_with = <sha2::Sha256 as sha2::Digest>::digest(value).to_vec();
    ensure!(
        hmac_through_policy(&mut context, key, made_with.clone())?,
        "in its state"
    );
    ensure!(
        hmac_through_policy(&mut context, key, Vec::new())?,
        "in its state, now"
    );
    let mut values = DigestValues::new();
    values.set(
        HashingAlgorithm::Sha256,
        Digest::try_from(vec![0x42; 32]).map_err(|error| anyhow::anyhow!("{error}"))?,
    );
    context
        .execute_with_nullauth_session(|context| context.pcr_extend(PcrHandle::Pcr16, values))
        .map_err(|error| anyhow::anyhow!("extending PCR 16: {error}"))?;
    ensure!(
        !hmac_through_policy(&mut context, key, made_with)?,
        "with the old value"
    );
    ensure!(
        !hmac_through_policy(&mut context, key, Vec::new())?,
        "with the value now"
    );
    Ok(())
}
