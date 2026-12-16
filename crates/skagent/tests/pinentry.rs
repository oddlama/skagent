//! The Assuan client, against scripted fake pinentry programs.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use skagent::pinentry::{Dialog, Pinentry, decode_data, escape};
use skagent::prompt::{ConfirmRequest, PinPrompt, PinRequest, declined};
use skagent_secret::SecretBuffer;

/// A pinentry that logs every command it gets and answers GETPIN with `getpin`.
fn fake_pinentry(dir: &Path, greeting: &str, getpin: &str) -> Result<(PathBuf, PathBuf)> {
    let log = dir.join("commands");
    let body = format!(
        r#"echo '{greeting}'
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{log}'
  case "$line" in
    GETPIN) {getpin};;
    BYE) echo 'OK closing connection'; exit 0;;
    *) echo OK;;
  esac
done"#,
        log = log.display()
    );
    let path = support::executable_script(dir, "pinentry", &body)?;
    Ok((path, log))
}

/// A pinentry that logs every command it gets and answers CONFIRM with
/// `confirm`.
fn confirming_pinentry(dir: &Path, confirm: &str) -> Result<(PathBuf, PathBuf)> {
    let log = dir.join("commands");
    let body = format!(
        r#"echo 'OK Pleased to meet you'
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{log}'
  case "$line" in
    CONFIRM) echo '{confirm}';;
    BYE) echo 'OK closing connection'; exit 0;;
    *) echo OK;;
  esac
done"#,
        log = log.display()
    );
    let path = support::executable_script(dir, "pinentry", &body)?;
    Ok((path, log))
}

fn dialog(error: Option<&str>) -> Dialog<'_> {
    Dialog {
        title: "skagent",
        description: "line one\nline two 100%",
        prompt: "PIN:",
        error,
    }
}

async fn get_pin(program: PathBuf, error: Option<&str>) -> Result<SecretBuffer> {
    Pinentry::new(program).get_pin(&dialog(error)).await
}

#[tokio::test]
async fn the_dialog_is_set_up_and_the_answer_decoded() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let (program, log) = fake_pinentry(
        dir.path(),
        "OK Pleased to meet you",
        "echo 'S PROGRESS'; echo '# comment'; echo 'D 24%2568%0A10'; echo OK",
    )?;
    let answer = get_pin(program, None).await?;
    ensure!(answer.expose() == b"24%68\n10", "decoded wrong");

    let commands = fs::read_to_string(&log).context("reading command log")?;
    let expected = [
        "SETTITLE skagent",
        "SETDESC line one%0Aline two 100%25",
        "SETPROMPT PIN:",
        "GETPIN",
        "BYE",
    ];
    ensure!(
        commands.lines().collect::<Vec<_>>() == expected,
        "commands: {commands}"
    );
    Ok(())
}

#[tokio::test]
async fn an_error_is_shown_with_seterror() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let (program, log) = fake_pinentry(dir.path(), "OK", "echo 'D 123456'; echo OK")?;
    get_pin(program, Some("The previous PIN was wrong")).await?;
    let commands = fs::read_to_string(&log).context("reading command log")?;
    ensure!(
        commands.contains("SETERROR The previous PIN was wrong\nGETPIN"),
        "{commands}"
    );
    Ok(())
}

#[tokio::test]
async fn cancelling_is_an_error() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let (program, _) = fake_pinentry(
        dir.path(),
        "OK",
        "echo 'ERR 83886179 Operation cancelled <Pinentry>'",
    )?;
    let error = match get_pin(program, None).await {
        Ok(_) => bail!("cancelled dialog returned a PIN"),
        Err(error) => format!("{error:#}"),
    };
    ensure!(error.contains("cancelled"), "{error}");
    Ok(())
}

#[tokio::test]
async fn protocol_violations_are_errors() -> Result<()> {
    let cases = [
        ("bad greeting", "HELLO", "echo OK"),
        ("quits during GETPIN", "OK", "exit 0"),
        ("bad escape", "OK", "echo 'D 12%G4'; echo OK"),
        ("truncated escape", "OK", "echo 'D 1234%4'; echo OK"),
        ("inquire", "OK", "echo 'INQUIRE QUALITY 1234'; echo OK"),
        (
            "overlong line",
            "OK",
            "printf 'D '; head -c 1100 /dev/zero | tr '\\0' 7; echo; echo OK",
        ),
    ];
    for (case, greeting, getpin) in cases {
        let dir = tempfile::tempdir().context("creating temp dir")?;
        let (program, _) = fake_pinentry(dir.path(), greeting, getpin)?;
        ensure!(get_pin(program, None).await.is_err(), "{case}: accepted");
    }
    let missing = Pinentry::new(PathBuf::from("/nonexistent/pinentry"));
    ensure!(
        missing.get_pin(&dialog(None)).await.is_err(),
        "missing program accepted"
    );
    Ok(())
}

#[tokio::test]
async fn the_pin_prompt_checks_the_pin_length() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let (short, _) = fake_pinentry(dir.path(), "OK", "echo 'D 123'; echo OK")?;
    let request = PinRequest {
        key: "work key",
        retries: Some(8),
        error: None,
        then_touch: true,
        purpose: None,
    };
    ensure!(
        PinPrompt::Pinentry(Pinentry::new(short))
            .ask(&request)
            .await
            .is_err(),
        "3-byte PIN accepted"
    );

    let other = tempfile::tempdir().context("creating temp dir")?;
    let (good, _) = fake_pinentry(other.path(), "OK", "echo 'D 246810'; echo OK")?;
    let pin = PinPrompt::Pinentry(Pinentry::new(good))
        .ask(&request)
        .await?;
    ensure!(pin.expose() == b"246810");
    Ok(())
}

#[tokio::test]
async fn protocol_errors_never_echo_secrets() -> Result<()> {
    for reply in ["INQUIRE QUALITY 975310", "ERR 1 secret 975310", "975310"] {
        let dir = tempfile::tempdir().context("creating temp dir")?;
        let (program, _) = fake_pinentry(dir.path(), "OK", &format!("echo '{reply}'"))?;
        let error = match get_pin(program, None).await {
            Ok(_) => bail!("malformed reply accepted"),
            Err(error) => format!("{error:#}"),
        };
        ensure!(!error.contains("975310"), "secret in error");
    }
    Ok(())
}

#[test]
fn escaping_covers_percent_and_line_breaks() {
    assert_eq!(escape("50% off\r\nnext"), "50%25 off%0D%0Anext");
    assert_eq!(escape("plain"), "plain");
}

#[test]
fn decoding_errors_never_contain_the_data() -> Result<()> {
    let mut answer = SecretBuffer::with_capacity(16)?;
    let error = match decode_data(b"D 9753%ZZ", &mut answer) {
        Ok(()) => bail!("bad escape accepted"),
        Err(error) => format!("{error:#}"),
    };
    ensure!(!error.contains("9753"), "data in error: {error}");
    Ok(())
}

#[test]
fn prompts_mention_errors_and_low_retries_only() {
    let calm = PinRequest {
        key: "work key",
        retries: Some(8),
        error: None,
        then_touch: true,
        purpose: None,
    };
    assert_eq!(
        calm.askpass_text(),
        "Enter PIN for work key, then touch the key"
    );
    assert!(!calm.pinentry_description().contains("attempts"));

    let worried = PinRequest {
        key: "work key",
        retries: Some(2),
        error: Some("The previous PIN was wrong"),
        then_touch: true,
        purpose: None,
    };
    assert_eq!(
        worried.askpass_text(),
        "The previous PIN was wrong. Enter PIN for work key, then touch the key (2 PIN attempts left before the key locks)"
    );
    assert!(
        worried
            .pinentry_description()
            .contains("2 PIN attempts left")
    );
}

#[test]
fn loading_prompts_dont_ask_for_a_touch() {
    let loading = PinRequest {
        key: "resident SSH credentials on /dev/hidraw3",
        retries: Some(8),
        error: None,
        then_touch: false,
        purpose: None,
    };
    assert_eq!(
        loading.askpass_text(),
        "Enter PIN for resident SSH credentials on /dev/hidraw3"
    );
    assert!(!loading.pinentry_description().contains("touch"));
}

#[tokio::test]
async fn an_abandoned_prompt_times_out_and_is_killed() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let marker = dir.path().join("still-running");
    let (program, _) = fake_pinentry(
        dir.path(),
        "OK",
        &format!(
            "sleep 2; touch '{}'; echo 'D 246810'; echo OK",
            marker.display()
        ),
    )?;
    let request = PinRequest {
        key: "work key",
        retries: Some(8),
        error: None,
        then_touch: true,
        purpose: None,
    };
    let started = std::time::Instant::now();
    let error = match PinPrompt::Pinentry(Pinentry::new(program))
        .ask_within(&request, std::time::Duration::from_millis(300))
        .await
    {
        Ok(_) => bail!("a PIN arrived after the timeout"),
        Err(error) => format!("{error:#}"),
    };
    ensure!(error.contains("no PIN was entered"), "{error}");
    ensure!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "waited for the prompt instead of timing out"
    );
    // The prompt was killed, so it never got to answer.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    ensure!(!marker.exists(), "the timed-out prompt kept running");
    Ok(())
}

#[tokio::test]
async fn a_confirmation_is_asked_with_confirm() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let (program, log) = confirming_pinentry(dir.path(), "OK")?;
    let request = ConfirmRequest {
        key: "work key",
        purpose: "start a batch",
    };
    PinPrompt::Pinentry(Pinentry::new(program))
        .confirm(&request)
        .await?;
    let commands = fs::read_to_string(&log).context("reading command log")?;
    let expected = [
        "SETTITLE skagent",
        "SETDESC Use the security key holding%0Awork key%0A%0ARequest: start a batch.%0A%0A\
         Then touch the key when it blinks.",
        "SETOK Allow",
        "SETCANCEL Cancel",
        "CONFIRM",
        "BYE",
    ];
    ensure!(
        commands.lines().collect::<Vec<_>>() == expected,
        "commands: {commands}"
    );
    Ok(())
}

#[tokio::test]
async fn a_confirmation_said_no_to_is_declined() -> Result<()> {
    for answer in [
        "ERR 83886194 Not confirmed <Pinentry>",
        "ERR 83886179 Operation cancelled <Pinentry>",
    ] {
        let dir = tempfile::tempdir().context("creating temp dir")?;
        let (program, _) = confirming_pinentry(dir.path(), answer)?;
        let Err(error) = Pinentry::new(program).confirm("skagent", "text").await else {
            bail!("{answer}: confirmed");
        };
        ensure!(declined(&error), "{answer}: {error:#}");
    }
    // Data where a yes or a no belongs is a broken pinentry, not a no.
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let (program, _) = confirming_pinentry(dir.path(), "D 123456")?;
    let Err(error) = Pinentry::new(program).confirm("skagent", "text").await else {
        bail!("data confirmed");
    };
    ensure!(!declined(&error), "{error:#}");
    Ok(())
}
