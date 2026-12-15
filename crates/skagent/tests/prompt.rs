//! Reading PINs from askpass programs, and confirmations.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use skagent::prompt::{Askpass, ConfirmRequest, PinPrompt, confirmed, declined, pin_from_answer};
use skagent_secret::SecretBuffer;

fn answer(bytes: &[u8]) -> Result<SecretBuffer> {
    SecretBuffer::from_slice(bytes)
}

fn script(dir: &Path, name: &str, body: &str) -> Result<PathBuf> {
    support::executable_script(dir, name, body)
}

#[test]
fn trailing_newlines_are_stripped_once() -> Result<()> {
    ensure!(pin_from_answer(&answer(b"123456\n")?)?.expose() == b"123456");
    ensure!(pin_from_answer(&answer(b"123456\r\n")?)?.expose() == b"123456");
    ensure!(pin_from_answer(&answer(b"123456")?)?.expose() == b"123456");
    ensure!(
        pin_from_answer(&answer(b"12 34 \n")?)?.expose() == b"12 34 ",
        "inner spaces kept"
    );
    Ok(())
}

#[test]
fn pins_must_have_4_to_63_bytes() -> Result<()> {
    ensure!(
        pin_from_answer(&answer(b"123\n")?).is_err(),
        "3 bytes accepted"
    );
    ensure!(pin_from_answer(&answer(b"1234")?).is_ok());
    ensure!(pin_from_answer(&answer(&[b'7'; 63])?).is_ok());
    ensure!(
        pin_from_answer(&answer(&[b'7'; 64])?).is_err(),
        "64 bytes accepted"
    );
    Ok(())
}

#[test]
fn length_errors_never_contain_the_pin() -> Result<()> {
    let error = match pin_from_answer(&answer(b"987\n")?) {
        Ok(_) => anyhow::bail!("short PIN accepted"),
        Err(error) => format!("{error:#}"),
    };
    ensure!(!error.contains("987"), "PIN in error message: {error}");
    Ok(())
}

#[tokio::test]
async fn the_askpass_answer_becomes_the_pin() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let prompt_file = dir.path().join("prompt");
    let program = script(
        dir.path(),
        "askpass",
        &format!(
            "printf '%s' \"$1\" > '{}'\nprintf '246810\\n'",
            prompt_file.display()
        ),
    )?;

    let pin = Askpass::new(program)
        .ask_pin("Enter PIN for work key")
        .await?;
    ensure!(pin.expose() == b"246810");
    ensure!(
        fs::read_to_string(&prompt_file).context("reading prompt")? == "Enter PIN for work key"
    );
    Ok(())
}

#[tokio::test]
async fn cancelled_and_broken_prompts_fail() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let cancelled = script(dir.path(), "cancelled", "printf '246810\\n'; exit 1")?;
    let flooding = script(dir.path(), "flooding", "head -c 200 /dev/zero | tr '\\0' 7")?;
    let missing = dir.path().join("missing");

    for program in [cancelled, flooding, missing] {
        let result = Askpass::new(program.clone()).ask_pin("prompt").await;
        ensure!(result.is_err(), "{} gave a PIN", program.display());
    }
    Ok(())
}

#[test]
fn a_confirmation_is_an_empty_answer_or_yes_as_openssh_takes_it() -> Result<()> {
    for yes in [
        &b""[..],
        b"\n",
        b"yes",
        b"YES\n",
        b"Yes\r\n",
        b"\nanything after",
    ] {
        ensure!(confirmed(yes), "{yes:?} isn't yes");
    }
    for no in [&b"no"[..], b"y", b"yes please", b" yes", b"246810\n", b"ok"] {
        ensure!(!confirmed(no), "{no:?} is yes");
    }
    Ok(())
}

#[tokio::test]
async fn askpass_confirms_with_the_hint() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let asked = dir.path().join("asked");
    let program = script(
        dir.path(),
        "askpass",
        &format!(
            "printf '%s|%s' \"$SSH_ASKPASS_PROMPT\" \"$1\" > '{}'",
            asked.display()
        ),
    )?;
    let request = ConfirmRequest {
        key: "age identity (age1pq1…)",
        purpose: "decrypt the files \"make\" asks for, without another touch (a batch)",
    };
    PinPrompt::Askpass(Askpass::new(program))
        .confirm(&request)
        .await?;
    let asked = fs::read_to_string(&asked).context("reading what was asked")?;
    ensure!(
        asked
            == "confirm|Use age identity (age1pq1…) to decrypt the files \"make\" asks for, \
                without another touch (a batch)? Then touch the key",
        "{asked}"
    );
    Ok(())
}

#[tokio::test]
async fn anything_but_yes_from_askpass_declines() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let yes = script(dir.path(), "yes", "echo yes")?;
    Askpass::new(yes).confirm("prompt").await?;

    // A helper that ignores the hint shows the text as a passphrase prompt:
    // what the user types there is no yes, a PIN least of all.
    let ignores_the_hint = script(dir.path(), "ignores", "printf '246810\\n'")?;
    let said_no = script(dir.path(), "no", "echo no")?;
    let cancelled = script(dir.path(), "cancelled", "exit 1")?;
    let cancelled_yes = script(dir.path(), "cancelled-yes", "echo yes; exit 1")?;
    let flooding = script(dir.path(), "flooding", "head -c 200 /dev/zero | tr '\\0' 7")?;
    for program in [
        ignores_the_hint,
        said_no,
        cancelled,
        cancelled_yes,
        flooding,
    ] {
        let Err(error) = Askpass::new(program.clone()).confirm("prompt").await else {
            bail!("{} confirmed", program.display());
        };
        ensure!(declined(&error), "{}: {error:#}", program.display());
        ensure!(!format!("{error:#}").contains("246810"), "{error:#}");
    }

    // One that can't run declines nothing: it failed.
    let Err(error) = Askpass::new(dir.path().join("missing"))
        .confirm("prompt")
        .await
    else {
        bail!("a missing program confirmed");
    };
    ensure!(!declined(&error), "{error:#}");
    Ok(())
}

#[tokio::test]
async fn a_confirmation_nobody_answers_is_declined() -> Result<()> {
    let dir = tempfile::tempdir().context("creating temp dir")?;
    let program = script(dir.path(), "askpass", "sleep 10")?;
    let request = ConfirmRequest {
        key: "work key",
        purpose: "start a batch",
    };
    let Err(error) = PinPrompt::Askpass(Askpass::new(program))
        .confirm_within(&request, Duration::from_millis(200))
        .await
    else {
        bail!("confirmed without an answer");
    };
    ensure!(declined(&error), "{error:#}");
    Ok(())
}
