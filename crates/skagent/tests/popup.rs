//! The popup session: starting, asking, cancelling, queueing, closing.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use skagent::popup::{Popup, cancelled_in_popup, not_shown};
use skagent::sound::{Player, Sounds};
use skagent_popup::style::{Renderer, Style};
use skagent_popup::{Failure, Key, Message, Queued, Request, State, decode_message};

const SOON: Duration = Duration::from_secs(5);

/// A fake popup in `dir` that logs every line it gets to `dir/log`, and its
/// arguments to `dir/args`. It says
/// READY unless `dir/exit` exists (then it exits right away), says of every
/// state that it is shown (not with `dir/blind`, and with `dir/slow` only
/// after 400 ms), answers PIN states with `1234%` (sent escaped) and
/// timeouts with RETRY or, if `dir/cancel` exists, cancels them and touch
/// states: `LEAVE`, or with `dir/stay` (requests in line) `CANCEL`;
/// declining pairing is always `CANCEL`. With `dir/leave` it exits after
/// its first state, like a popup the user closed; with `dir/close-failed`
/// the user closes a failure.
fn fake_popup(dir: &Path) -> Result<PathBuf> {
    let dir = dir.display();
    let version = skagent_popup::VERSION;
    support::executable_script(
        Path::new(&dir.to_string()),
        "popup",
        &format!(
            r#"echo "$*" > {dir}/args
echo $$ > {dir}/pid
echo start >> {dir}/log
[ -e {dir}/exit ] && exit 1
if [ -e {dir}/old-version ]; then echo "READY 1"; else echo "READY {version}"; fi
cancel() {{ if [ -e {dir}/stay ]; then echo "CANCEL $1"; else echo "LEAVE $1"; fi; }}
while IFS= read -r line; do
  printf '%s\n' "$line" >> {dir}/log
  seq=$(printf '%s\n' "$line" | sed -n 's/.*"seq":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"type":"show"'*)
      if [ -e {dir}/slow ]; then sleep 0.4; fi
      if [ -e {dir}/no-room ]; then echo "NOROOM $seq"
      elif [ ! -e {dir}/blind ]; then echo "SHOWN $seq"; fi
      if [ -e {dir}/leave ]; then break; fi ;;
  esac
  case "$line" in
    *'"name":"pin"'*)
      if [ -e {dir}/garbage ]; then echo "hunter2"
      elif [ -e {dir}/cancel ]; then cancel "$seq"
      else echo "PIN $seq 1234%25"; fi ;;
    *'"name":"touch"'*)
      if [ -e {dir}/cancel ]; then cancel "$seq"; fi ;;
    *'"name":"pair"'*)
      if [ -e {dir}/cancel ]; then echo "CANCEL $seq"; fi ;;
    *'"name":"timeout"'*)
      if [ -e {dir}/cancel ]; then cancel "$seq"; else echo "RETRY $seq"; fi ;;
    *'"name":"failed"'*)
      if [ -e {dir}/close-failed ]; then cancel "$seq"; fi ;;
  esac
done
echo exit >> {dir}/log"#
        ),
    )
}

fn pin_state() -> State {
    State::Pin {
        key: key(),
        request: Request::Sign {
            namespace: "git".to_owned(),
            by: None,
            from: None,
        },
        security_key: None,
        mistake: None,
        grant: None,
        warning: None,
    }
}

fn touch_state() -> State {
    State::Touch {
        key: key(),
        request: Request::Unknown { from: None },
        security_key: None,
        timeout_ms: 15_000,
        again: false,
        grant: None,
        warning: None,
    }
}

fn queued() -> Queued {
    Queued { key: Some(key()) }
}

fn key() -> Key {
    Key {
        emoji: Some("🦊".to_owned()),
        label: "github-work".to_owned(),
        fingerprint: "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ".to_owned(),
        kind: None,
    }
}

fn log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("log")).unwrap_or_default()
}

/// Waits until the fake popup's log satisfies `done`.
async fn log_until(dir: &Path, done: impl Fn(&str) -> bool) -> Result<String> {
    tokio::time::timeout(SOON, async {
        loop {
            let text = log(dir);
            if done(&text) {
                return text;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .with_context(|| format!("the popup log never got there: {}", log(dir)))
}

/// Waits until the fake popup last started in `dir` has exited: its log
/// says so a moment before.
async fn exited(dir: &Path) -> Result<()> {
    let pid = std::fs::read_to_string(dir.join("pid"))?;
    let stat = PathBuf::from(format!("/proc/{}/stat", pid.trim()));
    tokio::time::timeout(SOON, async {
        loop {
            // Gone, or a zombie nobody waited for yet.
            match std::fs::read_to_string(&stat) {
                Err(_) => return,
                Ok(text)
                    if text
                        .rsplit_once(')')
                        .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')) =>
                {
                    return;
                }
                Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await
    .context("the popup didn't exit")
}

fn popup(dir: &Path) -> Result<Arc<Popup>> {
    Ok(Arc::new(Popup::new(fake_popup(dir)?, Style::default())))
}

#[tokio::test]
async fn every_started_popup_first_learns_how_to_look() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = skagent::config::Config::parse(
        "[popup]\nscale = 1.5\n[popup.dark]\naccent = \"#88c0d0\"\n",
    )?;
    let popup = Arc::new(Popup::new(fake_popup(dir.path())?, config.style().clone()));
    for round in 1..=2 {
        let mut session = popup.session(SOON, queued()).await?;
        session.start().await?;
        drop(session);
        log_until(dir.path(), |text| text.matches("exit\n").count() == round).await?;
    }
    let text = log(dir.path());
    let lines: Vec<&str> = text.lines().collect();
    let firsts: Vec<&str> = lines
        .windows(2)
        .filter_map(|pair| match pair {
            ["start", first] => Some(*first),
            _ => None,
        })
        .collect();
    ensure!(firsts.len() == 2, "{text}");
    for first in firsts {
        let Message::Style { style } = decode_message(first)? else {
            bail!("the first line wasn't the style: {first}");
        };
        ensure!(style.scale_percent == 150 && style.dark.accent.to_string() == "#88c0d0");
    }
    Ok(())
}

/// What the popup draws with is decided before it draws anything: the
/// agent says it when it starts the popup.
#[tokio::test]
async fn the_popup_is_started_with_the_renderer_of_the_configuration() -> Result<()> {
    for (renderer, arguments) in [
        (Renderer::Auto, "--renderer auto\n"),
        (Renderer::Gpu, "--renderer gpu\n"),
        (Renderer::Cpu, "--renderer cpu\n"),
    ] {
        let dir = tempfile::tempdir()?;
        let style = Style {
            renderer,
            ..Style::default()
        };
        let popup = Arc::new(Popup::new(fake_popup(dir.path())?, style));
        let mut session = popup.session(SOON, queued()).await?;
        session.start().await?;
        let passed = std::fs::read_to_string(dir.path().join("args"))?;
        ensure!(passed == arguments, "{passed:?}");
    }
    Ok(())
}

#[tokio::test]
async fn the_pin_comes_back_from_the_popup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let popup = popup(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    let pin = session.ask_pin(pin_state()).await?;
    ensure!(
        pin.expose() == b"1234%",
        "the escaped PIN was decoded wrong"
    );
    drop(session);
    let text = log_until(dir.path(), |text| text.ends_with("exit\n")).await?;
    ensure!(
        text.contains(r#""name":"pin""#) && text.contains("github-work"),
        "{text}"
    );
    Ok(())
}

#[tokio::test]
async fn cancelling_in_the_popup_cancels_the_request() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("cancel"), "")?;
    let popup = popup(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    let error = session
        .ask_pin(pin_state())
        .await
        .err()
        .context("a cancelled prompt returned a PIN")?;
    ensure!(cancelled_in_popup(&error), "{error:#}");

    // While the key waits for a touch, the cancel ends the wait.
    session.show(touch_state())?;
    tokio::time::timeout(SOON, session.cancelled())
        .await
        .context("the cancel during the touch went unnoticed")?;
    Ok(())
}

#[tokio::test]
async fn a_timeout_is_retried_or_cancelled_in_the_popup() -> Result<()> {
    let timeout = || State::Timeout {
        key: Some(key()),
        security_key: None,
        request: None,
    };
    let dir = tempfile::tempdir()?;
    let popup = popup(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    session.ask_retry(timeout()).await?;

    std::fs::write(dir.path().join("cancel"), "")?;
    let error = session
        .ask_retry(timeout())
        .await
        .err()
        .context("a cancel was taken for a retry")?;
    ensure!(cancelled_in_popup(&error), "{error:#}");
    Ok(())
}

#[tokio::test]
async fn a_popup_that_fails_to_start_fails_the_request() -> Result<()> {
    for flag in ["exit", "old-version"] {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join(flag), "")?;
        let popup = popup(dir.path())?;
        let mut session = popup.session(SOON, queued()).await?;
        ensure!(session.start().await.is_err(), "started despite {flag}");
        ensure!(session.show(pin_state()).is_err(), "showed despite {flag}");
    }
    Ok(())
}

/// A popup that sends garbage is gone for the request, and the garbage,
/// which could be a PIN, doesn't show up in the error.
#[tokio::test]
async fn garbage_from_the_popup_ends_the_request() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("garbage"), "")?;
    let popup = popup(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    let error = session
        .ask_pin(pin_state())
        .await
        .err()
        .context("garbage was taken for a PIN")?;
    ensure!(!format!("{error:#}").contains("hunter2"), "{error:#}");
    ensure!(!cancelled_in_popup(&error));
    Ok(())
}

#[tokio::test]
async fn waiting_requests_reuse_the_popup_and_the_last_one_closes_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let popup = popup(dir.path())?;
    let mut first = popup.session(SOON, queued()).await?;
    first.start().await?;
    first.show(touch_state())?;

    let waiting = {
        let popup = Arc::clone(&popup);
        tokio::spawn(async move {
            let mut second = popup.session(SOON, queued()).await?;
            second.start().await?;
            second.show(touch_state())?;
            Ok::<_, anyhow::Error>(second)
        })
    };
    // The popup learns that a request waits, and with which key.
    log_until(dir.path(), |text| {
        text.lines().any(|line| {
            line.starts_with(r#"{"type":"queue","waiting":[{"key":{"#)
                && line.contains("github-work")
        })
    })
    .await?;
    drop(first);
    let second = waiting.await??;
    let text = log_until(dir.path(), |text| {
        text.matches(r#""name":"touch""#).count() == 2
    })
    .await?;
    ensure!(
        text.matches("start").count() == 1,
        "the popup was started twice: {text}"
    );
    ensure!(
        !text.contains("exit"),
        "the popup closed while a request waited: {text}"
    );

    drop(second);
    log_until(dir.path(), |text| text.ends_with("exit\n")).await?;
    Ok(())
}

/// A request that follows right after another goes on in its window,
/// instead of a second one opening while the first fades out.
#[tokio::test]
async fn a_request_right_after_another_goes_on_in_the_same_popup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let popup = popup(dir.path())?;
    let mut first = popup.session(SOON, queued()).await?;
    first.start().await?;
    first.show_visibly(touch_state()).await?;
    drop(first);
    let mut second = popup.session(SOON, queued()).await?;
    second.start().await?;
    second.show_visibly(pin_state()).await?;
    let text = log(dir.path());
    ensure!(
        text.matches("start").count() == 1 && !text.contains("exit"),
        "{text}"
    );
    drop(second);
    log_until(dir.path(), |text| text.ends_with("exit\n")).await?;
    Ok(())
}

/// The last request's popup stays a moment for one that may follow, and
/// is closed after it.
#[tokio::test]
async fn the_popup_closes_a_moment_after_its_last_request() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let popup = popup(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    session.show_visibly(touch_state()).await?;
    let ended = std::time::Instant::now();
    drop(session);
    log_until(dir.path(), |text| text.ends_with("exit\n")).await?;
    let kept = ended.elapsed();
    ensure!(
        kept >= skagent::popup::KEEP_OPEN.saturating_sub(Duration::from_millis(50)),
        "closed after {} ms",
        kept.as_millis()
    );
    Ok(())
}

/// A popup whose window couldn't grow for the card says so: the request
/// ends at once, saying why, instead of waiting until the popup is taken
/// for broken; the popup isn't, and stays for the next request.
#[tokio::test]
async fn no_room_for_the_card_ends_the_request_at_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("no-room"), "")?;
    let popup = popup(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    let started = std::time::Instant::now();
    let Err(error) = session.show_visibly(touch_state()).await else {
        bail!("shown without room for its card");
    };
    ensure!(
        error
            .chain()
            .any(<dyn std::error::Error>::is::<skagent::popup::NoRoom>),
        "{error:#}"
    );
    ensure!(started.elapsed() < Duration::from_secs(2), "waited");
    ensure!(!not_shown(&error), "taken for broken");
    // The failure that says so goes to the same popup.
    session.show(failure_to_act_on())?;
    let text = log(dir.path());
    ensure!(text.matches("start").count() == 1, "{text}");
    Ok(())
}

/// A failure the user has to act on, which stays until closed.
fn failure_to_act_on() -> State {
    State::Failed {
        key: Some(key()),
        security_key: None,
        reason: Failure::NoCredential,
        request: Some(Request::CreateSshKey { command: None }),
        named: None,
        used_up: None,
    }
}

/// A failure to act on stays after its request ended (design v7.2): the
/// popup isn't closed after a moment, and the next request takes it.
#[tokio::test]
async fn a_failure_to_act_on_keeps_the_popup_for_the_next_request() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let popup = popup(dir.path())?;
    let mut first = popup.session(SOON, queued()).await?;
    first.start().await?;
    first.show(failure_to_act_on())?;
    drop(first);
    tokio::time::sleep(skagent::popup::KEEP_OPEN.saturating_mul(3)).await;
    let text = log(dir.path());
    ensure!(!text.ends_with("exit\n"), "closed: {text}");
    // The next request has it, and the failure until it shows its own.
    let mut second = popup.session(SOON, queued()).await?;
    second.start().await?;
    second.show_visibly(pin_state()).await?;
    let text = log(dir.path());
    ensure!(text.matches("start").count() == 1, "{text}");
    // Ended ordinarily: closed a moment later, as always.
    drop(second);
    log_until(dir.path(), |text| text.ends_with("exit\n")).await?;
    Ok(())
}

/// A failure to act on goes once the user closes it.
#[tokio::test]
async fn a_failure_to_act_on_goes_once_it_is_closed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("close-failed"), "")?;
    let popup = popup(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    session.show(failure_to_act_on())?;
    drop(session);
    log_until(dir.path(), |text| text.ends_with("exit\n")).await?;
    Ok(())
}

/// A popup that went away while it was kept open (the user closed it) isn't
/// handed to the next request: that one starts a new popup.
#[tokio::test]
async fn a_kept_popup_that_left_is_started_again() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("leave"), "")?;
    let popup = popup(dir.path())?;
    let mut first = popup.session(SOON, queued()).await?;
    first.start().await?;
    first.show_visibly(touch_state()).await?;
    drop(first);
    log_until(dir.path(), |text| text.ends_with("exit\n")).await?;
    exited(dir.path()).await?;
    std::fs::remove_file(dir.path().join("leave"))?;
    let mut second = popup.session(SOON, queued()).await?;
    second.start().await?;
    second.show_visibly(pin_state()).await?;
    let text = log(dir.path());
    ensure!(text.matches("start").count() == 2, "{text}");
    Ok(())
}

/// A popup leaves by itself once the user cancelled a request in it, and
/// may still run a moment later: it isn't handed to the next request, which
/// starts a new one. Declining pairing isn't such a cancel: the request goes
/// on in the popup.
#[tokio::test]
async fn a_popup_the_user_cancelled_in_is_never_handed_on() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("cancel"), "")?;
    let popup = popup(dir.path())?;
    let mut first = popup.session(SOON, queued()).await?;
    first.start().await?;
    let cancelled = first.ask_pin(pin_state()).await;
    ensure!(cancelled.is_err(), "the PIN wasn't cancelled");
    drop(first);
    // The fake goes on running, as a popup does between its LEAVE and its
    // exit.
    let mut second = popup.session(SOON, queued()).await?;
    second.start().await?;
    second.show_visibly(touch_state()).await?;
    let text = log(dir.path());
    ensure!(text.matches("start").count() == 2, "{text}");

    // Pairing declined: the same popup goes on.
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("cancel"), "")?;
    let popup = self::popup(dir.path())?;
    let mut paired = popup.session(SOON, queued()).await?;
    paired.start().await?;
    paired
        .show_visibly(State::Pair {
            security_key: None,
            timeout_ms: 15_000,
        })
        .await?;
    paired.cancelled().await;
    drop(paired);
    let mut next = popup.session(SOON, queued()).await?;
    next.start().await?;
    next.show(touch_state())?;
    let text = log(dir.path());
    ensure!(text.matches("start").count() == 1, "{text}");
    Ok(())
}

/// A popup the user cancelled in while requests waited in line stays for
/// them (it says `CANCEL`, not `LEAVE`): the next request takes it.
#[tokio::test]
async fn a_popup_cancelled_in_with_requests_in_line_is_handed_on() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("cancel"), "")?;
    std::fs::write(dir.path().join("stay"), "")?;
    let popup = popup(dir.path())?;
    let mut first = popup.session(SOON, queued()).await?;
    first.start().await?;
    let cancelled = first.ask_pin(pin_state()).await;
    ensure!(cancelled.is_err(), "the PIN wasn't cancelled");
    drop(first);
    let mut second = popup.session(SOON, queued()).await?;
    second.start().await?;
    second.show_visibly(touch_state()).await?;
    let text = log(dir.path());
    ensure!(text.matches("start").count() == 1, "{text}");
    Ok(())
}

#[tokio::test]
async fn a_busy_popup_makes_others_give_up_in_time() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let popup = popup(dir.path())?;
    let _first = popup.session(SOON, queued()).await?;
    ensure!(
        popup
            .session(Duration::from_millis(100), queued())
            .await
            .is_err(),
        "waited past the timeout"
    );
    Ok(())
}

/// What the user has to see before something happens isn't taken for
/// shown because it was sent.
#[tokio::test]
async fn what_has_to_be_seen_waits_until_the_popup_says_it_shows_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("slow"), "")?;
    let popup = popup(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    let sent = std::time::Instant::now();
    session.show_visibly(touch_state()).await?;
    ensure!(
        sent.elapsed() >= Duration::from_millis(300),
        "went on {} ms after sending the state, before the popup showed it",
        sent.elapsed().as_millis()
    );
    // A result is only read: nothing waits for it.
    let sent = std::time::Instant::now();
    session.show(touch_state())?;
    ensure!(sent.elapsed() < Duration::from_millis(300));
    Ok(())
}

/// A popup that takes the states and shows nothing (its window can't open,
/// its drawing thread is gone): the request fails instead of asking for a
/// touch or a PIN nobody was told about, and the popup isn't used again.
#[tokio::test]
async fn a_popup_that_shows_nothing_fails_the_request_and_is_replaced() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("blind"), "")?;
    let popup = Arc::new(
        Popup::new(fake_popup(dir.path())?, Style::default())
            .showing_within(Duration::from_millis(300)),
    );
    let mut first = popup.session(SOON, queued()).await?;
    first.start().await?;
    let error = first
        .show_visibly(touch_state())
        .await
        .err()
        .context("a state nobody showed counted as shown")?;
    ensure!(not_shown(&error), "{error:#}");
    ensure!(!cancelled_in_popup(&error), "{error:#}");
    // The fake popup answers every PIN state: an answer to a prompt that
    // isn't on the screen is no answer.
    let error = first
        .ask_pin(pin_state())
        .await
        .err()
        .context("took a PIN for a prompt nobody showed")?;
    ensure!(not_shown(&error), "{error:#}");

    // A request that waits doesn't inherit the broken popup.
    let waiting = {
        let popup = Arc::clone(&popup);
        tokio::spawn(async move {
            let mut second = popup.session(SOON, queued()).await?;
            second.start().await?;
            second.show_visibly(touch_state()).await?;
            Ok::<_, anyhow::Error>(second)
        })
    };
    log_until(dir.path(), |text| {
        text.contains(r#"{"type":"queue","waiting":[{"#)
    })
    .await?;
    std::fs::remove_file(dir.path().join("blind"))?;
    drop(first);
    let second = waiting.await??;
    let text = log(dir.path());
    ensure!(
        text.matches("start\n").count() == 2,
        "the popup that showed nothing was used again: {text}"
    );
    // The first one was killed, not asked to leave.
    ensure!(!text.contains("exit\n"), "{text}");
    drop(second);
    log_until(dir.path(), |text| text.ends_with("exit\n")).await?;
    Ok(())
}

/// Cancelling doesn't have to wait for a popup that is slow to show.
#[tokio::test]
async fn a_cancel_ends_the_wait_for_a_state_to_be_shown() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("blind"), "")?;
    std::fs::write(dir.path().join("cancel"), "")?;
    let popup = popup(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    let error = tokio::time::timeout(SOON, session.show_visibly(touch_state()))
        .await
        .context("the cancel went unnoticed until the popup was given up")?
        .err()
        .context("a cancelled state counted as shown")?;
    ensure!(cancelled_in_popup(&error), "{error:#}");
    Ok(())
}

#[test]
fn a_state_gets_longer_to_be_shown_than_the_one_before_may_stay() {
    // A failure of the request before stays for `LONGEST_LINGER`, and the
    // next request's first state only follows it.
    assert!(
        skagent::popup::SHOW_TIMEOUT
            >= skagent_popup::LONGEST_LINGER.saturating_add(Duration::from_secs(3))
    );
}

#[test]
fn a_closed_popup_gets_longer_to_leave_than_it_may_keep_final_states_up() {
    // A failure stays for `LONGEST_LINGER`, and one held back behind it
    // still comes after it, for as long. A popup killed at that very
    // moment would be cut off mid-sentence, and logged as stuck.
    assert!(
        skagent::popup::CLOSE_TIMEOUT
            >= skagent_popup::LONGEST_LINGER
                .saturating_mul(2)
                .saturating_add(Duration::from_secs(2))
    );
}

/// A popup whose sounds a script plays that logs their files' names to
/// `dir/played`, and fails with `dir/mute`.
fn popup_with_sounds(dir: &Path) -> Result<Arc<Popup>> {
    let player = support::executable_script(
        dir,
        "player",
        &format!(
            "echo \"${{1##*/}}\" >> {dir}/played\n[ ! -e {dir}/mute ]",
            dir = dir.display()
        ),
    )?;
    let config = skagent::config::Config::parse(&format!(
        "[popup.sounds]\nplayer = [{:?}]\npin = \"/s/pin\"\ntouch = \"/s/touch\"\n\
         failed = \"/s/failed\"\n",
        player.display().to_string()
    ))?;
    ensure!(*config.sounds().player() == Player::new(player, Vec::new()));
    Ok(Arc::new(
        Popup::new(fake_popup(dir)?, Style::default()).with_sounds(config.sounds().clone()),
    ))
}

fn played(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("played")).unwrap_or_default()
}

/// Waits until the sounds played are `expected`, one on each line.
async fn played_until(dir: &Path, expected: &str) -> Result<()> {
    tokio::time::timeout(SOON, async {
        while played(dir) != expected {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .with_context(|| format!("played {:?} instead of {expected:?}", played(dir)))
}

fn finding_state() -> State {
    State::Finding {
        key: key(),
        request: Request::Unknown { from: None },
        security_key: None,
    }
}

/// Whoever heard the first and typed the PIN is there for the touch.
#[tokio::test]
async fn a_request_is_heard_once_and_once_more_when_it_fails() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let popup = popup_with_sounds(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    session.show_visibly(finding_state()).await?;
    session.ask_pin(pin_state()).await?;
    played_until(dir.path(), "pin\n").await?;
    session.show_visibly(touch_state()).await?;
    // Long enough to be heard, before another state replaces it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    ensure!(played(dir.path()) == "pin\n", "{:?}", played(dir.path()));
    session.show_visibly(failure_to_act_on()).await?;
    played_until(dir.path(), "pin\nfailed\n").await?;
    drop(session);

    // The next request, in the same popup, is heard again.
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    session.show_visibly(touch_state()).await?;
    played_until(dir.path(), "pin\nfailed\ntouch\n").await?;
    ensure!(log(dir.path()).matches("start\n").count() == 1);
    Ok(())
}

/// Behind a lock screen, say: a sound would call for a prompt that isn't
/// there.
#[tokio::test]
async fn a_state_nobody_saw_isnt_heard() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("blind"), "")?;
    let popup = popup_with_sounds(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    session.show(touch_state())?;
    log_until(dir.path(), |text| text.contains(r#""name":"touch""#)).await?;
    // Longer than the others take to be heard.
    tokio::time::sleep(Duration::from_millis(300)).await;
    ensure!(played(dir.path()).is_empty(), "{:?}", played(dir.path()));
    std::fs::remove_file(dir.path().join("blind"))?;
    session.show_visibly(failure_to_act_on()).await?;
    // The touch, which the failure replaced, isn't made up for.
    played_until(dir.path(), "failed\n").await
}

#[tokio::test]
async fn a_sound_that_cant_be_played_changes_nothing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("mute"), "")?;
    let popup = popup_with_sounds(dir.path())?;
    let mut session = popup.session(SOON, queued()).await?;
    session.start().await?;
    let pin = session.ask_pin(pin_state()).await?;
    ensure!(pin.expose() == b"1234%");
    played_until(dir.path(), "pin\n").await?;
    session.show_visibly(touch_state()).await?;
    Ok(())
}

#[test]
fn a_popup_without_sounds_has_no_player() {
    let silent = Popup::new("/popup".into(), Style::default());
    assert!(silent.player().is_none());
    assert!(silent.with_sounds(Sounds::default()).player().is_none());
}
