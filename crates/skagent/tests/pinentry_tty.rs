//! The Assuan client against a real pinentry: pinentry-tty on a
//! pseudo-terminal, as a person sees and answers it. The fakes in
//! `pinentry.rs` say what is sent; this says what a dialog makes of it.
//! pinentry-tty's path comes from `SKAGENT_TEST_PINENTRY_TTY`, which the
//! devshell and the Nix builds set.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use rustix::fs::{Mode, OFlags};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use skagent::pinentry::{Dialog, Pinentry};
use skagent::prompt::declined;

/// How long a dialog may take to show.
const SHOWN_WITHIN: Duration = Duration::from_secs(10);

/// pinentry-tty, as the environment names it.
fn program() -> Result<PathBuf> {
    std::env::var_os("SKAGENT_TEST_PINENTRY_TTY")
        .map(PathBuf::from)
        .context(
            "SKAGENT_TEST_PINENTRY_TTY doesn't name pinentry-tty; the devshell and the Nix \
             builds set it",
        )
}

/// A pseudo-terminal, and what was written to it so far.
struct Terminal {
    controller: File,
    path: PathBuf,
    /// Held open, so that reading the controller waits for pinentry
    /// instead of ending before it opened the terminal.
    _held: OwnedFd,
    screen: Arc<Mutex<Vec<u8>>>,
}

impl Terminal {
    fn open() -> Result<Self> {
        let controller = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
            .context("opening a pseudo-terminal")?;
        grantpt(&controller).context("granting the pseudo-terminal")?;
        unlockpt(&controller).context("unlocking the pseudo-terminal")?;
        let path = PathBuf::from(
            ptsname(&controller, Vec::new())
                .context("naming the pseudo-terminal")?
                .into_string()
                .map_err(|_not_utf8| anyhow!("a terminal path that isn't UTF-8"))?,
        );
        let terminal = rustix::fs::open(
            &path,
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening {}", path.display()))?;
        let controller = File::from(controller);
        let mut reader = controller.try_clone().context("cloning the controller")?;
        let screen = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&screen);
        // Ends when the terminal is closed on both sides: pinentry's, and
        // `_held` with the test.
        std::thread::spawn(move || {
            let mut buffer = [0_u8; 512];
            while let Ok(read @ 1..) = reader.read(&mut buffer) {
                if let Some(bytes) = buffer.get(..read) {
                    seen.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .extend_from_slice(bytes);
                }
            }
        });
        Ok(Self {
            controller,
            path,
            _held: terminal,
            screen,
        })
    }

    /// What the terminal shows, without its escape sequences.
    fn shown(&self) -> String {
        let bytes = self
            .screen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        without_escapes(&String::from_utf8_lossy(&bytes))
    }

    /// Types `keys` once the terminal shows `text`, in a thread of its own:
    /// the dialog is answered while the agent waits for it. The thread
    /// returns what was shown.
    fn answer(&self, text: &'static str, keys: &'static [u8]) -> Result<Answering> {
        let mut controller = self
            .controller
            .try_clone()
            .context("cloning the controller")?;
        let screen = Arc::clone(&self.screen);
        Ok(std::thread::spawn(move || {
            let terminal = Shown(screen);
            let started = Instant::now();
            while !terminal.text().contains(text) {
                ensure!(
                    started.elapsed() < SHOWN_WITHIN,
                    "the dialog never showed {text:?}: {:?}",
                    terminal.text()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            controller.write_all(keys).context("typing")?;
            Ok(terminal.text())
        }))
    }
}

type Answering = std::thread::JoinHandle<Result<String>>;

/// The screen of a [`Terminal`], from another thread.
struct Shown(Arc<Mutex<Vec<u8>>>);

impl Shown {
    fn text(&self) -> String {
        let bytes = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        without_escapes(&String::from_utf8_lossy(&bytes))
    }
}

/// `text` without terminal escape sequences: pinentry-tty underlines each
/// button's key.
fn without_escapes(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        if character == '\u{1b}' {
            // ESC [ parameters, up to a letter.
            for skipped in characters.by_ref() {
                if skipped.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            plain.push(character);
        }
    }
    plain
}

/// pinentry-tty on `terminal`, behind a script that names it.
fn pinentry_on(dir: &Path, terminal: &Terminal) -> Result<Pinentry> {
    let wrapper = support::executable_script(
        dir,
        "pinentry",
        &format!(
            "exec '{}' --ttyname '{}'",
            program()?.display(),
            terminal.path.display()
        ),
    )?;
    Ok(Pinentry::new(wrapper))
}

fn joined(answering: Answering) -> Result<String> {
    answering
        .join()
        .map_err(|_panicked| anyhow!("the answering thread panicked"))?
}

/// A confirmation offers both ways out, and takes either: the dialog has
/// to have a way to say no.
#[tokio::test]
async fn a_confirmation_offers_allow_and_cancel_and_takes_either() -> Result<()> {
    for (name, key, allowed) in [("a", b"a", true), ("c", b"c", false)] {
        let dir = tempfile::tempdir().context("creating a temporary directory")?;
        let terminal = Terminal::open()?;
        let pinentry = pinentry_on(dir.path(), &terminal)?;
        let answering = terminal.answer("[ac]?", key)?;
        let confirmed = tokio::time::timeout(
            SHOWN_WITHIN,
            pinentry.confirm(
                "skagent",
                "Use the key, and then sign logins without a touch?",
            ),
        )
        .await
        .context("the confirmation didn't end")?;
        let shown = joined(answering)?;
        ensure!(
            shown.contains("sign logins without a touch?")
                && shown.contains("Allow")
                && shown.contains("Cancel"),
            "{shown:?}"
        );
        match confirmed {
            Ok(()) if allowed => {}
            Err(error) if !allowed && declined(&error) => {}
            other => bail!("{name} answered {other:?}"),
        }
    }
    Ok(())
}

/// The PIN typed on the terminal comes back, and the terminal never shows
/// it.
#[tokio::test]
async fn a_pin_typed_into_pinentry_comes_back_unseen() -> Result<()> {
    let dir = tempfile::tempdir().context("creating a temporary directory")?;
    let terminal = Terminal::open()?;
    let pinentry = pinentry_on(dir.path(), &terminal)?;
    let answering = terminal.answer("PIN:", b"246810\r")?;
    let pin = tokio::time::timeout(
        SHOWN_WITHIN,
        pinentry.get_pin(&Dialog {
            title: "skagent",
            description: "Enter the PIN of the security key holding\nwork key",
            prompt: "PIN:",
            error: None,
        }),
    )
    .await
    .context("the PIN dialog didn't end")??;
    joined(answering)?;
    ensure!(pin.expose() == b"246810", "another PIN came back");
    // Let the terminal settle, then look: no echo.
    std::thread::sleep(Duration::from_millis(200));
    ensure!(
        !terminal.shown().contains("246810"),
        "{:?}",
        terminal.shown()
    );
    Ok(())
}
