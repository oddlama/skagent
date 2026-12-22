//! skagent's own popup (`--popup`, e.g. `skagent-pinentry`): one window that
//! takes the user through a request (selection, PIN, touch, result), speaking
//! the protocol in `skagent-popup`.
//!
//! - **One request at a time.** A request takes a [`PopupSession`] first and
//!   holds it to the end. Others wait for it, and the popup shows which
//!   (`queue` messages).
//! - **Started on demand, reused.** The first session starts the popup. A
//!   session that ends while others wait leaves it running for the next
//!   request; the last one closes its stdin, and the popup exits.
//! - **Fail closed.** A popup that doesn't start, exits or sends garbage
//!   cancels the request it serves.
//! - **Nothing is asked for that isn't on the screen.** The popup says when
//!   a state is shown (`SHOWN`), and whatever needs the user to see it waits
//!   for that ([`PopupSession::show_visibly`]): a security key doesn't
//!   blink, and no answer is taken, for a prompt nobody can read. A popup
//!   that doesn't say so in time is broken: the request fails, and the
//!   popup is killed instead of being handed to the next one.
//! - **Heard once it is seen.** A state's sound, if one is configured, plays
//!   when the popup says it is shown (`sound`).
//!
//! Lines from the popup are read one byte at a time into locked memory, like
//! pinentry's: they can hold the PIN.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use skagent_popup::style::Style;
use skagent_popup::{
    Intent, LONGEST_LINGER, MAX_INTENT_LINE, Message, Queued, State, VERSION, encode_message,
    parse_intent,
};
use skagent_secret::SecretBuffer;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::{OwnedMutexGuard, mpsc, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::prompt::{PROMPT_TIMEOUT, checked_pin, prompt_command};
use crate::sound::{Cue, Due, Player, Sounds, play_due};

/// Longest wait for a starting popup to say it's ready: once it is
/// connected to the display server. Generous, for a busy machine.
pub const START_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a closed popup may take to exit before it is killed: as long
/// as it may keep two final states up (one on the screen, and one held
/// back behind it, which still comes after it), and some more to get out.
pub const CLOSE_TIMEOUT: Duration = LONGEST_LINGER
    .saturating_mul(2)
    .saturating_add(Duration::from_secs(3));

/// Longest wait for the popup to say that a state is on the screen. The
/// request before may have left a final state that still has its moment,
/// and the first state of a popup opens its window; some more for a busy
/// machine. Nothing is at stake while waiting: no key blinks yet.
pub const SHOW_TIMEOUT: Duration = LONGEST_LINGER.saturating_add(Duration::from_secs(5));

/// How long a popup that shows a failure to act on stays at most, after its
/// request ended, when nobody closes it.
pub const STAYS_AT_MOST: Duration = Duration::from_mins(10);

/// How long a popup stays after its last request ended, for a request that
/// follows at once to go on in the same window: the signature after
/// `skagent git-signing-key` chose its key, the next hop of `ssh -J`.
/// Without it, a second window would open while the first fades out.
pub const KEEP_OPEN: Duration = Duration::from_secs(1);

/// Intents buffered between the reader and the session.
const INTENT_QUEUE: usize = 16;

/// The request was cancelled in the popup (✕ or Esc).
#[derive(Debug, Clone, Copy)]
pub struct CancelledInPopup;

impl fmt::Display for CancelledInPopup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("cancelled in the popup")
    }
}

impl std::error::Error for CancelledInPopup {}

/// Whether `error` comes from the user cancelling in the popup.
#[must_use]
pub fn cancelled_in_popup(error: &anyhow::Error) -> bool {
    crate::errors::has::<CancelledInPopup>(error)
}

/// The popup didn't say in time that it shows what it was told to.
#[derive(Debug, Clone, Copy)]
pub struct NotShown {
    /// How long the agent waited.
    waited: Duration,
}

impl fmt::Display for NotShown {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the popup didn't show the request within {} s; nothing was asked of the security key",
            self.waited.as_secs()
        )
    }
}

impl std::error::Error for NotShown {}

/// The popup had no room to show a state whole: its window couldn't grow
/// for the card that says what agreeing also does. Nothing was asked.
#[derive(Debug, Clone, Copy)]
pub struct NoRoom;

impl fmt::Display for NoRoom {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "the popup's window couldn't grow to show what agreeing to the request also does; \
             nothing was asked of the security key",
        )
    }
}

impl std::error::Error for NoRoom {}

/// Whether `error` comes from a popup that didn't show a state in time.
#[must_use]
pub fn not_shown(error: &anyhow::Error) -> bool {
    error.chain().any(<dyn std::error::Error>::is::<NotShown>)
}

/// The popup program and the one session that uses it at a time.
#[derive(Debug)]
pub struct Popup {
    program: PathBuf,
    /// How it looks, sent first to every started popup.
    style: Style,
    /// What it sounds like.
    sounds: Sounds,
    /// The running popup, owned by the current session.
    current: Arc<tokio::sync::Mutex<Option<Running>>>,
    /// Requests waiting for a session, oldest first, with their numbers.
    waiting: watch::Sender<Vec<(u64, Queued)>>,
    /// The next state's sequence number.
    seq: AtomicU64,
    /// The next waiting request's number.
    arrivals: AtomicU64,
    /// How long a state may take to be on the screen.
    shows_within: Duration,
    /// How long the popup stays after its last request, see [`KEEP_OPEN`].
    keeps_open: Duration,
}

impl Popup {
    /// Shows prompts with `program`, looking like `style`, silently.
    #[must_use]
    pub fn new(program: PathBuf, style: Style) -> Self {
        Self {
            program,
            style,
            sounds: Sounds::default(),
            current: Arc::default(),
            waiting: watch::channel(Vec::new()).0,
            seq: AtomicU64::new(1),
            arrivals: AtomicU64::new(0),
            shows_within: SHOW_TIMEOUT,
            keeps_open: KEEP_OPEN,
        }
    }

    /// The same popup, sounding like `sounds`.
    #[must_use]
    pub fn with_sounds(mut self, sounds: Sounds) -> Self {
        self.sounds = sounds;
        self
    }

    /// The same popup, staying `keeps_open` after its last request instead
    /// of [`KEEP_OPEN`]; zero closes it at once.
    #[must_use]
    pub fn keeping_open(mut self, keeps_open: Duration) -> Self {
        self.keeps_open = keeps_open;
        self
    }

    /// The same popup, taken for broken once a state isn't on the screen
    /// within `patience` instead of [`SHOW_TIMEOUT`].
    #[must_use]
    pub fn showing_within(mut self, patience: Duration) -> Self {
        self.shows_within = patience;
        self
    }

    /// The popup program.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// What plays its sounds, if it has any.
    #[must_use]
    pub fn player(&self) -> Option<&Player> {
        (!self.sounds.silent()).then(|| self.sounds.player())
    }

    /// Waits until the popup is free for a new request, for at most
    /// `timeout`. Meanwhile the popup shows `queued` among the waiting
    /// requests.
    ///
    /// # Errors
    ///
    /// Returns an error if other requests keep it busy for longer.
    pub async fn session(
        self: &Arc<Self>,
        timeout: Duration,
        queued: Queued,
    ) -> Result<PopupSession> {
        let guard = {
            let number = self.arrivals.fetch_add(1, Ordering::SeqCst);
            let _waiting = Waiting::start(&self.waiting, number, queued);
            tokio::time::timeout(timeout, Arc::clone(&self.current).lock_owned())
                .await
                .map_err(|_elapsed| {
                    anyhow!(
                        "the popup is busy with other requests; gave up waiting after {} s",
                        timeout.as_secs()
                    )
                })?
        };
        Ok(PopupSession {
            first_seq: self.seq.load(Ordering::SeqCst),
            popup: Arc::clone(self),
            guard,
            started: Instant::now(),
            sounded: Arc::default(),
        })
    }

    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::SeqCst)
    }

    /// The requests waiting right now, oldest first.
    fn waiting(&self) -> Vec<Queued> {
        queued(&self.waiting.borrow())
    }
}

fn queued(waiting: &[(u64, Queued)]) -> Vec<Queued> {
    waiting.iter().map(|(_, queued)| queued.clone()).collect()
}

/// Lists a request as waiting until dropped.
struct Waiting<'a> {
    waiting: &'a watch::Sender<Vec<(u64, Queued)>>,
    number: u64,
}

impl<'a> Waiting<'a> {
    fn start(waiting: &'a watch::Sender<Vec<(u64, Queued)>>, number: u64, queued: Queued) -> Self {
        waiting.send_modify(|list| list.push((number, queued)));
        Self { waiting, number }
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let number = self.number;
        self.waiting
            .send_modify(|list| list.retain(|(waiting, _)| *waiting != number));
    }
}

/// One request's use of the popup. Dropping it hands the popup to the next
/// waiting request, or closes it.
#[derive(Debug)]
pub struct PopupSession {
    popup: Arc<Popup>,
    guard: OwnedMutexGuard<Option<Running>>,
    /// States of this request have this sequence number or a higher one;
    /// answers to earlier ones are stale.
    first_seq: u64,
    /// When the request started, for the times logged with its states.
    started: Instant,
    /// Whether the request had its sound.
    sounded: Arc<AtomicBool>,
}

impl PopupSession {
    /// Logs the times of this session's states from `started`, when its
    /// request started, instead of from when it got the popup.
    #[must_use]
    pub fn timed_from(mut self, started: Instant) -> Self {
        self.started = started;
        self
    }

    /// Starts the popup unless it is running already.
    ///
    /// # Errors
    ///
    /// Returns an error if the popup can't be started or doesn't say it's
    /// ready in time.
    pub async fn start(&mut self) -> Result<()> {
        // Kept open after the last request, and gone meanwhile: the user
        // closed it, or it ended by itself.
        if let Some(running) = self.guard.as_mut()
            && !running.alive()
            && let Some(gone) = self.guard.take()
        {
            gone.kill();
        }
        if self.guard.is_none() {
            let running = Running::start(&self.popup)
                .await
                .with_context(|| format!("starting the popup {}", self.popup.program.display()))?;
            *self.guard = Some(running);
        }
        Ok(())
    }

    /// Shows `state` and returns its sequence number. Doesn't wait for the
    /// popup: for what the user only reads, like a result.
    ///
    /// # Errors
    ///
    /// Returns an error if the popup isn't running or exited.
    pub fn show(&mut self, state: State) -> Result<u64> {
        self.shower()?.show(state)
    }

    /// Shows `state` and waits until the popup says it is on the screen:
    /// for what the user has to see before something happens, like a
    /// security key that starts to blink. Returns the state's sequence
    /// number.
    ///
    /// # Errors
    ///
    /// Returns [`NotShown`] if the popup doesn't say so in time (it is
    /// killed once this session ends), [`CancelledInPopup`] if the user
    /// cancelled or the popup exited meanwhile, or an error if the popup
    /// isn't running.
    pub async fn show_visibly(&mut self, state: State) -> Result<u64> {
        let shower = self.shower()?;
        let seq = shower.show(state)?;
        tokio::select! {
            biased;
            shown = shower.visible(seq) => shown.map(|()| seq),
            () = self.cancelled() => Err(anyhow::Error::new(CancelledInPopup)),
        }
    }

    /// A handle that shows states without borrowing the session, e.g. from a
    /// callback.
    ///
    /// # Errors
    ///
    /// Returns an error if the popup isn't running.
    pub fn shower(&self) -> Result<Shower> {
        let running = self.guard.as_ref().context("the popup isn't running")?;
        Ok(Shower {
            popup: Arc::clone(&self.popup),
            lines: running.lines.downgrade(),
            staying: Arc::clone(&running.staying),
            shown: running.shown.clone(),
            no_room: running.no_room.clone(),
            broken: Arc::clone(&running.broken),
            started: self.started,
            sounds: running.sounds.clone(),
            sounded: Arc::clone(&self.sounded),
        })
    }

    /// Shows `state`, which asks for a PIN, and waits for the answer, for
    /// at most [`PROMPT_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// Returns [`CancelledInPopup`] if the user cancelled, or an error if the
    /// popup exited, the answer isn't a valid FIDO PIN or nobody answered.
    pub async fn ask_pin(&mut self, state: State) -> Result<SecretBuffer> {
        let seq = self.show_visibly(state).await?;
        let first_seq = self.first_seq;
        let intents = &mut self
            .guard
            .as_mut()
            .context("the popup isn't running")?
            .intents;
        let answer = async {
            loop {
                match intents.recv().await {
                    Some(Intent::Pin { seq: answered, pin }) if answered == seq => {
                        return checked_pin(pin.expose());
                    }
                    Some(Intent::Cancel { seq: cancelled }) if cancelled >= first_seq => {
                        return Err(anyhow::Error::new(CancelledInPopup));
                    }
                    // Answers to replaced states; a stale PIN is dropped (zeroized).
                    Some(_) => {}
                    None => bail!("the popup exited"),
                }
            }
        };
        tokio::time::timeout(PROMPT_TIMEOUT, answer)
            .await
            .map_err(|_elapsed| {
                anyhow!("no PIN was entered within {} s", PROMPT_TIMEOUT.as_secs())
            })?
    }

    /// Shows `state`, which offers to try again, and waits for the answer,
    /// for at most [`PROMPT_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// Returns [`CancelledInPopup`] if the user cancelled, or an error if the
    /// popup exited or nobody answered.
    pub async fn ask_retry(&mut self, state: State) -> Result<()> {
        let seq = self.show_visibly(state).await?;
        let first_seq = self.first_seq;
        let intents = &mut self
            .guard
            .as_mut()
            .context("the popup isn't running")?
            .intents;
        let answer = async {
            loop {
                match intents.recv().await {
                    Some(Intent::Retry { seq: retried }) if retried == seq => return Ok(()),
                    Some(Intent::Cancel { seq: cancelled }) if cancelled >= first_seq => {
                        return Err(anyhow::Error::new(CancelledInPopup));
                    }
                    Some(_) => {}
                    None => bail!("the popup exited"),
                }
            }
        };
        tokio::time::timeout(PROMPT_TIMEOUT, answer)
            .await
            .map_err(|_elapsed| {
                anyhow!(
                    "nobody chose to try again within {} s",
                    PROMPT_TIMEOUT.as_secs()
                )
            })?
    }

    /// Completes when the user cancels this request in the popup, or the
    /// popup exits. Cancel-safe.
    pub async fn cancelled(&mut self) {
        let first_seq = self.first_seq;
        let Some(running) = self.guard.as_mut() else {
            return std::future::pending().await;
        };
        loop {
            match running.intents.recv().await {
                Some(Intent::Cancel { seq }) if seq >= first_seq => return,
                Some(_) => {}
                None => return,
            }
        }
    }
}

impl Drop for PopupSession {
    fn drop(&mut self) {
        let broken = self
            .guard
            .as_ref()
            .is_some_and(|running| running.broken.load(Ordering::SeqCst));
        if broken {
            // Not for the next request: that one starts a popup of its own.
            if let Some(running) = self.guard.take() {
                running.kill();
            }
            return;
        }
        if self.popup.waiting.borrow().is_empty() {
            let staying = self
                .guard
                .as_ref()
                .map_or(0, |running| running.staying.load(Ordering::SeqCst));
            if staying == 0 {
                self.close_soon();
            } else {
                self.hold(staying);
            }
        }
    }
}

impl PopupSession {
    /// Keeps the popup, which shows a failure the user has to act on (state
    /// `seq`), until they close it, a request takes the popup, or
    /// [`STAYS_AT_MOST`] passed.
    fn hold(&mut self, seq: u64) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            // Shutting down: closed now.
            if let Some(running) = self.guard.take() {
                running.close();
            }
            return;
        };
        let popup = Arc::clone(&self.popup);
        drop(runtime.spawn(async move {
            let mut current = Arc::clone(&popup.current).lock_owned().await;
            let mut waiting = popup.waiting.subscribe();
            let Some(running) = current.as_mut() else {
                return;
            };
            // A request that took it meanwhile showed something else; its
            // own end decides.
            if running.staying.load(Ordering::SeqCst) != seq {
                return;
            }
            let over = tokio::select! {
                () = closed_by_user(&mut running.intents, seq) => true,
                // Waiting requests take it, showing the failure until they
                // show their own.
                _ = waiting.wait_for(|list| !list.is_empty()) => false,
                () = tokio::time::sleep(STAYS_AT_MOST) => true,
            };
            if over && let Some(running) = current.take() {
                running.close();
            }
        }));
    }

    /// Closes the popup once it was kept open for [`Popup::keeping_open`]
    /// without a request taking it. One that starts waiting meanwhile gets
    /// it; one that comes later starts a new popup.
    fn close_soon(&mut self) {
        let runtime = match tokio::runtime::Handle::try_current() {
            Ok(runtime) if !self.popup.keeps_open.is_zero() => runtime,
            // Shutting down, or not to be kept: closed now.
            _ => {
                if let Some(running) = self.guard.take() {
                    running.close();
                }
                return;
            }
        };
        if self.guard.is_none() {
            return;
        }
        let arrived = self.popup.arrivals.load(Ordering::SeqCst);
        let popup = Arc::clone(&self.popup);
        drop(runtime.spawn(async move {
            tokio::time::sleep(popup.keeps_open).await;
            // A request that came meanwhile has the popup, or had it and
            // left it to be closed after its own end.
            let Ok(mut current) = Arc::clone(&popup.current).try_lock_owned() else {
                return;
            };
            if popup.arrivals.load(Ordering::SeqCst) != arrived
                || !popup.waiting.borrow().is_empty()
            {
                return;
            }
            if let Some(running) = current.take() {
                running.close();
            }
        }));
    }
}

/// Completes when the user closes state `seq` or one after it, or the
/// popup exits.
async fn closed_by_user(intents: &mut mpsc::Receiver<Intent>, seq: u64) {
    loop {
        match intents.recv().await {
            Some(Intent::Cancel { seq: closed }) if closed >= seq => return,
            Some(_) => {}
            None => return,
        }
    }
}

/// Shows states on a session's popup without borrowing the session.
#[derive(Debug, Clone)]
pub struct Shower {
    popup: Arc<Popup>,
    lines: mpsc::WeakUnboundedSender<Vec<u8>>,
    /// The state shown last, if it stays until the user closes it; 0 if
    /// not.
    staying: Arc<AtomicU64>,
    /// The highest state the popup said it shows.
    shown: watch::Receiver<u64>,
    /// The highest state the popup said it had no room for.
    no_room: watch::Receiver<u64>,
    /// Set when the popup didn't show a state in time.
    broken: Arc<AtomicBool>,
    /// When the request started, for the times logged with its states.
    started: Instant,
    /// Takes the sounds of its states, if the popup has any.
    sounds: Option<mpsc::UnboundedSender<Due>>,
    /// Whether the request had its sound.
    sounded: Arc<AtomicBool>,
}

impl Shower {
    /// Shows `state` and waits until the popup says it is on the screen,
    /// like [`PopupSession::show_visibly`], but without noticing a cancel.
    ///
    /// # Errors
    ///
    /// Returns [`NotShown`] if the popup doesn't say so in time, or an error
    /// if it exited.
    pub async fn show_visibly(&self, state: State) -> Result<u64> {
        let seq = self.show(state)?;
        self.visible(seq).await?;
        Ok(seq)
    }

    /// Waits until the popup says that state `seq`, or one sent after it,
    /// is on the screen.
    async fn visible(&self, seq: u64) -> Result<()> {
        let patience = self.popup.shows_within;
        let mut shown = self.shown.clone();
        let mut no_room = self.no_room.clone();
        // What the popup said first; a popup that said it shows the state
        // and left right after closes both, and that counts as shown.
        let seen = async {
            tokio::select! {
                biased;
                shown = shown.wait_for(|latest| *latest >= seq) => shown.map(|_| true),
                Ok(_) = no_room.wait_for(|latest| *latest >= seq) => Ok(false),
            }
        };
        let seen = match tokio::time::timeout(patience, seen).await {
            Ok(Ok(false)) => {
                tracing::warn!(
                    seq,
                    "the popup's window couldn't grow to show what agreeing also does; nothing \
                     is asked"
                );
                return Err(anyhow::Error::new(NoRoom));
            }
            Ok(Ok(true)) => Ok(Ok(())),
            Ok(Err(closed)) => Ok(Err(closed)),
            Err(elapsed) => Err(elapsed),
        };
        match seen {
            Ok(Ok(())) => {
                tracing::debug!(
                    seq,
                    elapsed_ms = crate::logging::millis(self.started.elapsed()),
                    "the popup shows the state"
                );
                Ok(())
            }
            Ok(Err(_closed)) => bail!("the popup exited before it showed the request"),
            Err(_elapsed) => {
                self.broken.store(true, Ordering::SeqCst);
                tracing::error!(
                    popup = %self.popup.program.display(),
                    seconds = patience.as_secs(),
                    "the popup didn't say that the request is on the screen (it can't draw, or \
                     the screen shows something else, like a lock); ending it"
                );
                Err(anyhow::Error::new(NotShown { waited: patience }))
            }
        }
    }

    /// Shows `state` and returns its sequence number. Doesn't wait for the
    /// popup.
    ///
    /// # Errors
    ///
    /// Returns an error if the popup exited.
    pub fn show(&self, state: State) -> Result<u64> {
        let seq = self.popup.next_seq();
        let stays = state.stays();
        let failed = match &state {
            State::Failed { reason, .. } => Some(*reason),
            _ => None,
        };
        let due = self.sounds.as_ref().zip(self.due(seq, &state));
        tracing::debug!(
            seq,
            state = state.name(),
            elapsed_ms = crate::logging::millis(self.started.elapsed()),
            "sending the popup a state"
        );
        let line = encode_message(&Message::Show {
            seq,
            waiting: self.popup.waiting(),
            state: Box::new(state),
        })?;
        self.lines
            .upgrade()
            .context("the popup exited")?
            .send(line)
            .map_err(|_closed| anyhow!("the popup exited"))?;
        self.staying
            .store(if stays { seq } else { 0 }, Ordering::SeqCst);
        if let Some((sounds, due)) = due {
            // Only closed once the popup is gone, and then nothing is shown.
            let _gone = sounds.send(due);
        }
        // What a failure says stays in the log, also once another request
        // took the popup.
        if let Some(reason) = failed {
            tracing::info!(seq, ?reason, stays, "the popup says why the request failed");
        }
        Ok(seq)
    }

    /// The sound to play once `state`, sent as `seq`, is on the screen.
    fn due(&self, seq: u64, state: &State) -> Option<Due> {
        let sound = self.popup.sounds.sound_of(state)?.to_path_buf();
        Some(Due {
            seq,
            sound,
            failed: Cue::of(state) == Some(Cue::Failed),
            sounded: Arc::clone(&self.sounded),
        })
    }
}

/// A running popup process.
#[derive(Debug)]
struct Running {
    child: Child,
    /// Lines for the popup's stdin. Dropping the last sender closes it.
    lines: mpsc::UnboundedSender<Vec<u8>>,
    /// What the popup sent, but for `SHOWN`. Closed when its stdout is.
    intents: mpsc::Receiver<Intent>,
    /// The highest state the popup said it shows. Closed when its stdout
    /// is.
    shown: watch::Receiver<u64>,
    /// The highest state the popup said it had no room for. Closed when
    /// its stdout is.
    no_room: watch::Receiver<u64>,
    /// The popup didn't show a state in time: it isn't used again.
    broken: Arc<AtomicBool>,
    /// The state shown last, if it stays until the user closes it; 0 if
    /// not.
    staying: Arc<AtomicU64>,
    /// How the popup leaves when the user cancels.
    leaving: Leaving,
    /// Forwards changes of the waiting count.
    queue: JoinHandle<()>,
    /// Plays the sounds of its states once they are shown. `None` if it has
    /// none.
    sounds: Option<mpsc::UnboundedSender<Due>>,
}

/// A popup leaves by itself when the user cancels or closes a request and
/// nothing waits in its line: it says `LEAVE` instead of `CANCEL`, and
/// goes at once. From then on it is never handed to another request, also
/// before it is gone. With requests in line it says `CANCEL` and stays for
/// the next one; only the popup knows which line it saw.
#[derive(Debug, Clone, Default)]
struct Leaving {
    /// The popup said `LEAVE`.
    left: Arc<AtomicBool>,
}

impl Leaving {
    /// The popup said `LEAVE` for state `seq`.
    fn left(&self, seq: u64) {
        if !self.left.swap(true, Ordering::SeqCst) {
            tracing::debug!(seq, "cancelled in the popup, which leaves");
        }
    }
}

impl Running {
    async fn start(popup: &Popup) -> Result<Self> {
        let mut child = prompt_command(&popup.program)
            // What it draws with can't change once it runs, unlike the rest
            // of the style, which follows `READY`.
            .arg("--renderer")
            .arg(popup.style.renderer.name())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .context("spawning the popup")?;
        let stdin = child.stdin.take().context("the popup has no stdin")?;
        let stdout = child.stdout.take().context("the popup has no stdout")?;

        let (lines, pending) = mpsc::unbounded_channel();
        drop(tokio::spawn(write_lines(stdin, pending)));
        let (intents_sender, mut intents) = mpsc::channel(INTENT_QUEUE);
        let (shown_sender, shown) = watch::channel(0);
        let (no_room_sender, no_room) = watch::channel(0);
        let leaving = Leaving::default();
        drop(tokio::spawn(read_intents(
            stdout,
            intents_sender,
            shown_sender,
            no_room_sender,
            leaving.clone(),
        )));

        let ready = tokio::time::timeout(START_TIMEOUT, intents.recv())
            .await
            .map_err(|_elapsed| {
                anyhow!(
                    "the popup didn't say it's ready within {} s",
                    START_TIMEOUT.as_secs()
                )
            })?;
        match ready {
            Some(Intent::Ready { version }) => ensure!(
                version == VERSION,
                "the popup speaks protocol version {version}, skagent {VERSION}"
            ),
            Some(_) => bail!("the popup didn't start with READY"),
            None => bail!("the popup exited before it was ready"),
        }

        let style = encode_message(&Message::Style {
            style: Box::new(popup.style.clone()),
        })?;
        lines
            .send(style)
            .map_err(|_closed| anyhow!("the popup exited before it got its style"))?;

        let queue = tokio::spawn(forward_queue(popup.waiting.subscribe(), lines.downgrade()));
        let sounds = popup.player().map(|player| {
            let (sounds, due) = mpsc::unbounded_channel();
            drop(tokio::spawn(play_due(player.clone(), due, shown.clone())));
            sounds
        });
        tracing::debug!(popup = %popup.program.display(), "started the popup");
        Ok(Self {
            child,
            lines,
            intents,
            shown,
            no_room,
            broken: Arc::default(),
            staying: Arc::default(),
            leaving,
            queue,
            sounds,
        })
    }

    /// Whether the popup process still runs, and won't leave by itself.
    fn alive(&mut self) -> bool {
        !self.leaving.left.load(Ordering::SeqCst) && matches!(self.child.try_wait(), Ok(None))
    }

    /// Ends the popup at once: it showed nothing when it was told to, so
    /// there is nothing on the screen to wait for.
    fn kill(self) {
        self.queue.abort();
        // kill_on_drop.
        drop(self.child);
    }

    /// Closes the popup's stdin and lets it exit, killing it if it takes too
    /// long.
    fn close(self) {
        let Self {
            mut child,
            lines,
            intents,
            queue,
            ..
        } = self;
        queue.abort();
        drop(lines);
        drop(intents);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn(async move {
                if tokio::time::timeout(CLOSE_TIMEOUT, child.wait())
                    .await
                    .is_err()
                {
                    tracing::warn!("the popup didn't exit after its last request, killing it");
                }
                // kill_on_drop: gone by now either way.
                drop(child);
            })),
            // Shutting down: kill_on_drop ends it.
            Err(_no_runtime) => drop(child),
        }
    }
}

/// Writes queued lines to the popup's stdin until the last sender is
/// dropped, then closes it.
async fn write_lines(mut stdin: ChildStdin, mut pending: mpsc::UnboundedReceiver<Vec<u8>>) {
    while let Some(line) = pending.recv().await {
        if let Err(error) = stdin.write_all(&line).await {
            tracing::debug!(%error, "writing to the popup failed");
            return;
        }
    }
}

/// Reads the popup's lines into locked memory and passes them on as
/// intents; what the popup says it shows goes to `shown` instead, where
/// whoever waits for it finds it without taking the answers. Ends at EOF,
/// on an error or on a malformed line, which closes both.
async fn read_intents(
    mut stdout: ChildStdout,
    intents: mpsc::Sender<Intent>,
    shown: watch::Sender<u64>,
    no_room: watch::Sender<u64>,
    leaving: Leaving,
) {
    let mut line = match SecretBuffer::with_capacity(MAX_INTENT_LINE) {
        Ok(line) => line,
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "can't read from the popup");
            return;
        }
    };
    loop {
        line.clear();
        match read_line(&mut stdout, &mut line).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "reading from the popup failed");
                return;
            }
        }
        let intent = match parse_intent(line.expose()) {
            Ok(intent) => intent,
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "the popup sent a malformed line");
                return;
            }
        };
        let (said, intent) = match intent {
            Intent::Shown { seq } => (Some((&shown, seq)), intent),
            Intent::NoRoom { seq } => (Some((&no_room, seq)), intent),
            // Gone before the request hears of the cancel, which it is for
            // the request.
            Intent::Leave { seq } => {
                leaving.left(seq);
                (None, Intent::Cancel { seq })
            }
            _ => (None, intent),
        };
        if let Some((latest_of, seq)) = said {
            latest_of.send_if_modified(|latest| {
                let newer = seq > *latest;
                if newer {
                    *latest = seq;
                }
                newer
            });
            continue;
        }
        if intents.send(intent).await.is_err() {
            return;
        }
    }
}

/// Reads one line, without its newline, into `line`. `Ok(false)` at EOF.
async fn read_line(stdout: &mut ChildStdout, line: &mut SecretBuffer) -> Result<bool> {
    loop {
        let mut byte = Zeroizing::new([0_u8; 1]);
        let count = stdout
            .read(&mut *byte)
            .await
            .context("reading from the popup")?;
        if count == 0 {
            return Ok(false);
        }
        if *byte == *b"\n" {
            return Ok(true);
        }
        line.extend_from_slice(&*byte)
            .map_err(|_| anyhow!("the popup sent a line longer than {MAX_INTENT_LINE} bytes"))?;
    }
}

/// Tells the popup whenever the waiting requests change.
async fn forward_queue(
    mut waiting: watch::Receiver<Vec<(u64, Queued)>>,
    lines: mpsc::WeakUnboundedSender<Vec<u8>>,
) {
    while waiting.changed().await.is_ok() {
        let list = queued(&waiting.borrow_and_update());
        let Ok(line) = encode_message(&Message::Queue { waiting: list }) else {
            return;
        };
        let Some(lines) = lines.upgrade() else {
            return;
        };
        if lines.send(line).is_err() {
            return;
        }
    }
}
