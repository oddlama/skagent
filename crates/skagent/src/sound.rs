//! The sounds of skagent's popup (`[popup.sounds]`): one when a request
//! needs the user, one when it failed.
//!
//! - **The agent plays them, not the popup.** It knows what is asked, for
//!   which key and from where, and hears from the popup when that is on the
//!   screen. The popup, which holds the PIN while it is typed, gets no audio
//!   library and no thread of one.
//! - **A program plays them** ([`Player`]), `pw-play` unless configured: a
//!   file in whatever format is decoded in a process of its own that knows
//!   nothing of the agent's and is ended after [`LONGEST_SOUND`].
//! - **Only for what is on the screen**, and once per request: at the first
//!   state that needs the user, whichever it is. Whoever typed the PIN is
//!   there for the touch. A failure is heard each time.
//! - **A key's own sound is only for this machine's requests.** One that
//!   comes from another machine, or from who knows where, never sounds like
//!   the key it asks for: a familiar sound is what a hand reaches for the
//!   security key at before the eyes read the warning.
//! - **Nothing depends on a sound.** One that can't be played is a warning
//!   in the log, and the request goes on.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use skagent_popup::State;
use tokio::sync::{mpsc, watch};

use crate::prompt::prompt_command;

/// How long a sound may play before its player is ended: one that hangs, or
/// a file that turns out to be an album.
pub const LONGEST_SOUND: Duration = Duration::from_secs(10);

/// What plays a sound unless the configuration says: `PipeWire`'s player, as
/// a notification, so that a desktop's volume for those applies.
const DEFAULT_PLAYER: &str = "pw-play";
/// Its arguments, before the file.
const DEFAULT_PLAYER_ARGUMENTS: [&str; 2] = ["--media-role", "Notification"];

/// What a sound is for: what the user is to do, or that it went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cue {
    /// Type the PIN.
    Pin,
    /// Touch the security key.
    Touch,
    /// Plug the security key in.
    PlugIn,
    /// The request failed, or nobody touched the key in time.
    Failed,
}

impl Cue {
    /// What `state` needs of the user, if anything. Nothing for how a
    /// request went well, nor for the first look at one ([`State::Finding`]),
    /// which another state follows at once.
    #[must_use]
    pub const fn of(state: &State) -> Option<Self> {
        match state {
            State::Finding { .. } | State::Signed { .. } | State::Loaded { .. } => None,
            State::Pin { .. } | State::LoadPin { .. } => Some(Self::Pin),
            State::Touch { .. } | State::Select { .. } | State::Pair { .. } => Some(Self::Touch),
            State::NoKey { .. }
            | State::WrongKey { .. }
            | State::AnyKey { .. }
            | State::Replug { wait: Some(_), .. } => Some(Self::PlugIn),
            State::Replug { wait: None, .. }
            | State::Locked { .. }
            | State::NewPin { .. }
            | State::Timeout { .. }
            | State::Failed { .. } => Some(Self::Failed),
        }
    }
}

/// The program that plays a sound: it gets the file as its last argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Player {
    program: PathBuf,
    arguments: Vec<String>,
}

impl Default for Player {
    fn default() -> Self {
        Self {
            program: DEFAULT_PLAYER.into(),
            arguments: DEFAULT_PLAYER_ARGUMENTS.map(str::to_owned).to_vec(),
        }
    }
}

impl Player {
    /// The player `program`, which gets `arguments` before the file.
    #[must_use]
    pub const fn new(program: PathBuf, arguments: Vec<String>) -> Self {
        Self { program, arguments }
    }

    /// The program, as configured: a path, or a name looked up in `PATH`.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Plays `sound` to its end, for [`LONGEST_SOUND`] at most.
    ///
    /// # Errors
    ///
    /// Returns an error if the player can't be started, fails, or had to be
    /// ended.
    pub async fn play(&self, sound: &Path) -> Result<()> {
        let mut command = prompt_command(&self.program);
        command
            .args(&self.arguments)
            .arg(sound)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            // What it has to say about the file goes to the agent's log.
            .stderr(Stdio::inherit());
        // Dropped once the time is up: `prompt_command` kills it then.
        let status = tokio::time::timeout(LONGEST_SOUND, command.status())
            .await
            .with_context(|| {
                format!(
                    "{} still played after {} s and was ended",
                    self.program.display(),
                    LONGEST_SOUND.as_secs()
                )
            })?
            .with_context(|| {
                format!(
                    "starting the player {} (popup.sounds.player names another)",
                    self.program.display()
                )
            })?;
        ensure!(status.success(), "{}: {status}", self.program.display());
        Ok(())
    }
}

/// Which sound goes with what: the `[popup.sounds]` table, and each SSH
/// key's own (`sound` in its table). Without any, the popup is silent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sounds {
    player: Player,
    /// For whatever has none of its own.
    default: Option<PathBuf>,
    pin: Option<PathBuf>,
    touch: Option<PathBuf>,
    plug_in: Option<PathBuf>,
    failed: Option<PathBuf>,
    /// Instead of `pin`, `touch`, `plug_in` and the keys' own, for a request
    /// that isn't known to be this machine's.
    remote: Option<PathBuf>,
    /// By the SSH key's fingerprint, instead of `pin`, `touch` and
    /// `plug_in`.
    keys: BTreeMap<String, PathBuf>,
}

impl Sounds {
    /// The sounds the `[popup.sounds]` table `value` names, and a warning
    /// for each setting that was skipped because it can't be used, as for
    /// the rest of `[popup]`.
    #[must_use]
    pub fn from_value(value: &toml::Value) -> (Self, Vec<String>) {
        let mut sounds = Self::default();
        let Some(table) = value.as_table() else {
            let warning = "popup.sounds: not a table of sounds like \
                           { default = \"/path/to/sound.oga\" }";
            return (sounds, vec![warning.to_owned()]);
        };
        let mut warnings = Vec::new();
        for (name, value) in table {
            let applied = match name.as_str() {
                "player" => parse_player(value).map(|player| sounds.player = player),
                "default" => parse_sound(value).map(|sound| sounds.default = Some(sound)),
                "pin" => parse_sound(value).map(|sound| sounds.pin = Some(sound)),
                "touch" => parse_sound(value).map(|sound| sounds.touch = Some(sound)),
                "plug-in" => parse_sound(value).map(|sound| sounds.plug_in = Some(sound)),
                "failed" => parse_sound(value).map(|sound| sounds.failed = Some(sound)),
                "remote" => parse_sound(value).map(|sound| sounds.remote = Some(sound)),
                _ => Err(anyhow::anyhow!(
                    "no such sound (known: player, default, pin, touch, plug-in, failed, remote)"
                )),
            };
            if let Err(problem) = applied {
                warnings.push(format!("popup.sounds.{name}: {problem:#}"));
            }
        }
        (sounds, warnings)
    }

    /// The same sounds, and `sound` for the requests of the SSH key with
    /// `fingerprint` (`SHA256:…`).
    #[must_use]
    pub fn with_key(mut self, fingerprint: String, sound: PathBuf) -> Self {
        self.keys.insert(fingerprint, sound);
        self
    }

    /// What plays them.
    #[must_use]
    pub const fn player(&self) -> &Player {
        &self.player
    }

    /// Whether there is nothing to play, whatever happens.
    #[must_use]
    pub fn silent(&self) -> bool {
        self.keys.is_empty()
            && [
                &self.default,
                &self.pin,
                &self.touch,
                &self.plug_in,
                &self.failed,
                &self.remote,
            ]
            .into_iter()
            .all(Option::is_none)
    }

    /// The sound that goes with `state`, if it needs the user and one is
    /// configured.
    #[must_use]
    pub fn sound_of(&self, state: &State) -> Option<&Path> {
        let cue = Cue::of(state)?;
        let request = state.request();
        let named = if cue == Cue::Failed {
            self.failed.as_ref()
        } else if request.is_some_and(|request| !request.is_local()) {
            // Never the key's, also when `remote` isn't set.
            self.remote.as_ref()
        } else {
            // Nor for a state that doesn't say whose request it is.
            request
                .and(state.key())
                .and_then(|key| self.keys.get(&key.fingerprint))
                .or(match cue {
                    Cue::Pin => self.pin.as_ref(),
                    Cue::Touch => self.touch.as_ref(),
                    Cue::PlugIn => self.plug_in.as_ref(),
                    Cue::Failed => None,
                })
        };
        named.or(self.default.as_ref()).map(PathBuf::as_path)
    }
}

/// `path` as a sound's file.
///
/// # Errors
///
/// Returns an error if it isn't absolute: the agent runs in no directory the
/// user would think of, and a player could take a relative one for an option.
pub fn check_sound(path: &Path) -> Result<()> {
    let shown = path.to_string_lossy();
    ensure!(
        path.is_absolute(),
        "{shown:?} isn't a sound's absolute path (/…, without ~)"
    );
    Ok(())
}

fn parse_sound(value: &toml::Value) -> Result<PathBuf> {
    let path = PathBuf::from(value.as_str().context("not a sound's absolute path")?);
    check_sound(&path)?;
    Ok(path)
}

fn parse_player(value: &toml::Value) -> Result<Player> {
    let expected = "not a command like [\"pw-play\", \"--media-role\", \"Notification\"]";
    let words = value
        .as_array()
        .context(expected)?
        .iter()
        .map(|word| word.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
        .context(expected)?;
    let mut words = words.into_iter();
    let program = words
        .next()
        .filter(|program| !program.is_empty())
        .context(expected)?;
    Ok(Player::new(program.into(), words.collect()))
}

/// A sound that is due once its state is on the screen.
#[derive(Debug)]
pub(crate) struct Due {
    /// The state it goes with.
    pub(crate) seq: u64,
    /// The file.
    pub(crate) sound: PathBuf,
    /// Whether the state says that something went wrong, which is heard
    /// also after the request had its sound.
    pub(crate) failed: bool,
    /// Whether the state's request had a sound already.
    pub(crate) sounded: Arc<AtomicBool>,
}

/// Plays the sounds that are `due`, each once the popup says that its state
/// is the one on the screen (`shown`), until the popup is gone. A state
/// another one replaced before anyone saw it is never heard.
pub(crate) async fn play_due(
    player: Player,
    mut due: mpsc::UnboundedReceiver<Due>,
    mut shown: watch::Receiver<u64>,
) {
    while let Some(next) = due.recv().await {
        let latest = match shown.wait_for(|latest| *latest >= next.seq).await {
            Ok(latest) => *latest,
            Err(_popup_gone) => return,
        };
        if latest != next.seq || (next.sounded.swap(true, Ordering::SeqCst) && !next.failed) {
            continue;
        }
        tracing::debug!(seq = next.seq, sound = %next.sound.display(), "playing a sound");
        let player = player.clone();
        // Next to whatever comes meanwhile: a sound holds nothing up.
        drop(tokio::spawn(async move {
            if let Err(error) = player.play(&next.sound).await {
                tracing::warn!(
                    sound = %next.sound.display(),
                    error = %format!("{error:#}"),
                    "couldn't play a sound"
                );
            }
        }));
    }
}
