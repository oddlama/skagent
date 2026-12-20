//! `skagent new`: what to make, asked on a terminal one question at a time,
//! for whoever doesn't know the long commands. It makes the same requests
//! as `skagent ssh new` and `skagent age new`, and ends with the command
//! that does the same without questions.
//!
//! Every choice is a vertical list, a yes or no too (never `cliclack`'s
//! `confirm`, which puts its answers side by side). It never asks for a
//! secret: the PIN goes through the agent's own prompt.
//!
//! The credential SSH keys are derived from is created without a question
//! only on a machine that knows no derived SSH key yet, where this is the
//! first one. Elsewhere a security key without it is named, and creating it
//! there is asked.

use std::io::{self, IsTerminal as _, Write as _};
use std::path::Path;

use anyhow::{Context as _, Result, bail};

use crate::derived::{KeyType, Mode, NewKey, NotMade, Policy, check_comment};
use crate::display::{MAX_COMMENT_CHARS, plain};
use crate::listing::Listing;

/// What `skagent new` says when a key for this machine in any boot is
/// chosen, before it asks whether to make it anyway or go back: every time.
/// `skagent ssh new --host-any-boot` says `derived::ANY_BOOT_WARNING`.
pub const ANY_BOOT_CHOSEN: &str = "This key won't notice if this machine is booted another \
     way. Anyone who boots it from a USB stick, and has your security key and PIN, can make the \
     same key. Choose it only if this machine can't use Secure Boot.";

/// Whether `listing` says this machine knows no derived SSH key, removed
/// ones included: a new key is the first one here, and may create the
/// credential on a security key that holds none.
#[must_use]
pub fn first_ssh_key(listing: &Listing) -> bool {
    listing.removed.is_empty()
        && listing.unbound.derived_keys.is_empty()
        && listing
            .security_keys
            .iter()
            .all(|security_key| security_key.keys.derived_keys.is_empty())
}

/// Whether `listing` holds an age identity.
#[must_use]
pub fn knows_age_identity(listing: &Listing) -> bool {
    !listing.unbound.age_identities.is_empty()
        || listing
            .security_keys
            .iter()
            .any(|security_key| !security_key.keys.age_identities.is_empty())
}

/// The command that makes `key` without questions, through the socket
/// `named` if the environment doesn't name it already.
#[must_use]
pub fn ssh_command(key: &NewKey, named: Option<&Path>) -> String {
    let mut command = "skagent ssh new".to_owned();
    push_socket(&mut command, named);
    if key.key_type != KeyType::Ed25519 {
        command.push_str(" --type ");
        command.push_str(key.key_type.label());
    }
    if key.policy != Policy::Touch {
        command.push_str(" --policy ");
        command.push_str(key.policy.label());
    }
    match key.mode {
        Mode::Portable => {}
        Mode::Host => command.push_str(" --host"),
        Mode::HostAnyBoot => command.push_str(" --host-any-boot"),
    }
    if key.create_credential {
        command.push_str(" --create-credential");
    }
    if let Some(comment) = &key.comment {
        // Joined to its option: a comment like `--help` is a value then.
        command.push_str(" --comment=");
        command.push_str(&shell_word(comment));
    }
    command
}

/// The command that makes an age identity without questions, through the
/// socket `named` if the environment doesn't name it already.
#[must_use]
pub fn age_command(another: bool, named: Option<&Path>) -> String {
    let mut command = "skagent age new".to_owned();
    push_socket(&mut command, named);
    if another {
        command.push_str(" --another");
    }
    command
}

/// Adds `--age-socket` with `named` to `command`, if it names one.
fn push_socket(command: &mut String, named: Option<&Path>) {
    if let Some(named) = named {
        command.push_str(" --age-socket ");
        command.push_str(&shell_word(&named.to_string_lossy()));
    }
}

/// `text` as one word for a POSIX shell: as it is where nothing in it is
/// special, else in single quotes.
#[must_use]
pub fn shell_word(text: &str) -> String {
    let plain_word = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.,:/@+=".contains(c));
    if plain_word {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// cliclack's theme but for one color: the frame of an answered question
/// is dimmed, not bright black, which `console` writes as a 256-color code.
/// skagent's terminal output keeps to the basic ANSI colors.
struct Plain;

impl cliclack::Theme for Plain {
    fn bar_color(&self, state: &cliclack::ThemeState) -> console::Style {
        match state {
            cliclack::ThemeState::Active => console::Style::new().cyan(),
            cliclack::ThemeState::Cancel => console::Style::new().red(),
            cliclack::ThemeState::Submit => console::Style::new().dim(),
            cliclack::ThemeState::Error(_) => console::Style::new().yellow(),
        }
    }
}

/// What to make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    Ssh,
    Age,
}

/// A yes or no, as a vertical list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Go {
    On,
    Stop,
}

/// Asks what to make, makes it through the agent at `socket`, and prints
/// what it is: an SSH key's line, an identity's recipient, on stdout. The
/// command it names to do the same names `socket` too, where the
/// environment doesn't ([`named_socket`]).
///
/// # Errors
///
/// Returns an error without a terminal, if the user stops, or if the agent
/// can't be reached or refuses.
pub fn run(runtime: &tokio::runtime::Runtime, socket: &Path) -> Result<()> {
    let named = named_socket(socket, std::env::var_os("SKAGENT_AGE_SOCKET").as_deref());
    ensure_terminal()?;
    let color = crate::output::color_enabled(
        io::stderr().is_terminal(),
        std::env::var_os("NO_COLOR").as_deref(),
    );
    // cliclack styles some text for stdout, some for stderr.
    console::set_colors_enabled(color);
    console::set_colors_enabled_stderr(color);
    cliclack::set_theme(Plain);
    cliclack::intro("skagent new")?;
    let made = match ask(cliclack::select("What do you want to make?")
        .item(
            What::Ssh,
            "An SSH key",
            "to log in to servers and sign git commits",
        )
        .item(What::Age, "An age identity", "to decrypt files"))?
    {
        What::Ssh => new_ssh_key(runtime, (socket, named)),
        What::Age => new_age_identity(runtime, (socket, named)),
    };
    if let Err(error) = &made {
        // Why follows, as for every command. That nothing was made is only
        // said where it is known: once the agent asked a security key
        // anything, it may have created a credential before it failed.
        if error.downcast_ref::<Stopped>().is_some() {
            cliclack::outro_cancel("Nothing was made.")?;
        } else {
            cliclack::outro_cancel("Stopped by the error below.")?;
        }
    }
    made
}

/// The user stopped where nothing was made: at a question before any
/// request, or after the agent made nothing for want of the credential.
#[derive(Debug)]
struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("stopped: nothing was made")
    }
}

impl std::error::Error for Stopped {}

/// Fails unless questions can be asked and answered on a terminal.
fn ensure_terminal() -> Result<()> {
    if !(io::stdin().is_terminal() && io::stderr().is_terminal()) {
        bail!(
            "skagent new asks its questions on a terminal; without one, `skagent ssh new` and \
             `skagent age new` make the same with options"
        );
    }
    Ok(())
}

/// The answer to `select`, or an error if the user stopped (Escape,
/// Ctrl-C).
fn ask<T: Clone + Eq>(mut select: cliclack::Select<T>) -> Result<T> {
    select.interact().map_err(stopped)
}

/// An error of a question: the user stopping it says so. Questions come
/// before a request, or after one that made nothing.
fn stopped(error: io::Error) -> anyhow::Error {
    if error.kind() == io::ErrorKind::Interrupted {
        anyhow::Error::new(Stopped)
    } else {
        anyhow::Error::new(error).context("asking on the terminal")
    }
}

/// The socket a command has to name to reach the agent at `socket`, in an
/// environment whose `SKAGENT_AGE_SOCKET` is `variable`: none where that
/// names it already. Where the socket is the default, naming it does no
/// harm.
#[must_use]
pub fn named_socket<'a>(socket: &'a Path, variable: Option<&std::ffi::OsStr>) -> Option<&'a Path> {
    (variable != Some(socket.as_os_str())).then_some(socket)
}

/// Asks for an SSH key, makes it, and prints its line.
fn new_ssh_key(
    runtime: &tokio::runtime::Runtime,
    (socket, named): (&Path, Option<&Path>),
) -> Result<()> {
    let mut key = ssh_key_questions()?;
    let listing = runtime
        .block_on(crate::client::list(socket))
        .context("asking the agent which keys it knows")?;
    let first = first_ssh_key(&listing);
    if first {
        cliclack::log::info(
            "Your security key will blink: touch it each time. The first SSH key made on it \
             takes one more touch, to create the credential.",
        )?;
    }
    key.create_credential = first;
    let line = match make_ssh_key(runtime, socket, &key)? {
        Ok(line) => line,
        Err(NotMade::NoSecureBoot) => bail!(NO_SECURE_BOOT),
        Err(NotMade::NoCredential(missing)) => {
            let named = plain(&missing.security_key, MAX_COMMENT_CHARS);
            let go = ask(cliclack::select(format!(
                "{named} has no credential for SSH keys yet. The SSH keys skagent knows were \
                 made with another security key."
            ))
            .item(
                Go::On,
                format!("Create the credential on {named}"),
                "your PIN again, then two touches",
            )
            .item(Go::Stop, "Stop", ""))?;
            if go == Go::Stop {
                return Err(anyhow::Error::new(Stopped));
            }
            // There and nowhere else: the agent refuses another plug-in.
            key.create_credential = true;
            key.permit = Some(missing.permit);
            match make_ssh_key(runtime, socket, &key)? {
                Ok(line) => line,
                Err(NotMade::NoSecureBoot) => bail!(NO_SECURE_BOOT),
                Err(NotMade::NoCredential(missing)) => {
                    return Err(anyhow::Error::new(missing).context("creating the credential"));
                }
            }
        }
    };
    cliclack::log::remark(format!(
        "The same without questions: {}",
        ssh_command(&key, named)
    ))?;
    cliclack::log::remark(
        "Add this line to ~/.ssh/authorized_keys on your servers, or paste it into GitHub's SSH \
         keys. Keep it: its comment holds the key's recovery descriptor.",
    )?;
    cliclack::log::remark(after_ssh_key(key.mode))?;
    cliclack::outro("To try it with GitHub: ssh -T git@github.com")?;
    writeln!(io::stdout(), "{line}").context(
        "the key was made, and skagent knows it, but its line couldn't be written: `skagent ssh \
         list` prints it",
    )
}

/// What a new user needs to know after an SSH key of `mode` was made: what
/// its recovery descriptor is for, and what losing the security key means.
fn after_ssh_key(mode: Mode) -> &'static str {
    match mode {
        Mode::Portable => {
            "The descriptor isn't secret: with it, the security key makes the key again on any \
             machine (skagent ssh recover). Without the security key nobody can. Make a key on \
             a second security key too, as a backup? Add both to your servers."
        }
        Mode::Host => {
            "The descriptor isn't secret: with it, the security key makes the key again on this \
             machine (skagent ssh recover), as long as its TPM isn't cleared and it boots as now: \
             Secure Boot's keys and databases, and a dock or another device the firmware checks \
             plugged in or not, as when the key was made. An update of the databases, which \
             firmware and system updates bring now and then, ends the key. Make a key on a \
             second security key too, as a backup? Add both to your servers."
        }
        Mode::HostAnyBoot => {
            "The descriptor isn't secret: with it, the security key makes the key again on this \
             machine (skagent ssh recover), as long as its TPM isn't cleared. Make a key on a \
             second security key too, as a backup? Add both to your servers."
        }
    }
}

/// What the wizard says when the agent refuses a key bound to the Secure
/// Boot state on a machine without Secure Boot.
const NO_SECURE_BOOT: &str = "This machine doesn't boot with Secure Boot, or its firmware \
     measures nothing into the TPM (skagent's log says which), so nothing was made: a key for \
     this machine alone is bound to its Secure Boot state, which means nothing without it. Run \
     skagent new again and choose another kind.";

/// Which machines can use the key, asked where this machine's TPM can be
/// opened: any; this one, booted as now (the default for a key of this
/// machine); or this one in any boot, an item of its own with what it
/// gives up as its hint. Without Secure Boot the second isn't offered, and
/// a word says why.
fn ask_mode() -> Result<Mode> {
    if !skagent_tpm::usable() {
        cliclack::log::remark(
            "It works on any machine you plug the security key into. A key for this machine \
             alone takes its TPM (/dev/tpmrm0), which you can't open.",
        )?;
        return Ok(Mode::Portable);
    }
    let secure_boot = skagent_tpm::secure_boot();
    if !secure_boot {
        cliclack::log::remark(
            "This machine doesn't use Secure Boot, so a key for it alone can't depend on how it \
             boots.",
        )?;
    }
    loop {
        let question = cliclack::select("Which machines can use it?").item(
            Mode::Portable,
            "Any machine you plug the security key into",
            "",
        );
        let question = if secure_boot {
            question
                .item(
                    Mode::Host,
                    "Only this one",
                    "it uses this machine's TPM and how it boots: each machine gets its own key",
                )
                .item(
                    Mode::HostAnyBoot,
                    "Only this one, however it boots",
                    "weaker: someone who boots it from a USB stick can make this key too, with \
                     your security key and PIN",
                )
        } else {
            question.item(
                Mode::HostAnyBoot,
                "Only this one, however it boots",
                "someone who boots it from a USB stick can make this key too, with your security \
                 key and PIN",
            )
        };
        let mode = ask(question)?;
        if mode != Mode::HostAnyBoot {
            return Ok(mode);
        }
        // Every time it is chosen, and a way back.
        cliclack::log::warning(ANY_BOOT_CHOSEN)?;
        let make = ask(cliclack::select("Make this key?")
            .item(true, "Make it anyway", "")
            .item(false, "Go back", ""))?;
        if make {
            return Ok(mode);
        }
    }
}

/// What the SSH key is to be, asked: when it takes a touch, for which
/// machines, its type, its name. What changes daily use most comes first;
/// the most technical, with a safe default, last. Creating the credential
/// is for the caller to decide.
fn ssh_key_questions() -> Result<NewKey> {
    let policy = ask(cliclack::select("When should it ask for a touch?")
        .item(Policy::Touch, "Every time it signs", "")
        .item(
            Policy::Unlocked,
            "Once, then not until you lock the screen or unplug the key",
            "",
        )
        .item(
            Policy::UnlockedDetached,
            "Once, then not until you lock the screen, even unplugged",
            "",
        ))?;
    let mode = ask_mode()?;
    let key_type = ask(cliclack::select("Which kind of SSH key?")
        .item(KeyType::Ed25519, "ssh-ed25519", "every server accepts it")
        .item(
            KeyType::MlDsa44Ed25519,
            "ssh-mldsa44-ed25519",
            "post-quantum; servers need OpenSSH 10.6 or newer",
        ))?;
    let comment: String = cliclack::input("A name for it, to recognize it in lists")
        .placeholder("work laptop")
        .required(false)
        .validate(|text: &String| check_comment(text.trim()).map_err(|error| error.to_string()))
        .interact()
        .map_err(stopped)?;
    let comment = Some(comment.trim().to_owned()).filter(|comment| !comment.is_empty());
    Ok(NewKey {
        mode,
        key_type,
        policy,
        comment,
        create_credential: false,
        permit: None,
    })
}

/// Asks the agent for `key`, showing that it waits for the PIN and a touch.
fn make_ssh_key(
    runtime: &tokio::runtime::Runtime,
    socket: &Path,
    key: &NewKey,
) -> Result<std::result::Result<String, NotMade>> {
    let waiting = cliclack::spinner();
    waiting.start(BLINKS);
    let made = runtime.block_on(crate::client::ssh_new(socket, key));
    match &made {
        Ok(Ok(_)) => waiting.stop("Made the key"),
        Ok(Err(NotMade::NoCredential(_))) => {
            waiting.stop("The security key has no credential for SSH keys yet");
        }
        Ok(Err(NotMade::NoSecureBoot)) => waiting.error("No Secure Boot"),
        Err(_) => waiting.error("Failed"),
    }
    made
}

/// What the wizard says while the agent asks: true however often the key
/// blinks.
const BLINKS: &str =
    "Enter the PIN where skagent asks for it, then touch the security key each time it blinks";

/// Asks for an age identity, makes it, and prints its recipient.
fn new_age_identity(
    runtime: &tokio::runtime::Runtime,
    (socket, named): (&Path, Option<&Path>),
) -> Result<()> {
    let listing = runtime
        .block_on(crate::client::list(socket))
        .context("asking the agent which keys it knows")?;
    let another = knows_age_identity(&listing);
    if another
        && ask(cliclack::select("You already have an age identity.")
            .item(Go::On, "Make another one", "")
            .item(Go::Stop, "Stop", ""))?
            == Go::Stop
    {
        return Err(anyhow::Error::new(Stopped));
    }
    let waiting = cliclack::spinner();
    waiting.start(BLINKS);
    let made = runtime.block_on(crate::client::age_new(socket, another));
    match &made {
        Ok(reply) if reply.finished => waiting.stop("Read the identity's recipient"),
        Ok(_) => waiting.stop("Made the identity"),
        Err(_) => waiting.error("Failed"),
    }
    let made = made?;
    if made.finished {
        cliclack::log::info(
            "Nothing was created: the security key already held an identity (an earlier run \
             that missed a touch, or one made elsewhere). Its recipient follows.",
        )?;
    }
    let recipient = made.recipient;
    cliclack::log::remark(format!(
        "The same without questions: {}",
        age_command(another, named)
    ))?;
    cliclack::log::remark(
        "Its recipient follows: encrypt to it with age -r, or put it in secrets.nix for agenix. \
         It exists on this security key only: give every file a second recipient.",
    )?;
    cliclack::outro(
        "To check: echo hello | age -r RECIPIENT | age -d -j skagent, which takes one touch",
    )?;
    writeln!(io::stdout(), "{recipient}").context(
        "the identity was made, and skagent knows it, but its recipient couldn't be written: \
         `skagent age list` prints it",
    )
}
