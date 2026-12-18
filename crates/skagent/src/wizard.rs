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

use crate::derived::{KeyType, Mode, NewKey, NoCredential, Policy, check_comment};
use crate::display::{MAX_COMMENT_CHARS, plain};
use crate::listing::Listing;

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

/// The command that makes `key` without questions.
#[must_use]
pub fn ssh_command(key: &NewKey) -> String {
    let mut command = "skagent ssh new".to_owned();
    if key.key_type != KeyType::Ed25519 {
        command.push_str(" --type ");
        command.push_str(key.key_type.label());
    }
    if key.policy != Policy::Touch {
        command.push_str(" --policy ");
        command.push_str(key.policy.label());
    }
    if key.mode == Mode::Host {
        command.push_str(" --host");
    }
    if key.create_credential {
        command.push_str(" --create-credential");
    }
    if let Some(comment) = &key.comment {
        command.push_str(" --comment ");
        command.push_str(&shell_word(comment));
    }
    command
}

/// The command that makes an age identity without questions.
#[must_use]
pub fn age_command(another: bool) -> String {
    if another {
        "skagent age new --another".to_owned()
    } else {
        "skagent age new".to_owned()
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
/// what it is: an SSH key's line, an identity's recipient, on stdout.
///
/// # Errors
///
/// Returns an error without a terminal, if the user stops, or if the agent
/// can't be reached or refuses.
pub fn run(runtime: &tokio::runtime::Runtime, socket: &Path) -> Result<()> {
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
        .item(What::Ssh, "An SSH key", "for logins and git signatures")
        .item(What::Age, "An age identity", "to decrypt files"))?
    {
        What::Ssh => new_ssh_key(runtime, socket),
        What::Age => new_age_identity(runtime, socket),
    };
    if let Err(error) = &made {
        // Why follows, as for every command. That nothing was made is only
        // said where it is known: once the agent asked a security key
        // anything, it may have created a credential before it failed.
        if error.downcast_ref::<Stopped>().is_some() {
            cliclack::outro_cancel("Nothing was made")?;
        } else {
            cliclack::outro_cancel("Ended by the error below")?;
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

/// Asks for an SSH key, makes it, and prints its line.
fn new_ssh_key(runtime: &tokio::runtime::Runtime, socket: &Path) -> Result<()> {
    let key_type = ask(cliclack::select("Which kind of SSH key?")
        .item(KeyType::Ed25519, "ssh-ed25519", "every server takes it")
        .item(
            KeyType::MlDsa44Ed25519,
            "ssh-mldsa44-ed25519",
            "post-quantum, for servers with OpenSSH 10.6",
        ))?;
    let policy = ask(cliclack::select("When does it take a touch?")
        .item(Policy::Touch, "For every signature", "")
        .item(
            Policy::Unlocked,
            "Once, then unlocked",
            "logins without a touch until skagent forgets the PIN or you unplug the key",
        )
        .item(
            Policy::UnlockedDetached,
            "Once, then unlocked, also unplugged",
            "logins without a touch until skagent forgets the PIN",
        ))?;
    let mode = if skagent_tpm::usable() {
        ask(cliclack::select("Which machines can use it?")
            .item(
                Mode::Portable,
                "Any machine you plug the security key into",
                "",
            )
            .item(
                Mode::Host,
                "Only this one",
                "with this machine's TPM: another key on every machine",
            ))?
    } else {
        cliclack::log::remark(
            "It works on any machine you plug the security key into. A key for this machine \
             alone takes its TPM (/dev/tpmrm0), which you can't open.",
        )?;
        Mode::Portable
    };
    let comment: String = cliclack::input("A comment, after the key's recovery descriptor")
        .placeholder("work laptop")
        .required(false)
        .validate(|text: &String| check_comment(text.trim()).map_err(|error| error.to_string()))
        .interact()
        .map_err(stopped)?;
    let comment = Some(comment.trim().to_owned()).filter(|comment| !comment.is_empty());
    let listing = runtime
        .block_on(crate::client::list(socket))
        .context("asking the agent which keys it knows")?;
    let first = first_ssh_key(&listing);
    if first {
        cliclack::log::info(
            "Your first SSH key here: if the security key holds no credential for SSH keys yet, \
             skagent creates one on it, with one more touch.",
        )?;
    }
    let mut key = NewKey {
        mode,
        key_type,
        policy,
        comment,
        create_credential: first,
        permit: None,
    };
    let line = match make_ssh_key(runtime, socket, &key)? {
        Ok(line) => line,
        Err(missing) => {
            let named = plain(&missing.security_key, MAX_COMMENT_CHARS);
            let go = ask(cliclack::select(format!(
                "{named} holds no credential for SSH keys. The SSH keys skagent knows come \
                     from another security key."
            ))
            .item(
                Go::On,
                format!("Create the credential on {named}"),
                "the PIN again, then two touches",
            )
            .item(
                Go::Stop,
                "Stop",
                "and plug in the security key your SSH keys come from",
            ))?;
            if go == Go::Stop {
                return Err(anyhow::Error::new(Stopped));
            }
            // There and nowhere else: the agent refuses another plug-in.
            key.create_credential = true;
            key.permit = Some(missing.permit);
            make_ssh_key(runtime, socket, &key)?
                .map_err(|missing| anyhow::Error::new(missing).context("creating the credential"))?
        }
    };
    cliclack::log::remark(format!("The same without questions: {}", ssh_command(&key)))?;
    cliclack::outro(
        "Its public key line follows, for authorized_keys. Its comment starts with the key's \
         recovery descriptor: keep it with the line.",
    )?;
    writeln!(io::stdout(), "{line}").context(
        "the key was made, and skagent knows it, but its line couldn't be written: `skagent ssh \
         list` prints it",
    )
}

/// Asks the agent for `key`, showing that it waits for the PIN and a touch.
fn make_ssh_key(
    runtime: &tokio::runtime::Runtime,
    socket: &Path,
    key: &NewKey,
) -> Result<std::result::Result<String, NoCredential>> {
    let touches = if key.create_credential {
        "once, or twice if it creates the credential"
    } else {
        "once"
    };
    let waiting = cliclack::spinner();
    waiting.start(format!(
        "Enter the PIN where skagent asks for it, then touch the security key {touches}"
    ));
    let made = runtime.block_on(crate::client::ssh_new(socket, key));
    match &made {
        Ok(Ok(_)) => waiting.stop("Made the key"),
        Ok(Err(_)) => waiting.stop("The security key holds no credential for SSH keys"),
        Err(_) => waiting.error("Failed"),
    }
    made
}

/// Asks for an age identity, makes it, and prints its recipient.
fn new_age_identity(runtime: &tokio::runtime::Runtime, socket: &Path) -> Result<()> {
    let listing = runtime
        .block_on(crate::client::list(socket))
        .context("asking the agent which keys it knows")?;
    let another = knows_age_identity(&listing);
    if another
        && ask(cliclack::select("You have an age identity already.")
            .item(
                Go::On,
                "Make another one",
                "on the security key you plug in: a key of its own",
            )
            .item(Go::Stop, "Stop", ""))?
            == Go::Stop
    {
        return Err(anyhow::Error::new(Stopped));
    }
    let waiting = cliclack::spinner();
    waiting.start("Enter the PIN where skagent asks for it, then touch the security key twice");
    let made = runtime.block_on(crate::client::age_new(socket, another));
    match &made {
        Ok(_) => waiting.stop("Made the identity"),
        Err(_) => waiting.error("Failed"),
    }
    let recipient = made?;
    cliclack::log::remark(format!(
        "The same without questions: {}",
        age_command(another)
    ))?;
    cliclack::outro(
        "Its recipient follows: encrypt to it with `age -r`. It exists on this security key \
         only: give every file a second recipient.",
    )?;
    writeln!(io::stdout(), "{recipient}").context(
        "the identity was made, and skagent knows it, but its recipient couldn't be written: \
         `skagent age list` prints it",
    )
}
