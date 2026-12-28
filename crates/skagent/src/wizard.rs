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

use crate::derived::control::{NewKey, NotMade};
use crate::derived::descriptor::{Mode, Policy, check_comment};
use crate::listing::Listing;
use skagent_core::display::{MAX_COMMENT_CHARS, plain};
use skagent_core::seed::KeyType;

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

/// The command that makes `key` without questions, for the instance
/// `named` if the environment doesn't name it already.
#[must_use]
pub fn ssh_command(key: &NewKey, named: Option<&str>) -> String {
    let mut command = "skagent ssh new".to_owned();
    push_instance(&mut command, named);
    command.push_str(" --type ");
    command.push_str(key.key_type.label());
    if key.policy != Policy::Touch {
        command.push_str(" --policy ");
        command.push_str(key.policy.label());
    }
    match key.mode {
        Mode::Portable => {}
        Mode::Host => command.push_str(" --host-secure-boot"),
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
/// instance `named` if the environment doesn't name it already.
#[must_use]
pub fn age_command(another: bool, named: Option<&str>) -> String {
    let mut command = "skagent age new".to_owned();
    push_instance(&mut command, named);
    if another {
        command.push_str(" --another");
    }
    command
}

/// Adds `--instance` with `named` to `command`, if it names one.
fn push_instance(command: &mut String, named: Option<&str>) {
    if let Some(named) = named {
        command.push_str(" --instance ");
        command.push_str(&shell_word(named));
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
    Derived,
    Resident,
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
/// command also selects a non-default instance or an explicit return to
/// `default` when the environment names a different instance.
///
/// # Errors
///
/// Returns an error without a terminal, if the user stops, or if the agent
/// can't be reached or refuses.
pub fn run(
    runtime: &tokio::runtime::Runtime,
    socket: &Path,
    instance: &skagent_control::Instance,
) -> Result<()> {
    let named = selected(instance);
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
            What::Derived,
            "An SSH key derived and used on this machine",
            "Ed25519 or post-quantum",
        )
        .item(
            What::Resident,
            "A hardware-backed SSH key that signs on the security key",
            "ed25519-sk",
        )
        .item(What::Age, "An age identity", "to decrypt files"))?
    {
        What::Derived => new_ssh_key(runtime, socket, named),
        What::Resident => new_resident(runtime, socket, named),
        What::Age => new_age_identity(runtime, socket, named),
    };
    if let Err(error) = &made {
        // Why follows, as for every command. That nothing was made is only
        // said where it is known: once the agent asked a security key
        // anything, it may have created a credential before it failed.
        if crate::errors::has::<Stopped>(error) {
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

/// Enroll a resident key without asking questions that only apply to derivation.
fn new_resident(
    runtime: &tokio::runtime::Runtime,
    socket: &Path,
    named: Option<&str>,
) -> Result<()> {
    cliclack::log::remark(
        "The private key stays on your security key and uses one resident slot.\n\
         You need a PIN and, by default, a touch for each signature.\n\
         Choose an unused name. No key will be replaced.",
    )?;
    let application: String = cliclack::input("Name on the security key (e.g. ssh:work)")
        .default_input("ssh:")
        .validate(|value: &String| {
            value
                .parse::<skagent_fido::ResidentApplication>()
                .map(|_| ())
                .map_err(|error| error.to_string())
        })
        .interact()
        .map_err(stopped)?;
    let application: skagent_fido::ResidentApplication = application.parse()?;
    let waiting = cliclack::spinner();
    waiting.start(BLINKS);
    let made = runtime.block_on(crate::client::ssh_enroll(socket, &application));
    match &made {
        Ok(_) => waiting.stop("Made and loaded the hardware-backed SSH key"),
        Err(_) => waiting.error("Enrollment failed"),
    }
    let line = made?;
    cliclack::log::remark(format!(
        "The same without questions: {} ssh new --type ed25519-sk --application {}",
        client_command(named),
        application.as_str()
    ))?;
    cliclack::log::remark(resident_advice(named))?;
    cliclack::outro(resident_trial(named))?;
    write_resident(&line, named)
}

/// How to enroll a resident key and find it again without a stub file.
#[must_use]
pub fn resident_advice(named: Option<&str>) -> String {
    format!(
        "Register just this public line. In authorized_keys, prefix it with verify-required to require PIN verification. \
         The private key stays on the security key. Use `{} load` on another machine and keep an independent backup login.",
        client_command(named)
    )
}

/// Write the one public key, with recovery instructions on a failed output.
///
/// # Errors
/// Returns the error writing stdout. Enrollment has already succeeded.
pub fn write_resident(line: &str, named: Option<&str>) -> Result<()> {
    let name = named.unwrap_or("default");
    writeln!(io::stdout(), "{line}").with_context(|| {
        format!(
            "the resident SSH key was created and loaded but its public line couldn't be written; \
         find it with `SSH_AUTH_SOCK=\"$XDG_RUNTIME_DIR/skagent/{name}/ssh.sock\" ssh-add -L`"
        )
    })
}

/// Asks for a derived SSH key, makes it, and prints its line.
fn new_ssh_key(
    runtime: &tokio::runtime::Runtime,
    socket: &Path,
    named: Option<&str>,
) -> Result<()> {
    let mut key = ssh_key_questions(named)?;
    let listing = runtime
        .block_on(crate::client::list(socket))
        .context("asking the agent which keys it knows")?;
    let first = first_ssh_key(&listing);
    if first {
        cliclack::log::info(
            "Touch your security key each time it blinks.\n\
             The first derived SSH key takes one extra touch to set up derivation.",
        )?;
    }
    key.create_credential = first;
    let line = match make_ssh_key(runtime, socket, &key)? {
        Ok(line) => line,
        Err(NotMade::Boot(reason)) => bail!("{reason}. Nothing was made."),
        Err(NotMade::NoCredential(missing)) => {
            let named = plain(&missing.security_key, MAX_COMMENT_CHARS);
            let go = ask(cliclack::select(format!(
                "{named} has no credential for deriving SSH keys yet.\n\
                 Your other derived SSH keys were made with another security key."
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
                Err(NotMade::Boot(reason)) => bail!("{reason}. Nothing was made."),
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
    cliclack::log::remark(enrollment(key.mode, named))?;
    cliclack::log::remark(key.mode.backup_advice())?;
    cliclack::outro(trial(key.key_type, named))?;
    writeln!(io::stdout(), "{line}").with_context(|| format!(
        "the key was made, and skagent knows it, but its line couldn't be written: `{} ssh list` prints it", client_command(named)
    ))
}

/// Keep an explicit return to default when the environment selects another instance.
#[must_use]
pub fn selected(instance: &skagent_control::Instance) -> Option<&str> {
    let overrides =
        std::env::var_os("SKAGENT_INSTANCE").is_some_and(|name| name != instance.name());
    (instance.name() != "default" || overrides).then_some(instance.name())
}

/// The command prefix for follow-up operations on this inventory.
#[must_use]
pub fn client_command(named: Option<&str>) -> String {
    let mut command = "skagent".to_owned();
    push_instance(&mut command, named);
    command
}

/// What to register and what it takes to recover this derived key.
#[must_use]
pub fn enrollment(mode: Mode, named: Option<&str>) -> String {
    let client = client_command(named);
    let recover = match mode {
        Mode::Portable => {
            "Portable, not discoverable. To recover elsewhere with this security key:"
        }
        Mode::Host => "Recovery needs this security key, this TPM and the same Secure Boot state:",
        Mode::HostAnyBoot => "Recovery needs this security key and this TPM, in any boot state:",
    };
    format!(
        "Register just this key. Bare `ssh-copy-id` can copy all of `ssh-add -L`.\n\
         Save the complete public key line as key.pub and keep a copy off-host.\n\
         The skagent: comment holds a random ID that the security key doesn't store.\n\
         {recover}\n  {client} ssh recover \"$(cat key.pub)\"\n\
         Back up all derived public lines: `{client} ssh export backup.json`"
    )
}

/// Name the returned recipient even when other identities are also plugged in.
#[must_use]
pub fn age_trial(named: Option<&str>) -> String {
    let name = named.unwrap_or("default");
    format!(
        "Use the printed recipient for RECIPIENT: `{} age identity RECIPIENT > FILE`, then `SKAGENT_INSTANCE={name} age -d -i FILE encrypted.age`.",
        client_command(named)
    )
}

/// Test a new SSH identity in a fresh connection, without fallback to passwords.
#[must_use]
pub fn trial(kind: KeyType, named: Option<&str>) -> String {
    trial_for(kind.ssh_name(), named)
}

/// Test the enrolled key without falling back to a host-derived key.
#[must_use]
pub fn resident_trial(named: Option<&str>) -> String {
    format!(
        "Save the line as key.pub. {}",
        trial_for("sk-ssh-ed25519@openssh.com", named)
    )
}

fn trial_for(algorithm: &str, named: Option<&str>) -> String {
    let name = named.unwrap_or("default");
    format!(
        "Test in another terminal and check the accepted fingerprint: \
        ssh -v -S none -o IdentityAgent=\"$XDG_RUNTIME_DIR/skagent/{name}/ssh.sock\" \
        -o IdentitiesOnly=yes -o PreferredAuthentications=publickey \
        -o PubkeyAcceptedAlgorithms={algorithm} -i key.pub user@host"
    )
}

/// Portable comes first. A per-host key always takes a separate choice of
/// boot policy and a chance to reconsider its cost before creation.
fn ask_mode(named: Option<&str>) -> Result<Mode> {
    const PORTABLE: &str =
        "Portable: any machine with this security key and the saved public key line";
    if let Err(error) = skagent_tpm::device_access() {
        let device = skagent_tpm::DEFAULT_DEVICE;
        let reason = match error.kind() {
            io::ErrorKind::NotFound => {
                format!("Per-host keys need a TPM. No device found at {device}.")
            }
            io::ErrorKind::PermissionDenied => format!(
                "Per-host keys need read/write access to {device}. Permission denied.\n\
                 On NixOS, check security.tpm2.enable and membership in the tss group."
            ),
            _ => format!("Can't check TPM access for per-host keys at {device}: {error}"),
        };
        cliclack::log::remark(format!(
            "{PORTABLE}\n{reason}\nCheck TPM access and Secure Boot: `{} ssh check-host`",
            client_command(named)
        ))?;
        return Ok(Mode::Portable);
    }
    let secure_boot = skagent_tpm::secure_boot().require_enabled();
    if let Err(reason) = secure_boot {
        cliclack::log::remark(format!(
            "{reason}.\nA key bound to the current Secure Boot state isn't available."
        ))?;
    }
    loop {
        let question =
            cliclack::select("Which machines can use it?").item(Mode::Portable, PORTABLE, "");
        let question = if secure_boot.is_ok() {
            question.item(
                Mode::Host,
                "Only this machine: TPM and current Secure Boot state",
                "updates risk lockout",
            )
        } else {
            question
        };
        let mode = ask(question.item(
            Mode::HostAnyBoot,
            "Only this machine: TPM in any boot state",
            "another OS can use it too",
        ))?;
        let Some(warning) = mode.creation_warning() else {
            return Ok(mode);
        };
        cliclack::log::warning(warning)?;
        let make = ask(cliclack::select("Make this key?")
            .item(true, "Make this key", "")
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
fn ssh_key_questions(named: Option<&str>) -> Result<NewKey> {
    cliclack::log::remark(
        "By default, unlocking skips touches only for SSH logins from this machine.\n\
         The unlock ends on screen lock, sleep or timeout.",
    )?;
    let policy = ask(cliclack::select("When should it ask for a touch?")
        .item(
            Policy::Touch,
            "For every login or signature, except in an approved batch",
            "",
        )
        .item(
            Policy::Unlocked,
            "Once to unlock logins while the security key stays plugged in",
            "",
        )
        .item(
            Policy::UnlockedDetached,
            "Once to unlock logins even after you unplug the security key",
            "",
        ))?;
    cliclack::log::remark(
        "Your security key stores a shared credential, not a list of derived keys.",
    )?;
    let mode = ask_mode(named)?;
    cliclack::log::remark(
        "For all three types, this machine derives the private key in memory\n\
         and signs with it. Your security key authorizes the derivation.",
    )?;
    let key_type = ask(cliclack::select("Which kind of SSH key?")
        .item(
            KeyType::MlDsa44Ed25519,
            "ssh-mldsa44-ed25519",
            "recommended, post-quantum; OpenSSH 10.6+ both ends",
        )
        .item(
            KeyType::MlDsa87P384,
            "ssh-mldsa87-p384",
            "experimental, post-quantum; not in OpenSSH 10.6",
        )
        .item(
            KeyType::Ed25519,
            "ssh-ed25519",
            "widely supported; not post-quantum",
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
            waiting.stop("The security key has no credential for deriving SSH keys yet");
        }
        Ok(Err(NotMade::Boot(_))) => waiting.error("Can't verify the boot state"),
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
    socket: &Path,
    named: Option<&str>,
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
    cliclack::outro(age_trial(named))?;
    writeln!(io::stdout(), "{recipient}").with_context(|| format!(
        "skagent knows the identity, but its recipient couldn't be written: `{} age list` prints it", client_command(named)
    ))
}
