//! `skagent` binary entry point.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::io::{self, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context as _, Result, bail};
use clap::Parser as _;
use skagent::cli::{
    AgeCommand, AgeSocketArgs, CheckConfigArgs, Cli, Command, ListArgs, SshCommand,
};
use skagent::config::Config;
use skagent::serve::Activated;
use skagent::{
    batch_tool, client, git_signing, hardening, listing, logging, output, serve, socket,
};
use skagent_age::Recipient;

fn main() -> ExitCode {
    let color = output::color_enabled(
        io::stderr().is_terminal(),
        std::env::var_os("NO_COLOR").as_deref(),
    );
    output::configure(color);
    let cli = Cli::parse();

    match run(cli, color) {
        Ok(code) => code,
        Err(error) => {
            // If stderr itself is gone there is nowhere left to report to;
            // the exit code still signals the failure.
            let _ignored = writeln!(io::stderr(), "{} {error:#}", output::error_label());
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli, color: bool) -> Result<ExitCode> {
    // First, before any secret can enter the process. `skagent age`,
    // `skagent list` and `skagent batch` hold none, and the agent has to be
    // able to see which program asks it. `skagent batch` changes nothing at
    // all: the command it runs would inherit it.
    match cli.command {
        Command::Batch(_) => {}
        Command::New(_)
        | Command::Age(_)
        | Command::Ssh(_)
        | Command::GitSigningKey(_)
        | Command::List(_) => {
            hardening::disable_core_dumps()?;
        }
        Command::Serve(_) | Command::Forget(_) | Command::Load(_) | Command::CheckConfig(_) => {
            hardening::harden_process()?;
        }
    }
    logging::init(&cli.log, color)?;

    // Before the runtime opens descriptors of its own, while the passed
    // sockets are the only unowned ones.
    let activated = match &cli.command {
        Command::Serve(_) => Activated::from_passed(
            skagent_fds::activated_listeners().context("taking over the sockets systemd passed")?,
        )?,
        Command::Forget(_)
        | Command::Load(_)
        | Command::CheckConfig(_)
        | Command::New(_)
        | Command::Age(_)
        | Command::Ssh(_)
        | Command::Batch(_)
        | Command::GitSigningKey(_)
        | Command::List(_) => Activated::default(),
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the tokio runtime")?;
    match cli.command {
        Command::Batch(args) => {
            return runtime.block_on(batch_tool::run(
                &age_socket(args.socket)?,
                (args.lasting, args.files, args.signatures),
                &args.command,
            ));
        }
        Command::Serve(args) => runtime.block_on(serve::run(args, activated)),
        Command::Forget(args) => runtime.block_on(client::forget_pins(&serve::socket_path(args)?)),
        Command::Load(args) => {
            if args.if_connected && !client::security_key_connected()? {
                return writeln!(io::stdout(), "No security key connected, nothing to load.")
                    .context("writing the resident-loading result")
                    .map(|()| ExitCode::SUCCESS);
            }
            let loaded = runtime.block_on(client::load_keys(&serve::socket_path(args.socket)?))?;
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "Loaded {} resident SSH key(s).", loaded.keys)
                .context("writing the resident-loading result")?;
            if loaded.age_identities > 0 {
                writeln!(stdout, "Found {} age identity(ies).", loaded.age_identities)
                    .context("writing the resident-loading result")?;
            }
            if loaded.derived_keys > 0 {
                writeln!(
                    stdout,
                    "Added {} derived SSH key(s) the configuration names.",
                    loaded.derived_keys
                )
                .context("writing the resident-loading result")?;
            }
            Ok(())
        }
        Command::CheckConfig(args) => check_config(&args),
        Command::GitSigningKey(args) => {
            let socket = serve::socket_path(args.socket)?;
            let key = runtime.block_on(git_signing::key_at_hand(&socket, &args.keys))?;
            writeln!(io::stdout(), "{}", git_signing::for_git(&key))
                .context("writing the key for git")
        }
        Command::New(socket) => skagent::wizard::run(&runtime, &age_socket(socket)?),
        Command::Age(args) => age(&runtime, args.command),
        Command::Ssh(args) => ssh(&runtime, args.command),
        Command::List(args) => list(&runtime, args),
    }
    .map(|()| ExitCode::SUCCESS)
}

/// The agent's socket for age requests: `--age-socket`, else next to the
/// default ssh-agent socket.
fn age_socket(args: AgeSocketArgs) -> Result<PathBuf> {
    match args.age_socket {
        Some(path) => Ok(path),
        None => Ok(socket::age_socket_path(&socket::default_socket_path(
            std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        )?)),
    }
}

/// `skagent list`: the listing on stdout, as text or JSON; a hint on stderr
/// when there is nothing to list.
fn list(runtime: &tokio::runtime::Runtime, args: ListArgs) -> Result<()> {
    let listed = runtime.block_on(client::list(&age_socket(args.socket)?))?;
    let mut stdout = io::stdout().lock();
    if args.json {
        serde_json::to_writer_pretty(&mut stdout, &listed).context("writing the listing")?;
        writeln!(stdout).context("writing the listing")?;
    } else {
        // Bold names only where the listing goes to a terminal.
        let color = output::color_enabled(
            io::stdout().is_terminal(),
            std::env::var_os("NO_COLOR").as_deref(),
        );
        output::configure(color);
        let now = listing::unix_at(std::time::SystemTime::now(), std::time::Duration::ZERO);
        let text = listing::render(&listed, now, args.all);
        output::configure(output::color_enabled(
            io::stderr().is_terminal(),
            std::env::var_os("NO_COLOR").as_deref(),
        ));
        write!(stdout, "{text}").context("writing the listing")?;
    }
    if listed.security_keys.is_empty()
        && listed.unbound.ssh_keys.is_empty()
        && listed.unbound.derived_keys.is_empty()
        && listed.unbound.age_identities.is_empty()
    {
        writeln!(
            io::stderr(),
            "No keys and no security key plugged in. `ssh-add` adds a key, `skagent load` loads \
             a security key's."
        )
        .context("writing the hints")?;
    }
    Ok(())
}

/// `skagent ssh`: what the user needs on stdout, hints on stderr.
fn ssh(runtime: &tokio::runtime::Runtime, command: SshCommand) -> Result<()> {
    match command {
        SshCommand::New {
            socket,
            comment,
            key_type,
            policy,
            host,
            host_any_boot,
            create_credential,
        } => {
            let mode = match (host, host_any_boot) {
                (true, _) => skagent::derived::Mode::Host,
                (false, true) => skagent::derived::Mode::HostAnyBoot,
                (false, false) => skagent::derived::Mode::Portable,
            };
            if mode == skagent::derived::Mode::HostAnyBoot {
                // Every time, before anything is asked.
                writeln!(
                    io::stderr(),
                    "{} {}",
                    output::warning_label(),
                    skagent::derived::ANY_BOOT_WARNING
                )
                .context("writing the warning")?;
            }
            let key = skagent::derived::NewKey {
                mode,
                key_type,
                policy,
                comment,
                create_credential,
                permit: None,
            };
            let line = match runtime.block_on(client::ssh_new(&age_socket(socket)?, &key))? {
                Ok(line) => line,
                Err(skagent::derived::NotMade::NoSecureBoot) => bail!(
                    "This machine doesn't boot with Secure Boot, or its firmware measures nothing \
                     into the TPM (the agent's log says which), so nothing was made: a key made \
                     with --host is bound to the machine's Secure Boot state, which means \
                     nothing without it. Turn Secure Boot on, or make a key that any boot of \
                     this machine derives with --host-any-boot (whoever boots it \
                     otherwise, from a USB stick say, derives that key with the security key and \
                     its PIN), or a portable key without either."
                ),
                Err(skagent::derived::NotMade::NoCredential(missing)) => bail!(
                    "{} holds no credential SSH keys are derived from, so nothing was made. \
                     `skagent ssh new --create-credential` creates one on it, with one more \
                     touch: once on each security key, for its first key.",
                    skagent::display::plain(
                        &missing.security_key,
                        skagent::display::MAX_COMMENT_CHARS
                    )
                ),
            };
            writeln!(io::stdout(), "{line}").context("writing the new key's public key line")?;
            writeln!(
                io::stderr(),
                "Derived an SSH key. Put the line above into `authorized_keys`; ssh finds the \
                 key in the agent.\nIts comment starts with the key's recovery descriptor: keep it \
                 with the line."
            )
            .context("writing the hints")
        }
        SshCommand::List { socket, removed } => ssh_list(runtime, socket, removed),
        SshCommand::Unlock { socket, key } => {
            let reply =
                runtime.block_on(client::ssh_unlock(&age_socket(socket)?, key.as_deref()))?;
            let lasts = skagent::display::about(reply.seconds);
            let said = if reply.now {
                format!(
                    "Unlocked: signs logins without a touch for up to {lasts}, until a lock, sleep \
                     or skagent forget ends it (or an unplug, unless the key is unlocked-detached)."
                )
            } else {
                format!("Unlocked already, for up to {lasts} more.")
            };
            writeln!(io::stdout(), "{said}").context("writing what was unlocked")
        }
        SshCommand::Recover { socket, key } => {
            let Ok(line) = runtime.block_on(client::ssh_recover(&age_socket(socket)?, &key))?
            else {
                bail!(
                    "This machine doesn't boot with Secure Boot, or its firmware measures nothing \
                     into the TPM (the agent's log says which), so nothing was recovered: a key \
                     made with --host is bound to the Secure Boot state it was made in, and \
                     derived only in it."
                );
            };
            writeln!(io::stdout(), "{line}").context("writing the key's public key line")?;
            writeln!(io::stderr(), "The key is back; ssh finds it in the agent.")
                .context("writing the hints")
        }
    }
}

/// `skagent ssh list`: the key lines on stdout, a hint on stderr.
fn ssh_list(runtime: &tokio::runtime::Runtime, socket: AgeSocketArgs, removed: bool) -> Result<()> {
    let listed = runtime.block_on(client::list(&age_socket(socket)?))?;
    let known: Vec<&listing::DerivedKey> = listed
        .security_keys
        .iter()
        .flat_map(|security_key| &security_key.keys.derived_keys)
        .chain(&listed.unbound.derived_keys)
        .collect();
    let shown: Vec<&listing::DerivedKey> = if removed {
        listed.removed.iter().collect()
    } else {
        known.clone()
    };
    let mut stdout = io::stdout().lock();
    for key in shown {
        // Printed whole, to be pasted: only what is one key line.
        match skagent::derived::check_line(&key.line) {
            Ok(()) => writeln!(stdout, "{}", key.line).context("writing a key line")?,
            Err(error) => writeln!(
                io::stderr(),
                "skipping {}: {error:#}",
                skagent::display::plain(&key.fingerprint, 80)
            )
            .context("writing the hints")?,
        }
    }
    let hint = match (removed, known.is_empty(), listed.removed.len()) {
        (false, true, 0) => Some("No derived SSH keys. `skagent ssh new` makes one.".to_owned()),
        (false, _, 0) | (true, _, _) => None,
        (false, _, count) => Some(format!(
            "{count} removed: `skagent ssh list --removed` shows them, `skagent ssh recover` \
             brings one back."
        )),
    };
    if let Some(hint) = hint {
        writeln!(io::stderr(), "{hint}").context("writing the hints")?;
    }
    Ok(())
}

/// `skagent age`: what the user needs on stdout, hints on stderr.
fn age(runtime: &tokio::runtime::Runtime, command: AgeCommand) -> Result<()> {
    let mut stdout = io::stdout().lock();
    match command {
        AgeCommand::New { socket, another } => {
            let made = runtime.block_on(client::age_new(&age_socket(socket)?, another))?;
            writeln!(stdout, "{}", made.recipient)
                .context("writing the new identity's recipient")?;
            let what = if made.finished {
                "The security key held an age identity this machine had no recipient for (a \
                 missed touch leaves one, or it was made elsewhere): its recipient is above, and \
                 nothing was created."
            } else {
                "Created an age identity."
            };
            writeln!(
                io::stderr(),
                "{what} Encrypt to the recipient above with `age -r`.\n\
                 `skagent age identity > FILE` writes the identity file for `age -d -i FILE`.\n\
                 The key exists on this security key only: give every file a second recipient."
            )
            .context("writing the hints")
        }
        AgeCommand::List(socket) => {
            let identities = runtime.block_on(client::age_list(&age_socket(socket)?))?;
            let unknown = identities
                .iter()
                .filter(|identity| identity.is_none())
                .count();
            for recipient in identities.iter().flatten() {
                writeln!(stdout, "{recipient}").context("writing a recipient")?;
            }
            if unknown > 0 {
                writeln!(
                    io::stderr(),
                    "{unknown} more identity(ies) whose recipient skagent hasn't derived on this \
                     machine yet: decrypt a file with one, and it is listed."
                )
                .context("writing the hints")?;
            }
            if identities.is_empty() {
                writeln!(
                    io::stderr(),
                    "No age identities known. `skagent load` finds the ones on a security key, \
                     `skagent age new` creates one."
                )
                .context("writing the hints")?;
            }
            Ok(())
        }
        AgeCommand::Identity {
            socket,
            any,
            short,
            recipients,
        } => {
            let given: Vec<Recipient> = recipients
                .iter()
                .map(|recipient| recipient.parse())
                .collect::<Result<_>>()?;
            let file = if given.is_empty() {
                let identities = runtime.block_on(client::age_list(&age_socket(socket)?))?;
                let unknown = identities
                    .iter()
                    .filter(|identity| identity.is_none())
                    .count();
                let known: Vec<Recipient> = identities.into_iter().flatten().collect();
                if any && unknown > 0 {
                    writeln!(
                        io::stderr(),
                        "{unknown} age identity(ies) aren't named: their recipients aren't known \
                         on this machine until something was decrypted with them."
                    )
                    .context("writing the hint")?;
                }
                match (known.as_slice(), any || short) {
                    ([], _) => bail!(
                        "skagent knows no age identity with its recipient yet; pass the \
                         recipient (age1pq1…)"
                    ),
                    ([only], false) => client::identity_file(only),
                    (_, false) => bail!(
                        "skagent knows several age identities; pass the recipients of those you \
                         mean (`skagent age list` prints them), or --any for all of them"
                    ),
                    (_, true) => client::any_of_identity_file(&known, short)?,
                }
            } else if let ([only], false) = (given.as_slice(), short) {
                client::identity_file(only)
            } else {
                client::any_of_identity_file(&given, short)?
            };
            write!(stdout, "{file}").context("writing the identity file")
        }
    }
}

/// `skagent check-config`: the skipped settings on stderr, a verdict on
/// stdout.
fn check_config(args: &CheckConfigArgs) -> Result<()> {
    let (path, required) = serve::config_path(args.config.as_deref())?;
    if !required && !path.exists() {
        return writeln!(
            io::stdout(),
            "No configuration at {}; skagent uses its defaults.",
            path.display()
        )
        .context("writing the check's result");
    }
    let config = Config::load(&path, true)?;
    let mut stderr = io::stderr().lock();
    for warning in config.warnings() {
        writeln!(stderr, "{} {warning}", output::warning_label())
            .context("writing a skipped setting")?;
    }
    anyhow::ensure!(
        config.warnings().is_empty(),
        "skagent would skip {} setting(s) in {}",
        config.warnings().len(),
        path.display()
    );
    writeln!(io::stdout(), "{} is fine.", path.display()).context("writing the check's result")
}
