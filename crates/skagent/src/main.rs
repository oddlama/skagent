//! `skagent` binary entry point.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::io::{self, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context as _, Result, bail};
use clap::Parser as _;
use skagent::cli::{AgeCommand, CheckConfigArgs, Cli, Command, SshCommand, SshType, StatusArgs};
use skagent::config::Config;
use skagent::serve::Activated;
use skagent::{batch_tool, client, git_signing, hardening, listing, logging, output, serve};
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

fn write_load(loaded: client::Loaded, json: bool) -> Result<()> {
    let mut stdout = io::stdout().lock();
    if json {
        let counts = serde_json::json!({"resident_keys": loaded.keys, "age_identities": loaded.age_identities, "derived_keys": loaded.derived_keys});
        writeln!(stdout, "{counts}")?;
    } else {
        let suffix = |count| if count == 1 { "" } else { "s" };
        writeln!(
            stdout,
            "Loaded {} resident SSH key{}.",
            loaded.keys,
            suffix(loaded.keys)
        )?;
        match loaded.age_identities {
            0 => {}
            1 => writeln!(stdout, "Found 1 age identity.")?,
            count => writeln!(stdout, "Found {count} age identities.")?,
        }
        if loaded.derived_keys > 0 {
            writeln!(
                stdout,
                "Added {} derived SSH key{} the configuration names.",
                loaded.derived_keys,
                suffix(loaded.derived_keys)
            )?;
        }
    }
    Ok(())
}

fn run(cli: Cli, color: bool) -> Result<ExitCode> {
    // First, before any secret can enter the process. `skagent age`,
    // `skagent status` and `skagent batch` hold none, and the agent has to be
    // able to see which program asks it. `skagent batch` changes nothing at
    // all: the command it runs would inherit it.
    match cli.command {
        Command::Batch(_) => {}
        Command::New
        | Command::Forget
        | Command::Load(_)
        | Command::Devices { .. }
        | Command::Age(_)
        | Command::Ssh(_)
        | Command::GitSigningKey(_)
        | Command::Status(_) => {
            hardening::disable_core_dumps()?;
        }
        Command::Serve(_) | Command::CheckConfig(_) => {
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
        Command::Forget
        | Command::Load(_)
        | Command::Devices { .. }
        | Command::CheckConfig(_)
        | Command::New
        | Command::Age(_)
        | Command::Ssh(_)
        | Command::Batch(_)
        | Command::GitSigningKey(_)
        | Command::Status(_) => Activated::default(),
    };
    let instance = &cli.instance;
    let socket = || control_socket(instance);
    let runtime = skagent::state_files::runtime_builder()
        .build()
        .context("starting the tokio runtime")?;
    match cli.command {
        Command::Batch(args) => {
            return runtime.block_on(batch_tool::run(
                instance,
                args.lasting,
                args.files,
                args.signatures,
                &args.command,
            ));
        }
        Command::Serve(args) => runtime.block_on(serve::run(instance, args, activated)),
        Command::Forget => runtime.block_on(client::forget_pins(&socket()?)),
        Command::Load(args) => {
            if args.if_connected && !client::security_key_connected()? {
                let skipped = if args.json {
                    "null"
                } else {
                    "No security key connected, nothing to load."
                };
                return writeln!(io::stdout(), "{skipped}")
                    .context("writing the resident-loading result")
                    .map(|()| ExitCode::SUCCESS);
            }
            let loaded = runtime.block_on(client::load_keys(&socket()?))?;
            write_load(loaded, args.json).context("writing the resident-loading result")
        }
        Command::Devices { json } => {
            let devices = runtime.block_on(skagent::devices::list(&socket()?))?;
            skagent::devices::write(&mut io::stdout().lock(), &devices, json)
        }
        Command::CheckConfig(args) => check_config(&args),
        Command::GitSigningKey(args) => {
            let socket = socket()?;
            let key = runtime.block_on(git_signing::key_at_hand(&socket, &args.keys))?;
            writeln!(io::stdout(), "{}", git_signing::for_git(&key)?)
                .context("writing the key for git")
        }
        Command::New => skagent::wizard::run(&runtime, &socket()?, instance),
        Command::Age(args) => age(&runtime, instance, args.command),
        Command::Ssh(args) => ssh(&runtime, instance, args.command),
        Command::Status(args) => status(&runtime, instance, &args),
    }
    .map(|()| ExitCode::SUCCESS)
}

fn control_socket(instance: &skagent_control::Instance) -> Result<PathBuf> {
    Ok(instance
        .sockets(std::env::var_os("XDG_RUNTIME_DIR").as_deref())?
        .control)
}

/// `skagent status`: the listing on stdout, as text or JSON; a hint on stderr
/// when there is nothing to list.
fn status(
    runtime: &tokio::runtime::Runtime,
    instance: &skagent_control::Instance,
    args: &StatusArgs,
) -> Result<()> {
    let listed = runtime.block_on(client::list(&control_socket(instance)?))?;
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
    if listed.stores.ssh.warning().is_none()
        && listed.stores.keys.warning().is_none()
        && listed.removed.is_empty()
        && listed.security_keys.is_empty()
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

fn derive_new(
    runtime: &tokio::runtime::Runtime,
    instance: &skagent_control::Instance,
    key: &skagent::derived::control::NewKey,
) -> Result<()> {
    if let Some(warning) = key.mode.creation_warning() {
        writeln!(io::stderr(), "{} {warning}", output::warning_label())
            .context("writing the per-host warning")?;
    }
    let line = match runtime.block_on(client::ssh_new(&control_socket(instance)?, key))? {
        Ok(line) => line,
        Err(skagent::derived::control::NotMade::Boot(reason)) => bail!(
            "{reason}. Nothing was made: --host-secure-boot requires verified Secure Boot \
             and a measured PCR. Check the firmware settings and access to EFI variables."
        ),
        Err(skagent::derived::control::NotMade::NoCredential(missing)) => bail!(
            "{} holds no credential SSH keys are derived from, so nothing was made. \
             To create one on this security key, repeat the same command with \
             `--create-credential` added. This takes one extra touch.",
            skagent_core::display::plain(
                &missing.security_key,
                skagent_core::display::MAX_COMMENT_CHARS
            )
        ),
    };
    let named = skagent::wizard::selected(instance);
    writeln!(io::stdout(), "{line}").with_context(|| {
        format!(
            "key created but could not write the public line; run `{} ssh list`",
            skagent::wizard::client_command(named)
        )
    })?;
    writeln!(
        io::stderr(),
        "{}\n{}\n{}",
        skagent::wizard::enrollment(key.mode, named),
        key.mode.backup_advice(),
        skagent::wizard::trial(key.key_type, named)
    )
    .context("writing the hints")
}

/// `skagent ssh`: what the user needs on stdout, hints on stderr.
fn ssh(
    runtime: &tokio::runtime::Runtime,
    instance: &skagent_control::Instance,
    command: SshCommand,
) -> Result<()> {
    match command {
        SshCommand::New {
            comment,
            key_type: SshType::Resident,
            application,
            policy,
            host_secure_boot,
            host_any_boot,
            create_credential,
        } => {
            if comment.is_some()
                || policy.is_some()
                || host_secure_boot
                || host_any_boot
                || create_credential
            {
                bail!(
                    "--type ed25519-sk signs on the security key; use --application ssh:NAME, not --comment, --policy, --host-* or --create-credential"
                );
            }
            let application = application.map_or_else(|| "ssh:".parse(), Ok)?;
            let named = skagent::wizard::selected(instance);
            let line =
                runtime.block_on(client::ssh_enroll(&control_socket(instance)?, &application))?;
            skagent::wizard::write_resident(&line, named)?;
            writeln!(
                io::stderr(),
                "{}\n{}",
                skagent::wizard::resident_advice(named),
                skagent::wizard::resident_trial(named)
            )
            .context("writing the resident SSH key hints")
        }
        SshCommand::New {
            comment,
            key_type: SshType::Derived(key_type),
            application,
            policy,
            host_secure_boot,
            host_any_boot,
            create_credential,
        } => {
            if application.is_some() {
                bail!("--application requires --type ed25519-sk");
            }
            let mode = match (host_secure_boot, host_any_boot) {
                (true, _) => skagent::derived::descriptor::Mode::Host,
                (false, true) => skagent::derived::descriptor::Mode::HostAnyBoot,
                (false, false) => skagent::derived::descriptor::Mode::Portable,
            };
            derive_new(
                runtime,
                instance,
                &skagent::derived::control::NewKey {
                    mode,
                    key_type,
                    policy: policy.unwrap_or(skagent::derived::descriptor::Policy::Touch),
                    comment,
                    create_credential,
                    permit: None,
                },
            )
        }
        SshCommand::CheckHost => check_host(instance),
        SshCommand::List { removed } => ssh_list(runtime, instance, removed),
        SshCommand::Export { file } => {
            let listing = runtime.block_on(client::list(&control_socket(instance)?))?;
            let count = skagent::derived::export::save(&listing, &file)?;
            writeln!(io::stderr(), "Saved {count} public recovery records (including removed keys). Keep an independent login and back up your configuration separately.").context("writing the recovery reminder")
        }
        SshCommand::Unlock { key } => {
            let reply = runtime.block_on(client::ssh_unlock(
                &control_socket(instance)?,
                key.as_deref(),
            ))?;
            let lasts = skagent_core::display::about(reply.seconds);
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
        SshCommand::Recover { key } => {
            let line = runtime
                .block_on(client::ssh_recover(&control_socket(instance)?, &key))
                .context("recovering the SSH key")?;
            writeln!(io::stdout(), "{line}").context("writing the key's public key line")?;
            writeln!(
                io::stderr(),
                "The agent lists this key. Test it before relying on it."
            )
            .context("writing the hints")
        }
    }
}

fn check_host(instance: &skagent_control::Instance) -> Result<()> {
    let file = instance
        .state(
            std::env::var_os("XDG_STATE_HOME").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )?
        .join(skagent::derived::store::DEFAULT_SSH_NAME);
    let report = skagent::derived::host_check::HostCheck::observe().report(&file)?;
    write!(io::stdout(), "{report}").context("writing the per-host check")
}

/// `skagent ssh list`: the key lines on stdout, a hint on stderr.
fn ssh_list(
    runtime: &tokio::runtime::Runtime,
    instance: &skagent_control::Instance,
    removed: bool,
) -> Result<()> {
    let listed = runtime.block_on(client::list(&control_socket(instance)?))?;
    if let Some(problem) = listed.stores.ssh.warning() {
        bail!("cannot list a reliable recovery inventory: ssh.toml is {problem}");
    }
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
        match skagent::derived::descriptor::check_line(&key.line) {
            Ok(()) => writeln!(stdout, "{}", key.line).context("writing a key line")?,
            Err(error) => writeln!(
                io::stderr(),
                "skipping {}: {error:#}",
                skagent_core::display::plain(&key.fingerprint, 80)
            )
            .context("writing the hints")?,
        }
    }
    let client = skagent::wizard::client_command(skagent::wizard::selected(instance));
    let hint = match (removed, known.is_empty(), listed.removed.len()) {
        (false, true, 0) => Some(format!(
            "No derived SSH keys. `{client} ssh new` makes one."
        )),
        (false, _, 0) | (true, _, _) => None,
        (false, _, count) => Some(format!(
            "{count} removed: `{client} ssh list --removed` shows them, `{client} ssh recover` \
             brings one back."
        )),
    };
    if let Some(hint) = hint {
        writeln!(io::stderr(), "{hint}").context("writing the hints")?;
    }
    Ok(())
}

/// `skagent age`: what the user needs on stdout, hints on stderr.
fn age(
    runtime: &tokio::runtime::Runtime,
    instance: &skagent_control::Instance,
    command: AgeCommand,
) -> Result<()> {
    let mut stdout = io::stdout().lock();
    let named = skagent::wizard::selected(instance);
    let client = skagent::wizard::client_command(named);
    match command {
        AgeCommand::New { another } => {
            let made = runtime.block_on(client::age_new(&control_socket(instance)?, another))?;
            writeln!(stdout, "{}", made.recipient).with_context(|| {
                format!("writing the recipient; run `{client} age list` to see it again")
            })?;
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
                 {}\n\
                 The key exists on this security key only: give every file a second recipient.",
                skagent::wizard::age_trial(named)
            )
            .context("writing the hints")
        }
        AgeCommand::List => {
            let identities = runtime.block_on(client::age_list(&control_socket(instance)?))?;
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
                    "{unknown} more {} without a known recipient on this machine. Decrypt a file with one to list it.",
                    if unknown == 1 { "identity" } else { "identities" }
                )
                .context("writing the hints")?;
            }
            if identities.is_empty() {
                writeln!(
                    io::stderr(),
                    "No age identities known. `{client} load` finds the ones on a security key, \
                     `{client} age new` creates one."
                )
                .context("writing the hints")?;
            }
            Ok(())
        }
        AgeCommand::Identity {
            any,
            short,
            recipients,
        } => {
            let given: Vec<Recipient> = recipients
                .iter()
                .map(|recipient| recipient.parse())
                .collect::<Result<_>>()?;
            let file = if given.is_empty() {
                let identities = runtime.block_on(client::age_list(&control_socket(instance)?))?;
                let unknown = identities
                    .iter()
                    .filter(|identity| identity.is_none())
                    .count();
                let known: Vec<Recipient> = identities.into_iter().flatten().collect();
                if any && unknown > 0 {
                    writeln!(
                        io::stderr(),
                        "Omitted {unknown} age {} without a known recipient on this machine. Decrypt a file with one to include it.",
                        if unknown == 1 { "identity" } else { "identities" }
                    )
                    .context("writing the hint")?;
                }
                match (known.as_slice(), any) {
                    ([], _) => bail!(
                        "skagent knows no age identity with its recipient yet; pass the \
                         recipient (age1pq1…)"
                    ),
                    ([only], false) => {
                        client::any_of_identity_file(std::slice::from_ref(only), short)?
                    }
                    (_, false) => bail!(
                        "skagent knows several age identities; pass the recipients of those you \
                         mean (`{client} age list` prints them), or --any for all of them"
                    ),
                    (_, true) => client::any_of_identity_file(&known, short)?,
                }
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
    let Some(config) = Config::read(&path, required)? else {
        return writeln!(
            io::stdout(),
            "No configuration at {}; skagent uses its defaults.",
            path.display()
        )
        .context("writing the check's result");
    };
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
