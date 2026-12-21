//! Command line interface.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};

use skagent_core::pin_cache::{KeyPinPolicy, KeySelector};

/// ssh-agent for FIDO2 (sk) keys: caches the PIN, still requires a touch per signature.
#[derive(Debug, Parser)]
#[command(name = "skagent", version, about)]
pub struct Cli {
    /// Log filter in `tracing` env-filter syntax, e.g. `info` or `skagent=debug`.
    ///
    /// Debug and trace output of the ssh-agent protocol library is always
    /// suppressed, because it contains key handles and lock passphrases.
    /// The default leaves out tss-esapi's notes on opening and closing the
    /// TPM, which come with every use of a per-host key.
    #[arg(
        long,
        env = "SKAGENT_LOG",
        default_value = "info,tss_esapi=warn",
        global = true
    )]
    pub log: String,

    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Serve the ssh-agent protocol on a unix socket until SIGINT or SIGTERM.
    Serve(ServeArgs),
    /// Drop all cached PINs of a running agent; the keys stay loaded. Meant
    /// for screen lockers, e.g. `swayidle lock 'skagent forget; swaylock'`.
    Forget(SocketArgs),
    /// Load resident Ed25519 SSH keys from one security key. With multiple
    /// devices, touch the one to load. The running agent asks for its PIN.
    Load(LoadArgs),
    /// Check the configuration file: fails if `serve` would refuse it or
    /// skip any of its settings, and says which.
    CheckConfig(CheckConfigArgs),
    /// Make an SSH key or an age identity, asked step by step on a terminal:
    /// the same as `skagent ssh new` and `skagent age new` without knowing
    /// their options. It ends with the command that does the same.
    New(AgeSocketArgs),
    /// age identities: keys on security keys that decrypt age files. Files
    /// are encrypted to an identity's recipient with stock age, and decrypted
    /// through `age-plugin-skagent`, which asks the running agent.
    Age(AgeArgs),
    /// SSH keys derived from a security key: plain `ssh-ed25519` keys, or
    /// post-quantum `ssh-mldsa44-ed25519` ones, whose private key the agent
    /// derives from the security key's answer for every signature, with the
    /// PIN and a touch.
    Ssh(SshArgs),
    /// Run a command whose age decryptions and SSH signatures take one
    /// touch for each key: the first file its processes decrypt through
    /// `age-plugin-skagent`, and the first signature with a key whose
    /// settings allow it, take the PIN and a touch, the following ones
    /// neither, until the command is done or the time is up. E.g.
    /// `skagent batch -- agenix rekey`.
    Batch(BatchArgs),
    /// Print the key git should sign with: the first of `skagent.signingKey`
    /// in git's configuration whose security key is plugged in, waiting for
    /// one if none is. For `git config gpg.ssh.defaultKeyCommand`.
    GitSigningKey(GitSigningKeyArgs),
    /// List the keys the running agent holds, under the security keys that
    /// hold them: each security key's name, serial and pairing (what
    /// `[security-keys.…]` in the configuration takes), whether it is
    /// plugged in, and for each key whether its PIN is cached and for how
    /// long.
    List(ListArgs),
}

/// Arguments of `skagent list`.
#[derive(Debug, Args)]
pub struct ListArgs {
    /// Where the agent listens for age requests, which `skagent list` asks.
    #[command(flatten)]
    pub socket: AgeSocketArgs,

    /// Print age identities by their whole recipients, about 2000
    /// characters each, rather than by their hashes.
    #[arg(long)]
    pub all: bool,

    /// Print JSON instead: the same listing, times as Unix seconds, age
    /// identities by their recipients and hashes both.
    #[arg(long, conflicts_with = "all")]
    pub json: bool,
}

/// Arguments of `skagent git-signing-key`.
#[derive(Debug, Args)]
pub struct GitSigningKeyArgs {
    /// Where the agent listens.
    #[command(flatten)]
    pub socket: SocketArgs,

    /// The keys to choose from, in order: `key::<public key>`, a public key,
    /// a fingerprint (`SHA256:…`) or a `.pub` file. Without them, the values
    /// of `skagent.signingKey` in git's configuration.
    #[arg(value_name = "KEY")]
    pub keys: Vec<String>,
}

/// Arguments of `skagent batch`.
#[derive(Debug, Args)]
pub struct BatchArgs {
    /// Where the agent listens for age requests.
    #[command(flatten)]
    pub socket: AgeSocketArgs,

    /// How long the batch lasts at most, e.g. `5m`. Never longer than the
    /// agent allows (`skagent serve --batch-lifetime`), which is also what
    /// it lasts without this.
    #[arg(long = "for", value_name = "DURATION", value_parser = parse_batch_duration)]
    pub lasting: Option<Duration>,

    /// How many files the batch decrypts at most, the first one (which
    /// takes the touch) included. The prompt says so; the command's further
    /// decryptions are refused. With a number for files alone, signatures
    /// aren't the batch's: each takes a touch.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    pub files: Option<u32>,

    /// How many SSH signatures the batch makes at most, the first of each
    /// key (which takes the touch) included. The prompt says so; the
    /// command's further signatures are refused. With a number for
    /// signatures alone, decryptions aren't the batch's: each takes a
    /// touch.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    pub signatures: Option<u32>,

    /// The command to run, with its arguments.
    #[arg(
        required = true,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "COMMAND"
    )]
    pub command: Vec<OsString>,
}

/// Arguments of `skagent age`.
#[derive(Debug, Args)]
pub struct AgeArgs {
    /// What to do.
    #[command(subcommand)]
    pub command: AgeCommand,
}

/// Arguments of `skagent ssh`.
#[derive(Debug, Args)]
pub struct SshArgs {
    /// What to do.
    #[command(subcommand)]
    pub command: SshCommand,
}

/// `skagent ssh` subcommands.
#[derive(Debug, Subcommand)]
pub enum SshCommand {
    /// Derive a new SSH key from a security key and print its public key
    /// line, for `authorized_keys`. Portable unless one of the two host
    /// options is named. The agent asks for the PIN and the security key
    /// needs a touch. Keep the complete line, including its comment.
    // Otherwise clap's spelling correction suggests --host-any-boot for
    // the old --host, silently dropping the policy the user meant.
    #[command(arg(clap::Arg::new("host").long("host").hide(true)
        .action(clap::ArgAction::SetTrue)
        .value_parser(clap::builder::UnknownArgumentValueParser::suggest(
            "--host was renamed to --host-secure-boot (same PCR 7 policy)"
        ))))]
    New {
        /// Where the agent listens for skagent's own programs.
        #[command(flatten)]
        socket: AgeSocketArgs,

        /// A comment of yours, after the descriptor.
        #[arg(long)]
        comment: Option<String>,

        /// The key's type, which is part of the key: `ed25519`
        /// (`ssh-ed25519`, which every server takes) or `mldsa44-ed25519`
        /// (`ssh-mldsa44-ed25519`, post-quantum, which OpenSSH 10.6 takes).
        #[arg(long = "type", value_name = "TYPE", default_value = "ed25519", value_parser = parse_key_type)]
        key_type: skagent_core::seed::KeyType,

        /// What the key may do, which is part of the key: `touch` (a touch
        /// for every signature), `unlocked` (the first use unlocks it, and
        /// it signs logins without a touch until the unlock ends: its time,
        /// a lock, sleep, `skagent forget`, or the security key unplugged)
        /// or `unlocked-detached` (the same, but not ended when the
        /// security key is unplugged).
        #[arg(long, default_value = "touch", value_parser = parse_policy)]
        policy: crate::derived::descriptor::Policy,

        /// Require this TPM and today's Secure Boot measurements (PCR 7).
        /// Another OS may match. Secure Boot updates or a TPM clear can
        /// permanently cost you access. Keep an independent way in.
        #[arg(long)]
        host_secure_boot: bool,

        /// Require this TPM, however the machine boots. Survives Secure
        /// Boot changes, not a TPM clear. Another OS can use the same TPM
        /// with your security key and PIN.
        #[arg(long, conflicts_with = "host_secure_boot")]
        host_any_boot: bool,

        /// Create the credential SSH keys are derived from if the security
        /// key holds none: the first key on each security key, one more
        /// touch. Without it, a security key without the credential makes
        /// nothing, so that plugging in another key than meant changes
        /// nothing on it.
        #[arg(long)]
        create_credential: bool,
    },
    /// Show TPM access, Secure Boot and SHA-256 PCR 7, and compare the
    /// per-host keys in ssh.toml. Read-only; no agent, PIN or touch.
    CheckHost,
    /// Bring back a derived key and print its public key line: one that was
    /// removed (`ssh-add -d`, `-D`), which the agent remembers, or one this
    /// machine never knew, derived again from its security key with the
    /// PIN and a touch. Use the complete public key line, including its
    /// descriptor. A descriptor alone works for a portable key or one
    /// already recorded here (including in the configuration).
    Recover {
        /// Where the agent listens for skagent's own programs.
        #[command(flatten)]
        socket: AgeSocketArgs,

        /// `skagent:v1:…`, or the key's public key line.
        key: String,
    },
    /// Print the public key line of every derived key the agent knows, for
    /// `authorized_keys`. `skagent list` shows them with their state.
    List {
        /// Where the agent listens for skagent's own programs.
        #[command(flatten)]
        socket: AgeSocketArgs,

        /// The keys that were removed instead, which `skagent ssh recover`
        /// brings back.
        #[arg(long)]
        removed: bool,
    },
    /// Unlock a derived key of the policy `unlocked` or `unlocked-detached`
    /// ahead of its first use: the agent asks for the PIN (or, with the PIN
    /// cached, to confirm) on a prompt that says what the unlock grants,
    /// then the key wants a touch. It then signs logins from this machine
    /// without a touch until the unlock ends: its time, a lock, sleep,
    /// `skagent forget`, or (unless detached) the security key unplugged.
    Unlock {
        /// Where the agent listens for skagent's own programs.
        #[command(flatten)]
        socket: AgeSocketArgs,

        /// The key: its fingerprint (`SHA256:…`), its descriptor or its
        /// public key line. Without it, the one key that unlocks.
        key: Option<String>,
    },
}

/// `skagent age` subcommands.
#[derive(Debug, Subcommand)]
pub enum AgeCommand {
    /// Create an age identity on a security key and print its recipient.
    /// The running agent asks for the PIN; the key then wants two touches,
    /// one to create the credential and one to read the recipient.
    New {
        /// Where the agent listens for age requests.
        #[command(flatten)]
        socket: AgeSocketArgs,

        /// Also on a security key that holds an age identity already.
        #[arg(long)]
        another: bool,
    },
    /// Print the recipients of the age identities the agent knows.
    List(AgeSocketArgs),
    /// Print an identity file for `age -d -i`. It holds no secret: it names
    /// the identity by its recipient, which makes it usable for encrypting
    /// too. With several recipients, or `--any`, it names several keys:
    /// age decrypts with whichever of them is plugged in.
    Identity {
        /// Where the agent listens for age requests. Not needed with
        /// recipients.
        #[command(flatten)]
        socket: AgeSocketArgs,

        /// Name every identity the agent knows the recipient of, in its
        /// order: decrypt with any of them.
        #[arg(long, conflicts_with = "recipients")]
        any: bool,

        /// Name the keys by short hashes instead of their recipients: a line
        /// of about 30 characters a key instead of 2000. `age -e -i` can't
        /// encrypt to such a line; encrypt to the recipients with `age -r`.
        #[arg(long)]
        short: bool,

        /// The recipients (`age1pq1…`), in the order to try their keys.
        /// Without them: the one identity the agent knows.
        #[arg(value_name = "RECIPIENT")]
        recipients: Vec<String>,
    },
}

/// Where the agent's socket for age requests is.
#[derive(Debug, Args)]
pub struct AgeSocketArgs {
    /// Path of the socket for age requests. Defaults to
    /// `$XDG_RUNTIME_DIR/skagent-age.sock`.
    #[arg(long, env = "SKAGENT_AGE_SOCKET")]
    pub age_socket: Option<PathBuf>,
}

/// Arguments of `skagent check-config`.
#[derive(Debug, Args)]
pub struct CheckConfigArgs {
    /// The file to check. Defaults to `$XDG_CONFIG_HOME/skagent/config.toml`;
    /// a file given here must exist.
    #[arg(long, env = "SKAGENT_CONFIG")]
    pub config: Option<PathBuf>,
}

/// Arguments of `skagent load`.
#[derive(Debug, Args)]
pub struct LoadArgs {
    /// Where the agent is.
    #[command(flatten)]
    pub socket: SocketArgs,

    /// Succeed without loading anything if no security key is connected,
    /// e.g. when loading at login.
    #[arg(long)]
    pub if_connected: bool,
}

/// Where the agent socket is.
#[derive(Debug, Args)]
pub struct SocketArgs {
    /// Path of the agent socket. Defaults to `$XDG_RUNTIME_DIR/skagent.sock`.
    #[arg(long, env = "SKAGENT_SOCKET")]
    pub socket: Option<PathBuf>,
}

/// Arguments of `skagent serve`.
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Where to listen.
    #[command(flatten)]
    pub socket: SocketArgs,

    /// Where to listen for age requests (`skagent age`, `age-plugin-skagent`).
    /// Defaults to the ssh-agent socket's path with `-age` in its name:
    /// `$XDG_RUNTIME_DIR/skagent-age.sock`.
    #[arg(long, env = "SKAGENT_AGE_SOCKET")]
    pub age_socket: Option<PathBuf>,

    /// Configuration file: emoji and labels for SSH keys, names for YubiKeys.
    /// Defaults to `$XDG_CONFIG_HOME/skagent/config.toml`, which may be
    /// missing; a file given here must exist.
    #[arg(long, env = "SKAGENT_CONFIG")]
    pub config: Option<PathBuf>,

    /// pinentry program that asks for PINs (the default prompt).
    #[arg(long, default_value = "pinentry", conflicts_with = "askpass")]
    pub pinentry: PathBuf,

    /// Ask for PINs with this askpass program instead of pinentry, like
    /// OpenSSH's `SSH_ASKPASS`: it gets the prompt as its argument and prints
    /// the PIN.
    #[arg(long)]
    pub askpass: Option<PathBuf>,

    /// Show prompts in skagent's own popup program (e.g. `skagent-pinentry`)
    /// instead: device selection, PIN, touch and the result in one window,
    /// one request at a time. Replaces the touch notifications.
    #[arg(long, conflicts_with_all = ["askpass", "pinentry"])]
    pub popup: Option<PathBuf>,

    /// How long a PIN stays cached after it was entered, e.g. `8h`, `30m`,
    /// `90s`. Using the PIN doesn't extend it. `0` disables caching.
    #[arg(long, value_parser = parse_duration, default_value = "8h")]
    pub pin_lifetime: Duration,

    /// Also drop a cached PIN that wasn't used for this long, e.g. `1h`.
    /// `0` means no idle timeout, the default.
    #[arg(long, value_parser = parse_duration)]
    pub pin_idle: Option<Duration>,

    /// Cache the PINs of some keys differently, e.g.
    /// `application=ssh:personal,lifetime=1h,idle=15m` or
    /// `fingerprint=SHA256:...,lifetime=0`. One selector (`application` or
    /// `fingerprint`, as `ssh-add -l` shows it) and `lifetime` and/or `idle`;
    /// `0` means no caching or no idle timeout. Repeatable, the first rule
    /// matching a key wins.
    #[arg(long = "pin-policy", value_name = "RULE", value_parser = parse_pin_policy)]
    pub pin_policies: Vec<KeyPinPolicy>,

    /// Where cached PINs and other secrets live. `memfd-secret` uses
    /// `memfd_secret(2)` memory, which is also removed from the kernel's direct
    /// map; the system can't hibernate while any exists.
    #[arg(long, value_enum, default_value_t = SecretMemory::Locked)]
    pub secret_memory: SecretMemory,

    /// Don't show a desktop notification while a security key waits for a
    /// touch (`org.freedesktop.Notifications` on the session bus).
    #[arg(long)]
    pub no_touch_notification: bool,

    /// How long a request waits for its security key to be plugged in, e.g.
    /// `30s` or `5m`, asking for it by name once skagent knows which YubiKey
    /// holds the key. The client hanging up (Ctrl-C) or Esc in the popup ends
    /// the wait too. `0` fails right away.
    #[arg(long, value_parser = parse_duration, default_value = "2m")]
    pub plug_in_timeout: Duration,

    /// The longest a batch of decryptions (`skagent batch`) lasts, e.g.
    /// `10m`. The key of an age identity stays in the agent's memory for
    /// that long at most, and files are decrypted without a touch. `0`
    /// turns batches off.
    #[arg(long, value_parser = parse_duration, default_value = "10m")]
    pub batch_lifetime: Duration,

    /// Decrypt age files for other machines too: for whatever asks through
    /// the ssh-agent socket, i.e. through a forwarded agent (`ssh -A`).
    /// Each file takes a touch here, the prompt names the host by its host
    /// key, and nothing says which file it is.
    #[arg(long)]
    pub age_forwarding: bool,

    /// Name hosts by what these files call their host keys, in the format
    /// of `known_hosts`: a login then says "github.com" where it would say
    /// "the host with key SHA256:…". Give the files ssh uses if you set
    /// `UserKnownHostsFile` or `GlobalKnownHostsFile`. Without this,
    /// OpenSSH's own: `~/.ssh/known_hosts`, `~/.ssh/known_hosts2`,
    /// `/etc/ssh/ssh_known_hosts` and `/etc/ssh/ssh_known_hosts2`.
    /// `--known-hosts /dev/null` names none.
    #[arg(long, value_name = "FILE")]
    pub known_hosts: Vec<PathBuf>,

    /// Don't pair with security keys on first use. Pairing takes one more
    /// touch, once per security key, and lets skagent tell the key from a
    /// device claiming to be it before a PIN goes there. Pairings made
    /// before are still checked.
    #[arg(long)]
    pub no_pairing: bool,

    /// For tests on machines without Secure Boot only: bind per-host keys
    /// of the mode `host` to this PCR instead of PCR 7, without asking for
    /// Secure Boot. A test PCR (16) can be reset by any program that may
    /// open the TPM: such keys are bound to nothing.
    #[arg(long, value_name = "PCR", hide = true, value_parser = clap::value_parser!(u8).range(0..24))]
    pub tpm_boot_pcr_for_tests: Option<u8>,
}

/// Where secrets live (`--secret-memory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SecretMemory {
    /// Locked anonymous memory, not dumped, wiped in forked children.
    Locked,
    /// `memfd_secret(2)` memory.
    #[value(name = "memfd-secret")]
    MemfdSecret,
}

/// Parses a derived key's `--policy`.
///
/// # Errors
///
/// Returns the policies there are for anything else.
pub fn parse_policy(text: &str) -> Result<crate::derived::descriptor::Policy, String> {
    text.parse().map_err(|_unknown| {
        format!(
            "{text:?} is no policy; there are {}",
            crate::derived::descriptor::Policy::ALL
                .map(crate::derived::descriptor::Policy::label)
                .join(", ")
        )
    })
}

/// Parses a derived key's `--type`.
///
/// # Errors
///
/// Returns the types there are for anything else.
pub fn parse_key_type(text: &str) -> Result<skagent_core::seed::KeyType, String> {
    text.parse().map_err(|_unknown| {
        format!(
            "{text:?} is no type of a derived key; there are {}",
            skagent_core::seed::KeyType::ALL
                .map(skagent_core::seed::KeyType::label)
                .join(", ")
        )
    })
}

/// Parses a `--pin-policy` rule: comma-separated `name=value` settings.
///
/// # Errors
///
/// Returns a message for clap if the rule has no or two selectors, no
/// override, an unknown setting or a bad duration.
pub fn parse_pin_policy(text: &str) -> Result<KeyPinPolicy, String> {
    let mut selector = None;
    let mut lifetime = None;
    let mut idle = None;
    for setting in text.split(',') {
        let (name, value) = setting
            .split_once('=')
            .ok_or_else(|| format!("{setting:?} is not name=value"))?;
        if value.is_empty() {
            return Err(format!("{name}= needs a value"));
        }
        let duplicate = match name {
            "application" => selector
                .replace(KeySelector::Application(value.to_owned()))
                .is_some(),
            "fingerprint" => selector
                .replace(KeySelector::Fingerprint(value.to_owned()))
                .is_some(),
            "lifetime" => lifetime.replace(parse_duration(value)?).is_some(),
            "idle" => idle.replace(parse_duration(value)?).is_some(),
            _ => {
                return Err(format!(
                    "unknown setting {name:?}, use application, fingerprint, lifetime or idle"
                ));
            }
        };
        if duplicate {
            return Err(format!(
                "{name}= is given twice, or both application= and fingerprint="
            ));
        }
    }
    let selector = selector.ok_or("the rule needs application= or fingerprint=")?;
    if lifetime.is_none() && idle.is_none() {
        return Err("the rule needs lifetime= and/or idle=".to_owned());
    }
    Ok(KeyPinPolicy {
        selector,
        lifetime,
        idle,
    })
}

/// Parses how long a batch lasts: a duration above zero, in seconds that
/// fit the request.
///
/// # Errors
///
/// Returns a message for clap if `text` isn't such a duration.
pub fn parse_batch_duration(text: &str) -> Result<Duration, String> {
    let duration = parse_duration(text)?;
    if duration.is_zero() {
        return Err("a batch lasts longer than 0; leave --for out for as long as allowed".into());
    }
    if u32::try_from(duration.as_secs()).is_err() {
        return Err(format!("{text:?} is too long"));
    }
    Ok(duration)
}

/// Parses `0` or a whole number with a unit: `s`, `m` or `h`.
///
/// # Errors
///
/// Returns a message for clap if `text` isn't such a duration.
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    if text == "0" {
        return Ok(Duration::ZERO);
    }
    let invalid = || format!("{text:?} is not a duration like 90s, 30m or 8h");
    let unit = text.chars().last().ok_or_else(invalid)?;
    let number: u64 = text
        .strip_suffix(unit)
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let seconds = match unit {
        's' => Some(number),
        'm' => number.checked_mul(60),
        'h' => number.checked_mul(3600),
        _ => None,
    }
    .ok_or_else(invalid)?;
    Ok(Duration::from_secs(seconds))
}
