//! Who is at the other end of a connection to the socket for age requests.
//!
//! That socket takes requests from two programs only: skagent's plugin,
//! which age runs, and skagent's own command line. Both are files next to
//! each other, and a peer is one of them if its executable is that very
//! file. Anything else that connects (a socket forwarded by hand through
//! ssh, another program speaking the protocol) is not what "a request from
//! this machine" means, and is refused.
//!
//! The executable is read from `/proc/<pid>/exe`, which the kernel only
//! shows for processes this user may inspect: the plugin and the command
//! line stay dumpable for it. Where the kernel has pidfds for peers (Linux
//! 6.5), the pid is checked to still be the peer's afterwards.
//!
//! The ssh-agent socket answers anyone of the user's; who asks for a
//! signature is only shown ([`Client::caller`]): the program, what started
//! it, where ssh connects or where the program runs. All of it is what the
//! processes say about themselves, a hint for the user and nothing more.

use std::fs;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use skagent_popup::{Caller, CommandLine};
use tokio::net::UnixStream;

use skagent_core::display;

/// The plugin's file name: what age looks for in `PATH` for identities of
/// the plugin `skagent`.
pub const PLUGIN_BINARY: &str = "age-plugin-skagent";

/// Programs that start others without being what the user thinks of as the
/// requester: shells, and what starts a session.
const LAUNCHERS: [&str; 12] = [
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "nu",
    "tcsh",
    "csh",
    "nix-shell",
    "su",
    "systemd",
];

/// Shells that run what follows `-c` when told to: then they are a wrapper
/// around the script, which is shown instead.
const SCRIPT_SHELLS: [&str; 8] = ["sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "csh"];

/// Scripts that run the age client for the program that asks, and that
/// nobody knows by name: agenix-rekey's `ageWrapper`, which stands between
/// `agenix edit` or `agenix rekey` and rage. What started them is shown.
const WRAPPERS: [&str; 1] = ["ageWrapper"];

/// Programs that run a command the user typed after them: shown in front of
/// it, dimmed, and passed over for who asks. Most of them replace
/// themselves with the command and never show in the process list; those
/// that wait for it (`timeout`, `sudo`, `xargs`) do.
const COMMAND_WRAPPERS: [&str; 12] = [
    "timeout", "nice", "ionice", "env", "sudo", "doas", "nohup", "stdbuf", "setsid", "xargs",
    "time", "direnv",
];

/// nix's subcommands that run a command after `-c` or `--command`.
const NIX_RUNNERS: [&str; 2] = ["develop", "shell"];

/// A file, by where it is stored: two paths to the same file are equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    device: u64,
    inode: u64,
}

impl FileId {
    /// The file `path` leads to.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be inspected.
    pub fn of(path: &Path) -> io::Result<Self> {
        let metadata = fs::metadata(path)?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

/// skagent's own executables.
#[derive(Debug, Clone)]
pub struct OwnPrograms {
    agent: FileId,
    /// The plugin next to the agent, if it is installed there.
    plugin: Option<FileId>,
    plugin_path: PathBuf,
}

impl OwnPrograms {
    /// Finds this process's executable and the plugin next to it.
    ///
    /// # Errors
    ///
    /// Returns an error if this process's own executable can't be found.
    pub fn locate() -> Result<Self> {
        let agent_path =
            std::env::current_exe().context("finding the path of the agent's executable")?;
        let agent = FileId::of(Path::new("/proc/self/exe"))
            .context("inspecting the agent's executable (/proc/self/exe)")?;
        let plugin_path = agent_path
            .parent()
            .with_context(|| format!("{} has no parent directory", agent_path.display()))?
            .join(PLUGIN_BINARY);
        Ok(Self {
            agent,
            plugin: FileId::of(&plugin_path).ok(),
            plugin_path,
        })
    }

    /// Programs with the given executables, for tests.
    #[must_use]
    pub fn new(agent: FileId, plugin: Option<FileId>) -> Self {
        Self {
            agent,
            plugin,
            plugin_path: PathBuf::from(PLUGIN_BINARY),
        }
    }

    /// Where the plugin is expected.
    #[must_use]
    pub fn plugin_path(&self) -> &Path {
        &self.plugin_path
    }

    /// Whether the plugin is installed next to the agent.
    #[must_use]
    pub fn has_plugin(&self) -> bool {
        self.plugin.is_some()
    }

    /// Which of skagent's programs the executable `file` is.
    #[must_use]
    pub fn program(&self, file: FileId) -> Program {
        if file == self.agent {
            Program::Agent
        } else if self.plugin == Some(file) {
            Program::Plugin
        } else {
            Program::Other
        }
    }
}

/// What a peer runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    /// skagent's own binary: its command line.
    Agent,
    /// skagent's age plugin.
    Plugin,
    /// Anything else.
    Other,
}

/// The process that connected.
#[derive(Debug)]
pub struct Peer {
    pid: u32,
    /// Refers to the peer for as long as it is kept, where the kernel has it.
    pidfd: Option<OwnedFd>,
    program: Program,
}

impl Peer {
    /// Looks at the process that connected `stream`.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer's pid isn't known, or the peer is gone
    /// already. A peer whose executable can't be read is [`Program::Other`].
    pub fn inspect(stream: &UnixStream, own: &OwnPrograms) -> Result<Self> {
        let pid = stream
            .peer_cred()
            .context("reading the credentials of the connection's peer")?
            .pid()
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|&pid| pid > 0)
            .context("the connection's peer has no process id")?;
        let pidfd = skagent_fds::peer_pidfd(stream.as_fd())?;
        let program = match FileId::of(&proc_path(pid, "exe")) {
            Ok(executable) => own.program(executable),
            Err(error) => {
                tracing::debug!(pid, %error, "can't read the executable of a connection's peer");
                Program::Other
            }
        };
        // What was read about `pid` was about the peer only if the peer
        // still exists: a pid is handed out again once its process is gone.
        if let Some(pidfd) = &pidfd
            && skagent_fds::has_exited(pidfd)?
        {
            bail!("the connection's peer (pid {pid}) is gone");
        }
        Ok(Self {
            pid,
            pidfd,
            program,
        })
    }

    /// The peer's process id.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Which of skagent's programs the peer runs.
    #[must_use]
    pub fn program(&self) -> Program {
        self.program
    }

    /// Whether the peer was pinned with a pidfd while it was inspected.
    #[must_use]
    pub fn pinned(&self) -> bool {
        self.pidfd.is_some()
    }

    /// The peer's working directory, with `home` as `~`. `None` if the
    /// process list doesn't tell.
    #[must_use]
    pub fn directory(&self, home: Option<&Path>) -> Option<String> {
        fs::read_link(proc_path(self.pid, "cwd"))
            .ok()
            .map(|directory| display::plain(&home_relative(&directory, home), MAX_PLACE_CHARS))
    }

    /// The pidfd that pins the peer, where the kernel has them for peers.
    #[must_use]
    pub fn pidfd(&self) -> Option<&OwnedFd> {
        self.pidfd.as_ref()
    }

    /// What started the age client this peer (the plugin) works for, as the
    /// process list names it: `agenix-edit-view` for agenix-rekey's script
    /// that runs rage, `age` itself when a shell ran it. A hint for prompts,
    /// read from `/proc` without a guarantee; `None` if the processes are
    /// gone.
    #[must_use]
    pub fn started_by(&self) -> Option<String> {
        self.asking().map(|(name, _)| name)
    }

    /// [`Peer::started_by`], and the command line it was run with (see
    /// [`asked`]), sanitized.
    #[must_use]
    pub fn asking(&self) -> Option<(String, Option<CommandLine>)> {
        let (_, client) = process(self.pid)?;
        let chain = chain_from(client);
        let links: Vec<Link<'_>> = chain.iter().map(Listed::link).collect();
        let asked = asked(&links);
        let name = chain.get(asked.asking)?.name.clone();
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let command = asked
            .command
            .map(|command| sanitized(&command, home.as_deref()));
        Some((name, command))
    }
}

impl Peer {
    /// The command line the peer itself was run with, as the user typed it
    /// (`skagent ssh new --comment=work`), sanitized: a hint from the
    /// process list, for the popup.
    #[must_use]
    pub fn own_command(&self) -> Option<CommandLine> {
        let chain = chain_from(self.pid);
        let links: Vec<Link<'_>> = chain.iter().map(Listed::link).collect();
        let home = std::env::var_os("HOME").map(PathBuf::from);
        asked(&links)
            .command
            .map(|command| sanitized(&command, home.as_deref()))
    }
}

impl Peer {
    /// What the age client this peer (the plugin) works for decrypts, and
    /// where it runs: the file its command line names (see [`age_input`]),
    /// else the file its standard input is (`age -d < db.age`), and its
    /// working directory, with `home` as `~`. Hints like
    /// [`Peer::started_by`]; `None` where nothing tells, as for a pipe.
    #[must_use]
    pub fn decrypting(&self, home: Option<&Path>) -> (Option<String>, Option<String>) {
        let Some((_, client)) = process(self.pid) else {
            return (None, None);
        };
        let directory = fs::read_link(proc_path(client, "cwd")).ok();
        let named = fs::read(proc_path(client, "cmdline"))
            .ok()
            .and_then(|command_line| age_input(&command_line))
            .filter(|input| input != "-")
            .map(PathBuf::from);
        let file = match named {
            Some(file) if file.is_absolute() => Some(file),
            Some(file) => directory.as_ref().map(|directory| directory.join(file)),
            None => {
                // Only a file: a pipe or a terminal has no name to show.
                let input = proc_path(client, "fd/0");
                fs::metadata(&input)
                    .is_ok_and(|metadata| metadata.is_file())
                    .then(|| fs::read_link(&input).ok())
                    .flatten()
                    .filter(|file| file.is_absolute())
            }
        };
        let shown = |path: &Path| display::plain(&home_relative(path, home), MAX_PLACE_CHARS);
        (file.as_deref().map(shown), directory.as_deref().map(shown))
    }
}

/// The options of age and rage that take the next argument for a value:
/// their short names, and their long ones (age takes those after one dash
/// too, `-identity`).
const AGE_SHORT_OPTIONS_WITH_VALUES: &str = "ioRrj";
const AGE_LONG_OPTIONS_WITH_VALUES: [&str; 6] = [
    "identity",
    "output",
    "recipient",
    "recipients-file",
    "plugin-name",
    "max-work-factor",
];

/// The input age or rage was told to read, from its command line: its one
/// argument that is no option nor an option's value. `-` for standard
/// input, as written; `None` if there is none.
#[must_use]
pub fn age_input(command_line: &[u8]) -> Option<String> {
    let mut arguments = arguments(command_line).skip(1);
    while let Some(argument) = arguments.next() {
        if argument == "--" {
            return arguments.next();
        }
        let Some(options) = argument
            .strip_prefix('-')
            .filter(|options| !options.is_empty())
        else {
            return Some(argument);
        };
        let long = options.strip_prefix('-');
        let name = long.unwrap_or(options);
        let (name, attached) = name
            .split_once('=')
            .map_or((name, false), |(name, _)| (name, true));
        if AGE_LONG_OPTIONS_WITH_VALUES.contains(&name) {
            if !attached {
                arguments.next();
            }
        } else if long.is_none() {
            // Short ones, maybe several (`-di id.txt`, `-iid.txt`).
            let mut letters = options.chars();
            while let Some(letter) = letters.next() {
                if AGE_SHORT_OPTIONS_WITH_VALUES.contains(letter) {
                    if letters.as_str().is_empty() {
                        arguments.next();
                    }
                    break;
                }
            }
        }
    }
    None
}

fn proc_path(pid: u32, file: &str) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/{file}"))
}

/// The name and the parent of process `pid`.
fn process(pid: u32) -> Option<(String, u32)> {
    listed(pid).map(|process| (process.name, process.parent))
}

/// A process as the process list has it.
#[derive(Debug)]
struct Listed {
    pid: u32,
    name: String,
    parent: u32,
    /// Its arguments, each ending in NUL; empty if they can't be read.
    command_line: Vec<u8>,
}

impl Listed {
    fn link(&self) -> Link<'_> {
        Link {
            name: &self.name,
            command_line: &self.command_line,
        }
    }
}

/// Process `pid` as the process list has it, its name completed.
fn listed(pid: u32) -> Option<Listed> {
    let (name, parent) = parse_stat(&fs::read_to_string(proc_path(pid, "stat")).ok()?)?;
    let command_line = fs::read(proc_path(pid, "cmdline")).unwrap_or_default();
    Some(Listed {
        pid,
        name: completed_name(&name, &command_line),
        parent,
        command_line,
    })
}

/// Process `pid` and those above it, its parent first, as far as
/// [`CHAIN`] reaches.
fn chain_from(pid: u32) -> Vec<Listed> {
    let mut chain: Vec<Listed> = Vec::new();
    let mut next = pid;
    for _ in 0..=CHAIN {
        let Some(process) = listed(next) else {
            break;
        };
        next = process.parent;
        chain.push(process);
        // The service manager starts everything; above it is nothing.
        if next <= 1 {
            break;
        }
    }
    chain
}

/// Bytes of a name the process list keeps (`TASK_COMM_LEN` without its NUL).
const LISTED_NAME_BYTES: usize = 15;

/// Arguments of a command line looked at for the rest of a name: the
/// program, and the script an interpreter runs.
const NAME_ARGUMENTS: usize = 3;

/// `name` as the process list has it, with the rest the kernel cut off: a
/// name of 15 bytes may be the start of a longer one, and then the command
/// line (`/proc/<pid>/cmdline`, arguments ending in NUL) has it as the file
/// name of the program or of the script it runs. `skagent-age-che` is
/// `skagent-age-check` there.
#[must_use]
pub fn completed_name(name: &str, command_line: &[u8]) -> String {
    if name.len() != LISTED_NAME_BYTES {
        return name.to_owned();
    }
    command_line
        .split(|byte| *byte == 0)
        .take(NAME_ARGUMENTS)
        .filter_map(|argument| std::str::from_utf8(argument).ok())
        .filter_map(|argument| argument.rsplit('/').next())
        .find(|file_name| file_name.starts_with(name))
        .map_or_else(|| name.to_owned(), str::to_owned)
}

/// The name and the parent's pid from the content of `/proc/<pid>/stat`:
/// `pid (name) state ppid …`. The name may itself contain spaces and
/// parentheses, so it ends at the last `)`.
#[must_use]
pub fn parse_stat(stat: &str) -> Option<(String, u32)> {
    let (before, after) = stat.rsplit_once(')')?;
    let (_, name) = before.split_once('(')?;
    let mut fields = after.split_ascii_whitespace();
    let _state = fields.next()?;
    let parent = fields.next()?.parse().ok()?;
    Some((name.to_owned(), parent))
}

/// Who a request is shown to come from: what started the age client, or
/// the client itself if that was a shell or the like, or isn't known.
/// `above`: the client's parent, that one's parent and so on. A wrapper
/// around the client is passed over.
#[must_use]
pub fn requester(client: &str, above: &[&str]) -> String {
    let chain: Vec<&str> = std::iter::once(client)
        .chain(above.iter().copied())
        .collect();
    let (asking, _) = asked_by(&chain);
    chain.get(asking).copied().unwrap_or(client).to_owned()
}

/// How many processes above the client are looked at for who asks: enough
/// for git and ssh with a wrapper or two in front, and what started them.
const CHAIN: usize = 8;

/// Most words of a command line passed on; a last `…` says there were more.
const MAX_COMMAND_WORDS: usize = 48;

/// Longest word of a command line passed on.
const MAX_WORD_CHARS: usize = 200;

/// Longest program name shown.
const MAX_PROGRAM_CHARS: usize = 64;

/// Longest destination or directory shown.
const MAX_PLACE_CHARS: usize = 128;

/// The options of OpenSSH's `ssh` that take a value (its `getopt` string,
/// `ssh.c`).
const SSH_OPTIONS_WITH_VALUES: &[u8] = b"bceilmopBDEFIJLOPQRSwW";

/// git's options before its subcommand that take the next argument for a
/// value (`git.c`, `handle_options`). Any other one stands alone, or has its
/// value after `=`.
const GIT_OPTIONS_WITH_VALUES: [&str; 8] = [
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
    "--attr-source",
];

/// What git runs on the host for a fetch, a push and `git archive
/// --remote`, and what that is called here.
const GIT_SERVICES: [(&str, &str); 3] = [
    ("git-upload-pack", "fetch"),
    ("git-receive-pack", "push"),
    ("git-upload-archive", "archive"),
];

/// The process that connected to the ssh-agent socket, pinned where the
/// kernel can: who asks for a signature is read from it when it asks. A
/// connection lives as long as an `ssh` session.
#[derive(Debug)]
pub struct Client {
    pid: u32,
    /// Refers to the client while the connection is open, where the kernel
    /// has pidfds for peers.
    pidfd: Option<OwnedFd>,
}

impl Client {
    /// The peer of `stream`, if the kernel says who it is.
    #[must_use]
    pub fn of(stream: &UnixStream) -> Option<Self> {
        let pid = stream
            .peer_cred()
            .ok()?
            .pid()
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|&pid| pid > 0)?;
        let pidfd = skagent_fds::peer_pidfd(stream.as_fd()).ok().flatten();
        Some(Self { pid, pidfd })
    }

    /// The client's process id.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The pidfd that pins the client, where the kernel has them for peers.
    #[must_use]
    pub fn pidfd(&self) -> Option<&OwnedFd> {
        self.pidfd.as_ref()
    }

    /// The client as a batch's membership is proven for: its pid, pinned.
    /// `None` where the kernel couldn't pin it.
    #[must_use]
    pub fn pinned(&self) -> Option<(u32, &OwnedFd)> {
        Some((self.pid, self.pidfd.as_ref()?))
    }

    /// Who asks, as the process list tells: the program, and what started
    /// it unless that was a shell. `data`: whether data is signed (then
    /// where the program runs is told), else it is a login (where ssh
    /// connects). `None` if the client is gone, or its pid can't be read.
    #[must_use]
    pub fn caller(&self, data: bool) -> Option<Caller> {
        let chain = chain_from(self.pid);
        let client = chain.first()?;
        let shared = (client.name == "ssh")
            .then(|| shared_connection(&client.command_line))
            .flatten();
        let caller = if let Some(shared) = shared {
            Caller {
                program: client.name.clone(),
                shared: Some(display::plain(&shared, MAX_PLACE_CHARS)),
                ..Caller::default()
            }
        } else {
            let links: Vec<Link<'_>> = chain.iter().map(Listed::link).collect();
            let asked = asked(&links);
            let program = chain.get(asked.asking)?;
            let ssh = client.name == "ssh";
            let home = std::env::var_os("HOME").map(PathBuf::from);
            // Where ssh connects and what it runs there, for a login.
            let invoked = (!data && ssh).then(|| ssh_invocation(&client.command_line));
            let (destination, remote) = invoked.unwrap_or_default();
            let transport = remote.as_deref().and_then(git_over_ssh);
            // git's subcommand, else what git over ssh does.
            let action = (program.name == "git")
                .then(|| git_subcommand(&program.command_line))
                .flatten()
                .or_else(|| transport.as_ref().map(|(action, _)| (*action).to_owned()));
            Caller {
                program: display::plain(&program.name, MAX_PROGRAM_CHARS),
                started_by: asked
                    .started
                    .and_then(|index| chain.get(index))
                    .map(|process| display::plain(&process.name, MAX_PROGRAM_CHARS)),
                destination: destination
                    .map(|destination| display::plain(&destination, MAX_PLACE_CHARS)),
                directory: data
                    .then(|| fs::read_link(proc_path(program.pid, "cwd")).ok())
                    .flatten()
                    .map(|directory| {
                        display::plain(&home_relative(&directory, home.as_deref()), MAX_PLACE_CHARS)
                    }),
                shared: None,
                action: action.map(|action| display::plain(&action, MAX_PROGRAM_CHARS)),
                repository: transport
                    .as_ref()
                    .map(|(_, repository)| display::plain(repository, MAX_PLACE_CHARS)),
                remote_command: remote
                    .filter(|_| transport.is_none())
                    .map(|command| display::plain(&command, MAX_PLACE_CHARS)),
                command: asked
                    .command
                    .map(|command| sanitized(&command, home.as_deref())),
            }
        };
        // What was read about the pid was about the client only if it still
        // exists: a pid is handed out again once its process is gone.
        if let Some(pidfd) = &self.pidfd
            && skagent_fds::has_exited(pidfd).unwrap_or(true)
        {
            return None;
        }
        Some(caller)
    }
}

/// [`asked`] for a chain known by its names alone: which process asks, and
/// which one started it.
#[must_use]
pub fn asked_by(chain: &[&str]) -> (usize, Option<usize>) {
    let links: Vec<Link<'_>> = chain
        .iter()
        .map(|name| Link {
            name,
            command_line: &[],
        })
        .collect();
    let asked = asked(&links);
    (asked.asking, asked.started)
}

/// A process of a chain from the client up, as the process list has it.
#[derive(Debug, Clone, Copy)]
pub struct Link<'chain> {
    /// Its name, completed (see [`completed_name`]).
    pub name: &'chain str,
    /// Its arguments, each ending in NUL; empty if they can't be read.
    pub command_line: &'chain [u8],
}

/// Who asks in a chain of processes, and what the user ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The process that asks: the one the user ran.
    pub asking: usize,
    /// What started it, unless that was a shell or the like: an editor.
    pub started: Option<usize>,
    /// What the user ran: the command line of `asking`, and the wrappers
    /// that ran it. Unsanitized.
    pub command: Option<CommandLine>,
}

/// What a process of a chain is to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A shell, or what starts a session: the user is above it.
    Launcher,
    /// Runs what the user typed after it: passed over. `shown`: whether it
    /// stands in front of the command, as the user typed it.
    Wrapper { shown: bool },
    /// Anything else.
    Program,
}

fn kind(link: Link<'_>) -> Kind {
    let arguments: Vec<String> = arguments(link.command_line).collect();
    let has = |options: &[&str]| {
        arguments
            .iter()
            .skip(1)
            .any(|argument| options.contains(&argument.as_str()))
    };
    if WRAPPERS.contains(&link.name) {
        Kind::Wrapper { shown: false }
    } else if link.name == "skagent" && arguments.get(1).is_some_and(|word| word == "batch") {
        // `skagent batch -- make deploy`: its command is what asks, and
        // the batch stands in front of it.
        Kind::Wrapper { shown: true }
    } else if COMMAND_WRAPPERS.contains(&link.name)
        || (link.name == "nix"
            && arguments
                .get(1)
                .is_some_and(|subcommand| NIX_RUNNERS.contains(&subcommand.as_str()))
            && has(&["-c", "--command"]))
    {
        Kind::Wrapper { shown: true }
    } else if SCRIPT_SHELLS.contains(&link.name) && shell_runs_script(&arguments) {
        // `sh -c 'ssh host uptime'`: its script is the command below it.
        Kind::Wrapper { shown: false }
    } else if LAUNCHERS.contains(&link.name) {
        Kind::Launcher
    } else {
        Kind::Program
    }
}

/// Whether a shell's arguments tell it to run a script given with `-c`
/// (`-c`, `-lc`, `-ec`): before the first that is no option.
fn shell_runs_script(arguments: &[String]) -> bool {
    arguments
        .iter()
        .skip(1)
        .take_while(|argument| argument.starts_with('-') && argument.as_str() != "--")
        .any(|argument| {
            !argument.starts_with("--") && argument.chars().skip(1).any(|letter| letter == 'c')
        })
}

/// Which process of `chain` (the client, its parent, that one's parent…)
/// asks, which one started it, and what the user ran.
///
/// The one asking is the client's starter unless that is a shell or the
/// like (then the client itself); wrappers on the way are passed over
/// (`timeout 40 ssh …` asks as ssh), and of a run of one program, the
/// first started is the one the user ran (`git pull`, which runs `git
/// fetch`). What started that is told unless it is a shell: an editor
/// that runs git. The command is the one asking's command line, with
/// the wrappers the user typed in front of it.
#[must_use]
pub fn asked(chain: &[Link<'_>]) -> Asked {
    let kinds: Vec<Kind> = chain.iter().map(|link| kind(*link)).collect();
    // The first process from `from` up that isn't a wrapper, and the
    // wrappers on the way.
    let next_above = |from: usize| {
        let mut passed = Vec::new();
        for (index, kind) in kinds.iter().enumerate().skip(from) {
            match kind {
                Kind::Wrapper { .. } => passed.push(index),
                Kind::Launcher | Kind::Program => return (Some(index), passed),
            }
        }
        (None, passed)
    };
    let name = |index: usize| chain.get(index).map(|link| link.name);
    let (above, mut wrappers) = next_above(1);
    let mut asking = 0;
    let mut starter = above;
    if let Some(index) = above.filter(|index| kinds.get(*index) == Some(&Kind::Program)) {
        asking = index;
        (starter, wrappers) = next_above(index.saturating_add(1));
    }
    // A program run by itself: the first of them is what the user ran.
    while let Some(index) = starter.filter(|index| name(*index) == name(asking)) {
        asking = index;
        (starter, wrappers) = next_above(index.saturating_add(1));
    }
    let by = starter.filter(|index| kinds.get(*index) == Some(&Kind::Program));
    let command = chain.get(asking).map(|link| {
        // Outermost first, as typed; each in front of what it runs.
        let mut typed: Vec<String> = Vec::new();
        let mut runs = command_words(*link);
        let mut seen: Vec<Vec<String>> = Vec::new();
        for index in wrappers.iter().copied() {
            let (Some(wrapper), Some(Kind::Wrapper { shown })) =
                (chain.get(index), kinds.get(index))
            else {
                continue;
            };
            let words = command_words(*wrapper);
            // `sudo` waits for the command in a second `sudo`.
            if *shown && !seen.contains(&words) {
                typed.splice(0..0, in_front(&words, &runs));
                seen.push(words.clone());
            }
            runs = words;
        }
        CommandLine {
            wrappers: typed,
            words: command_words(*link),
        }
    });
    Asked {
        asking,
        started: by,
        command,
    }
}

/// The words of `link`'s command line: its name, then its arguments after
/// the program's (or the script's) own path. Its name alone if its command
/// line can't be read.
fn command_words(link: Link<'_>) -> Vec<String> {
    let arguments: Vec<String> = arguments(link.command_line).collect();
    // The program, or the script an interpreter runs: the argument named
    // like the process.
    let own = arguments
        .iter()
        .take(NAME_ARGUMENTS)
        .position(|argument| {
            let file_name = argument.rsplit('/').next().unwrap_or(argument);
            file_name == link.name
        })
        .unwrap_or(0);
    std::iter::once(link.name.to_owned())
        .chain(arguments.into_iter().skip(own.saturating_add(1)))
        .collect()
}

/// What of a wrapper's words stands in front of the command it runs, whose
/// words are `runs`: `timeout 40` of `timeout 40 ssh build01`. Its name
/// alone if the command isn't found among them.
fn in_front(wrapper: &[String], runs: &[String]) -> Vec<String> {
    let program = runs.first();
    let at = wrapper.iter().skip(1).position(|word| {
        let file_name = word.rsplit('/').next().unwrap_or(word);
        Some(&file_name.to_owned()) == program
    });
    match at {
        Some(at) => wrapper.iter().take(at.saturating_add(1)).cloned().collect(),
        None => wrapper.iter().take(1).cloned().collect(),
    }
}

/// `command`, every word made safe to show and the whole bounded: at most
/// `MAX_COMMAND_WORDS` words, the last `…` if there were more. A word in
/// `home` starts with `~`, as a shell's prompt has it.
#[must_use]
pub fn sanitized(command: &CommandLine, home: Option<&Path>) -> CommandLine {
    let in_home = |word: &String| {
        if word.starts_with('/') && home.is_some() {
            home_relative(Path::new(word), home)
        } else {
            word.clone()
        }
    };
    let bounded = |words: &[String]| {
        let mut shown: Vec<String> = words
            .iter()
            .take(MAX_COMMAND_WORDS)
            .map(|word| display::plain(&in_home(word), MAX_WORD_CHARS))
            .collect();
        if words.len() > MAX_COMMAND_WORDS {
            shown.push("…".to_owned());
        }
        shown
    };
    CommandLine {
        wrappers: bounded(&command.wrappers),
        words: bounded(&command.words),
    }
}

/// The arguments of a command line as `/proc/<pid>/cmdline` has it (each
/// ending in NUL), the program's own included.
fn arguments(command_line: &[u8]) -> impl Iterator<Item = String> + '_ {
    command_line
        .strip_suffix(&[0])
        .unwrap_or(command_line)
        .split(|byte| *byte == 0)
        .map(|argument| String::from_utf8_lossy(argument).into_owned())
}

/// git's subcommand, from its command line: the first argument after the
/// options that come before it (`commit` of `git -C x commit -S`). `None`
/// for git without one.
#[must_use]
pub fn git_subcommand(command_line: &[u8]) -> Option<String> {
    let mut arguments = arguments(command_line).skip(1);
    while let Some(argument) = arguments.next() {
        if GIT_OPTIONS_WITH_VALUES.contains(&argument.as_str()) {
            arguments.next();
        } else if !argument.starts_with('-') && !argument.is_empty() {
            return Some(argument);
        }
    }
    None
}

/// What a command ssh runs on a host does if it is git's side of a fetch or
/// a push (`git-upload-pack 'oddlama/skagent.git'`, as git hands it to
/// ssh): `fetch`, `push` or `archive`, and the repository.
#[must_use]
pub fn git_over_ssh(command: &str) -> Option<(&'static str, String)> {
    let (service, repository) = command.trim().split_once(' ')?;
    let (_, action) = GIT_SERVICES.iter().find(|(name, _)| *name == service)?;
    let repository = repository.trim();
    // git quotes it for a shell: in single quotes, a quote or an
    // exclamation mark in it as `'\''` and `'\!'`.
    let repository = repository
        .strip_prefix('\'')
        .and_then(|quoted| quoted.strip_suffix('\''))
        .map_or_else(
            || repository.to_owned(),
            |quoted| quoted.replace("'\\''", "'").replace("'\\!'", "!"),
        );
    (!repository.is_empty()).then_some((*action, repository))
}

/// Where `ssh` was told to connect, from its command line
/// (`/proc/<pid>/cmdline`, arguments ending in NUL): the first argument
/// that is no option nor an option's value.
#[must_use]
pub fn ssh_destination(command_line: &[u8]) -> Option<String> {
    ssh_invocation(command_line).0
}

/// Where `ssh` was told to connect, and what to run there, from its
/// command line. Like ssh, options are read before the destination and
/// again after it, up to `--` or the first argument that is none: that one
/// and the rest are the command, which ssh joins with spaces.
#[must_use]
pub fn ssh_invocation(command_line: &[u8]) -> (Option<String>, Option<String>) {
    let mut arguments = arguments(command_line)
        .skip(1)
        .filter(|argument| !argument.is_empty());
    let mut destination = None;
    let mut options = true;
    while let Some(argument) = arguments.next() {
        if options && argument == "--" {
            options = false;
            continue;
        }
        match argument.as_bytes().split_first() {
            Some((b'-', letters)) if options && !letters.is_empty() => {
                let mut rest = letters;
                while let Some((letter, after)) = rest.split_first() {
                    if SSH_OPTIONS_WITH_VALUES.contains(letter) {
                        // `-p22`, or `-p 22`.
                        if after.is_empty() {
                            arguments.next();
                        }
                        break;
                    }
                    rest = after;
                }
            }
            _ if destination.is_none() => destination = Some(argument),
            _ => {
                let command: Vec<String> = std::iter::once(argument).chain(arguments).collect();
                return (destination, Some(command.join(" ")));
            }
        }
    }
    (destination, None)
}

/// The control socket an `ssh` that shares its connection serves, from its
/// command line: once in the background it calls itself
/// `ssh: <control path> [mux]`. Just the file's name.
#[must_use]
pub fn shared_connection(command_line: &[u8]) -> Option<String> {
    let title = command_line.split(|byte| *byte == 0).next()?;
    let title = String::from_utf8_lossy(title);
    let path = title
        .trim_end()
        .strip_prefix("ssh: ")?
        .strip_suffix(" [mux]")?;
    let name = Path::new(path).file_name()?.to_string_lossy().into_owned();
    Some(name)
}

/// `path`, with `home` (if it is in there) as `~`.
#[must_use]
pub fn home_relative(path: &Path, home: Option<&Path>) -> String {
    match home.and_then(|home| path.strip_prefix(home).ok()) {
        Some(inside) if inside.as_os_str().is_empty() => "~".to_owned(),
        Some(inside) => format!("~/{}", inside.display()),
        None => path.display().to_string(),
    }
}

/// `caller` in words, for text prompts and the log: "git push
/// (oddlama/skagent.git), started by code, for git@github.com", "ssh, for
/// jump, running uptime", "a shared ssh connection (alice@host:22)".
#[must_use]
pub fn described(caller: &Caller) -> String {
    if let Some(shared) = &caller.shared {
        return format!("a shared ssh connection ({shared})");
    }
    let mut text = caller.program.clone();
    if let Some(action) = &caller.action {
        text.push(' ');
        text.push_str(action);
    }
    if let Some(repository) = &caller.repository {
        text.push_str(" (");
        text.push_str(repository);
        text.push(')');
    }
    if let Some(started_by) = &caller.started_by {
        text.push_str(", started by ");
        text.push_str(started_by);
    }
    if let Some(destination) = &caller.destination {
        text.push_str(", for ");
        text.push_str(destination);
    }
    if let Some(remote_command) = &caller.remote_command {
        text.push_str(", running ");
        text.push_str(remote_command);
    }
    if let Some(directory) = &caller.directory {
        text.push_str(", in ");
        text.push_str(directory);
    }
    text
}
