//! Noticing security keys being plugged in and unplugged, from their hidraw
//! nodes appearing in and leaving `/dev` (inotify).
//!
//! A plug-in's serial and its answer to the pairing challenge are read
//! right away, so a request placing or routing a key finds them known
//! instead of asking the device first (`Router::learn`); an unplugged
//! key's PINs are dropped at once instead of at the next sweep. Without
//! the watcher (no inotify, `/dev` not readable) both still happen, the
//! first when a request needs it and the second at the sweep.
//!
//! inotify is read on a thread of its own, blocking: registering a
//! descriptor with tokio takes `unsafe`, which this crate forbids. The
//! thread polls the watch and a shutdown socket together, so dropping the
//! watcher also wakes a reader blocked on an idle directory.

use rustix::event::{PollFd, PollFlags, poll};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;
use tokio::sync::mpsc;

/// Where the hidraw nodes are.
pub const DEV: &str = "/dev";

/// How long a burst of events (a node, then udev's permissions on it) is
/// gathered before it is acted on.
pub const SETTLE: Duration = Duration::from_millis(50);

/// Bytes read from inotify at once: room for many events with names.
const BUFFER_BYTES: usize = 4096;

/// What changed among the hidraw nodes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Changes {
    /// A node appeared or its permissions changed: a plug-in, or udev
    /// granting this user access to one.
    pub appeared: bool,
    /// A node went away: an unplug.
    pub gone: bool,
}

impl Changes {
    fn any(self) -> bool {
        self.appeared || self.gone
    }

    fn and(self, more: Self) -> Self {
        Self {
            appeared: self.appeared || more.appeared,
            gone: self.gone || more.gone,
        }
    }
}

/// Watches a directory for hidraw nodes coming and going.
#[derive(Debug)]
pub struct Watcher {
    changes: mpsc::UnboundedReceiver<Result<Changes>>,
    _stop: UnixStream,
}

impl Watcher {
    /// Watches `directory` (normally [`DEV`]).
    ///
    /// # Errors
    ///
    /// Returns an error if inotify isn't available, `directory` can't be
    /// watched or the thread that reads it can't be started.
    pub fn new(directory: &Path) -> Result<Self> {
        let fd = inotify::init(CreateFlags::CLOEXEC).context("creating an inotify instance")?;
        inotify::add_watch(
            &fd,
            directory,
            WatchFlags::CREATE
                | WatchFlags::ATTRIB
                | WatchFlags::DELETE
                | WatchFlags::MOVED_TO
                | WatchFlags::MOVED_FROM
                | WatchFlags::ONLYDIR,
        )
        .with_context(|| format!("watching {}", directory.display()))?;
        let (sender, changes) = mpsc::unbounded_channel();
        let (stop, closed) = UnixStream::pair().context("creating hotplug shutdown socket")?;
        std::thread::Builder::new()
            .name("hotplug".to_owned())
            .spawn(move || read_events(&fd, &closed, &sender))
            .context("starting the thread that watches for security keys")?;
        Ok(Self {
            changes,
            _stop: stop,
        })
    }

    /// Waits for hidraw nodes to change, then gathers what else changes
    /// within [`SETTLE`].
    ///
    /// # Errors
    ///
    /// Returns an error if inotify can't be read, or the watched directory
    /// went away.
    pub async fn next(&mut self) -> Result<Changes> {
        let mut changes = self.receive().await?;
        let settled = tokio::time::sleep(SETTLE);
        tokio::pin!(settled);
        loop {
            tokio::select! {
                () = &mut settled => return Ok(changes),
                more = self.receive() => changes = changes.and(more?),
            }
        }
    }

    async fn receive(&mut self) -> Result<Changes> {
        self.changes
            .recv()
            .await
            .ok_or_else(|| anyhow!("the thread watching for security keys ended"))?
    }
}

/// Reads inotify events from `fd` until the watcher is dropped, sending
/// what they say about hidraw nodes, once per read.
fn read_events(fd: &OwnedFd, closed: &UnixStream, sender: &mpsc::UnboundedSender<Result<Changes>>) {
    let mut buffer = vec![MaybeUninit::<u8>::uninit(); BUFFER_BYTES];
    let mut reader = inotify::Reader::new(fd, &mut buffer);
    let mut changes = Changes::default();
    loop {
        if reader.is_buffer_empty() {
            let mut fds = [
                PollFd::new(fd, PollFlags::IN),
                PollFd::new(closed, PollFlags::IN),
            ];
            match poll(&mut fds, None) {
                Err(Errno::INTR) => continue,
                Err(error) => {
                    let _gone = sender.send(Err(error).context("polling hotplug events"));
                    return;
                }
                Ok(_) => {}
            }
            let [_, shutdown] = fds;
            if !shutdown.revents().is_empty() {
                return;
            }
        }
        let event = match reader.next() {
            Ok(event) => event,
            Err(Errno::INTR) => continue,
            Err(error) => {
                let _gone = sender.send(Err(error).context("reading inotify events"));
                return;
            }
        };
        match changed(
            event.events(),
            event.file_name().map(std::ffi::CStr::to_bytes),
        ) {
            Ok(more) => changes = changes.and(more),
            Err(error) => {
                let _gone = sender.send(Err(error));
                return;
            }
        }
        // All of this read was looked at: the next one blocks.
        if reader.is_buffer_empty() && changes.any() {
            if sender.send(Ok(changes)).is_err() {
                return;
            }
            changes = Changes::default();
        }
    }
}

/// What one event with `flags` about the file `name` says.
///
/// # Errors
///
/// Returns an error if the watched directory went away.
fn changed(flags: ReadFlags, name: Option<&[u8]>) -> Result<Changes> {
    if flags.intersects(ReadFlags::IGNORED | ReadFlags::UNMOUNT) {
        bail!("the watched directory went away");
    }
    // Events were lost: anything may have changed.
    if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
        return Ok(Changes {
            appeared: true,
            gone: true,
        });
    }
    if !name.is_some_and(|name| name.starts_with(b"hidraw")) {
        return Ok(Changes::default());
    }
    Ok(Changes {
        appeared: flags.intersects(ReadFlags::CREATE | ReadFlags::ATTRIB | ReadFlags::MOVED_TO),
        gone: flags.intersects(ReadFlags::DELETE | ReadFlags::MOVED_FROM),
    })
}
