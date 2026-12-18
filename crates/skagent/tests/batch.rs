//! Batches as a state machine: who is a member, what a batch keeps and
//! serves, and every way it ends. Time and processes are scripted.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use signature::Verifier as _;
use skagent::ancestry::{Pinned, Processes};
use skagent::batch::{
    Batches, Command, Counted, Counts, Ended, Keeping, MAX_BATCHES, Member, Membership, Notice,
    Numbers, Opened, Progress, Served, Signed, UsedUp,
};
use skagent::derived::{DerivedSeed, KeyType};
use skagent::device::DeviceIdentity;
use skagent::pin_cache::{CredentialKey, KeyId};
use skagent::touchless::Scope;
use skagent_age::{Entry, FileKey, Identity, Recipient, RecipientHash, Seed, Stanza};
use skagent_secret::SecretBuffer;

/// Processes by pid: which one it is (never shared), and its parent's pid.
#[derive(Clone, Default)]
struct Table(Rc<RefCell<HashMap<u32, (u64, u32)>>>);

impl Table {
    /// The first process, a batch tool (10) with a child (20) and a
    /// grandchild (30), and a process started by something else (40).
    fn usual() -> Self {
        let table = Self::default();
        for (pid, parent) in [(1, 0), (10, 1), (20, 10), (30, 20), (40, 1)] {
            table.start(pid, parent);
        }
        table
    }

    fn start(&self, pid: u32, parent: u32) {
        self.0
            .borrow_mut()
            .insert(pid, (u64::from(pid).saturating_add(100), parent));
    }

    /// Another process gets `pid`.
    fn reuse(&self, pid: u32, parent: u32) {
        self.0
            .borrow_mut()
            .insert(pid, (u64::from(pid).saturating_add(900), parent));
    }

    fn exit(&self, pid: u32) {
        self.0.borrow_mut().remove(&pid);
    }
}

impl Processes for Table {
    type Pinned = u64;

    fn parent_of(&self, pid: u32) -> Option<u32> {
        self.0.borrow().get(&pid).map(|(_, parent)| *parent)
    }

    fn pin(&self, pid: u32) -> Option<u64> {
        self.0.borrow().get(&pid).map(|(identity, _)| *identity)
    }

    fn exists(&self, pinned: &u64) -> bool {
        self.0
            .borrow()
            .values()
            .any(|(identity, _)| identity == pinned)
    }
}

/// The process `pid` of [`Table::usual`], pinned.
fn process(pid: u32) -> (u32, u64) {
    (pid, u64::from(pid).saturating_add(100))
}

/// The running batch the process `pid` is a member of.
fn running_member(batches: &mut Batches<Table>, pid: u32, now: Instant) -> Option<Member> {
    let (pid, pin) = process(pid);
    match batches.member(Pinned { pid, pin: &pin }, Counted::Files, now)? {
        Membership::Running(member) => Some(member),
        Membership::UsedUp { .. } => None,
    }
}

/// Whether the process `pid` is a member of a running batch, and of which
/// command's.
fn member_of(batches: &mut Batches<Table>, pid: u32, now: Instant) -> Option<String> {
    running_member(batches, pid, now).map(|member| member.command)
}

/// Whether the process `pid` is a member of a batch that decrypted its
/// files, and how many those were.
fn used_up_for(batches: &mut Batches<Table>, pid: u32, now: Instant) -> Option<u64> {
    let (pid, pin) = process(pid);
    match batches.member(Pinned { pid, pin: &pin }, Counted::Files, now)? {
        Membership::UsedUp { number, .. } => Some(number),
        Membership::Running(_) => None,
    }
}

const LIMIT: Duration = Duration::from_mins(10);

/// What a batch for `number` files at most did after `count`.
fn files(count: u64, number: Option<u64>) -> Counts {
    Counts {
        files: count,
        signatures: 0,
        numbers: files_only(number),
    }
}

/// A batch's numbers with `files` alone.
fn files_only(files: Option<u64>) -> Numbers {
    Numbers {
        files,
        signatures: None,
    }
}

fn open(batches: &mut Batches<Table>, tool: u32, now: Instant) -> Result<Opened> {
    open_for(batches, tool, None, now)
}

/// A batch of `tool` for `files` files at most.
fn open_for(
    batches: &mut Batches<Table>,
    tool: u32,
    files: Option<u64>,
    now: Instant,
) -> Result<Opened> {
    batches.open(
        process(tool),
        format!("command of {tool}"),
        (Duration::ZERO, files_only(files)),
        now,
    )
}

/// The key of an age identity, as tickets and a batch's seeds know it.
fn credential(byte: u8) -> KeyId {
    KeyId::of(CredentialKey::new("skagent:age", &[byte; 32]))
}

fn seed(byte: u8) -> Result<Seed> {
    Seed::from_bytes(&[byte; 32])
}

fn device(inode: u64) -> DeviceIdentity {
    DeviceIdentity::new("/dev/hidraw0", 1, inode, (0, 0))
}

/// A file key, and the stanza that wraps it for the identity of `seed`.
fn file_for(seed: &Seed, byte: u8) -> Result<(FileKey, Stanza)> {
    let file_key = FileKey::from_bytes(&[byte; 16])?;
    let stanza = seed.recipient()?.wrap(&file_key, &[byte; 64])?;
    Ok((file_key, stanza))
}

/// Counts the file the request that derived the seed `byte` decrypted, and
/// keeps that seed for the credential `byte`, derived on `device(1)`, as
/// the agent does.
fn keep(batches: &mut Batches<Table>, opened: &Opened, byte: u8, now: Instant) -> Result<bool> {
    batches
        .count(opened.id, Counted::Files)
        .map_err(anyhow::Error::new)?;
    let seed = seed(byte)?;
    let recipient = seed.recipient()?;
    batches.keep(
        opened.id,
        credential(byte),
        (&seed, recipient),
        device(1),
        now,
    )
}

/// What the batch answers a request for the credential `byte` with one
/// stanza, with every security key plugged in.
fn ask(
    batches: &mut Batches<Table>,
    opened: &Opened,
    byte: u8,
    named: Option<&Recipient>,
    stanza: &Stanza,
    now: Instant,
) -> Result<Served> {
    let identity = named.map_or(Identity::AtHand, |named| Identity::Named(named.clone()));
    ask_for(batches, opened, byte, &identity, stanza, now)
}

/// [`ask`], for a request with `identity`.
fn ask_for(
    batches: &mut Batches<Table>,
    opened: &Opened,
    byte: u8,
    identity: &Identity,
    stanza: &Stanza,
    now: Instant,
) -> Result<Served> {
    batches.unwrap(
        opened.id,
        &credential(byte),
        identity,
        std::slice::from_ref(stanza),
        now,
        |_| true,
    )
}

fn later(now: Instant, seconds: u64) -> Result<Instant> {
    now.checked_add(Duration::from_secs(seconds))
        .context("a later time")
}

#[test]
fn a_batch_lasts_what_was_asked_but_never_longer_than_allowed() -> Result<()> {
    let now = Instant::now();
    let mut batches = Batches::new(Table::usual(), LIMIT);
    ensure!(batches.limit() == LIMIT && batches.is_empty());
    let whole = batches.open(
        process(10),
        "a".to_owned(),
        (Duration::ZERO, Numbers::default()),
        now,
    )?;
    ensure!(whole.lasts == LIMIT && whole.deadline == later(now, 600)?);
    ensure!(whole.command == "a");
    let shorter = batches.open(
        process(10),
        "b".to_owned(),
        (Duration::from_mins(1), Numbers::default()),
        now,
    )?;
    ensure!(shorter.lasts == Duration::from_mins(1) && shorter.deadline == later(now, 60)?);
    let longer = batches.open(
        process(10),
        "c".to_owned(),
        (Duration::from_hours(2), Numbers::default()),
        now,
    )?;
    ensure!(longer.lasts == LIMIT, "longer than allowed");
    ensure!(whole.id != shorter.id && shorter.id != longer.id);
    ensure!(batches.len() == 3 && batches.running() == 3 && batches.seeds() == 0);

    // A process that is gone gets none, nor does anyone with a limit of zero.
    ensure!(
        batches
            .open(
                (50, 150),
                "gone".to_owned(),
                (Duration::ZERO, Numbers::default()),
                now
            )
            .is_err()
    );
    batches.set_limit(Duration::ZERO);
    ensure!(
        open(&mut batches, 10, now).is_err(),
        "opened with batches turned off"
    );
    Ok(())
}

#[test]
fn there_are_only_so_many_batches_at_once() -> Result<()> {
    let now = Instant::now();
    let mut batches = Batches::new(Table::usual(), LIMIT);
    let mut opened = Vec::new();
    for _ in 0..MAX_BATCHES {
        opened.push(open(&mut batches, 10, now)?);
    }
    ensure!(open(&mut batches, 10, now).is_err(), "one too many");
    // An ended one still counts until its tool is gone.
    let first = opened.first().context("a batch")?;
    ensure!(batches.end(first.id, Ended::Stopped));
    ensure!(open(&mut batches, 10, now).is_err());
    ensure!(
        batches
            .close(first.id)
            .map(|(counts, ended)| (counts.files, ended))
            == Some((0, Some(Ended::Stopped)))
    );
    ensure!(batches.close(first.id).is_none(), "closed twice");
    open(&mut batches, 10, now)?;
    Ok(())
}

#[test]
fn members_are_what_the_tool_started() -> Result<()> {
    let now = Instant::now();
    let table = Table::usual();
    let mut batches = Batches::new(table.clone(), LIMIT);
    ensure!(
        member_of(&mut batches, 30, now).is_none(),
        "a member of no batch"
    );
    let opened = open(&mut batches, 10, now)?;
    for pid in [20, 30] {
        ensure!(member_of(&mut batches, pid, now).as_deref() == Some("command of 10"));
    }
    ensure!(
        member_of(&mut batches, 40, now).is_none(),
        "an outsider is a member"
    );
    ensure!(
        member_of(&mut batches, 10, now).is_none(),
        "the tool is its own member"
    );
    ensure!(member_of(&mut batches, 1, now).is_none());

    // How long the batch still lasts is told with it.
    let member = running_member(&mut batches, 30, later(now, 100)?).context("a member")?;
    ensure!(member.id == opened.id && member.remaining == Duration::from_secs(500));
    ensure!(member.directory.is_none() && opened.directory.is_none());

    // Of two batches around a process, the inner one is its own.
    let inner = open(&mut batches, 20, now)?;
    ensure!(member_of(&mut batches, 30, now).as_deref() == Some("command of 20"));
    ensure!(member_of(&mut batches, 20, now).as_deref() == Some("command of 10"));
    // An ended batch has no members; the one around it still does.
    ensure!(batches.end(inner.id, Ended::Stopped));
    ensure!(member_of(&mut batches, 30, now).as_deref() == Some("command of 10"));

    // A process that got a member's pid isn't one.
    table.exit(30);
    table.reuse(30, 20);
    ensure!(member_of(&mut batches, 30, now).is_none(), "by pid alone");
    Ok(())
}

#[test]
fn a_batch_tells_its_members_where_its_command_runs() -> Result<()> {
    let now = Instant::now();
    let mut batches = Batches::new(Table::usual(), LIMIT);
    let opened = batches.open(
        process(10),
        Command {
            words: "agenix rekey".to_owned(),
            directory: Some("~/nixos-config".to_owned()),
        },
        (Duration::ZERO, Numbers::default()),
        now,
    )?;
    ensure!(opened.command == "agenix rekey");
    ensure!(opened.directory.as_deref() == Some("~/nixos-config"));
    let member = running_member(&mut batches, 30, now).context("a member")?;
    ensure!(member.command == "agenix rekey");
    ensure!(member.directory.as_deref() == Some("~/nixos-config"));
    Ok(())
}

#[test]
fn the_seed_of_the_first_request_serves_the_following() -> Result<()> {
    let now = Instant::now();
    let mut batches = Batches::new(Table::usual(), LIMIT);
    let opened = open(&mut batches, 10, now)?;
    let (file_key, stanza) = file_for(&seed(7)?, 1)?;

    // Nothing is kept before a request derived it.
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &stanza, now)?,
        Served::NotKept
    ));
    ensure!(batches.seeds() == 0);
    ensure!(
        !opened.progress.borrow().keeps,
        "keeps before anything was derived"
    );
    ensure!(keep(&mut batches, &opened, 7, now)?);
    ensure!(batches.seeds() == 1);
    let told = Progress {
        counts: files(1, None),
        keeps: true,
        ended: None,
    };
    ensure!(*opened.progress.borrow() == told);

    let Served::FileKey(Some(unwrapped)) = ask(&mut batches, &opened, 7, None, &stanza, now)?
    else {
        bail!("not served from the kept seed");
    };
    ensure!(unwrapped.expose() == file_key.expose());
    ensure!(opened.progress.borrow().counts.files == 2);

    // A file for somebody else isn't opened, and doesn't count.
    let (_, foreign) = file_for(&seed(8)?, 2)?;
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &foreign, now)?,
        Served::FileKey(None)
    ));
    ensure!(opened.progress.borrow().counts.files == 2);

    // A request that names its identity gets that one or nothing.
    let own = seed(7)?.recipient()?;
    let other = seed(8)?.recipient()?;
    ensure!(matches!(
        ask(&mut batches, &opened, 7, Some(&own), &stanza, now)?,
        Served::FileKey(Some(_))
    ));
    ensure!(matches!(
        ask(&mut batches, &opened, 7, Some(&other), &stanza, now)?,
        Served::AnotherIdentity
    ));
    ensure!(opened.progress.borrow().counts.files == 3);

    // Another identity has no seed here, and another batch doesn't have
    // this one's.
    ensure!(matches!(
        ask(&mut batches, &opened, 8, None, &foreign, now)?,
        Served::NotKept
    ));
    let second = open(&mut batches, 10, now)?;
    ensure!(matches!(
        ask(&mut batches, &second, 7, None, &stanza, now)?,
        Served::NotKept
    ));
    Ok(())
}

/// A batch that keeps the seed 7, and a stanza for it.
fn kept(table: &Table, now: Instant) -> Result<(Batches<Table>, Opened, Stanza)> {
    let mut batches = Batches::new(table.clone(), LIMIT);
    let opened = open(&mut batches, 10, now)?;
    ensure!(keep(&mut batches, &opened, 7, now)?);
    let (_, stanza) = file_for(&seed(7)?, 1)?;
    Ok((batches, opened, stanza))
}

/// The batch is over for `reason`: its seed is wiped, and it serves, keeps
/// and has nothing any more, whatever the time and the processes.
fn over(
    batches: &mut Batches<Table>,
    opened: &Opened,
    stanza: &Stanza,
    reason: Ended,
    now: Instant,
) -> Result<()> {
    ensure!(batches.seeds() == 0, "{reason}: the seed is still kept");
    ensure!(batches.running() == 0, "{reason}: still running");
    ensure!(
        opened.progress.borrow().ended == Some(reason),
        "{reason}: told {:?}",
        opened.progress.borrow().ended
    );
    ensure!(
        !opened.progress.borrow().keeps,
        "{reason}: told that it keeps a seed"
    );
    ensure!(
        matches!(ask(batches, opened, 7, None, stanza, now)?, Served::NotKept),
        "{reason}: served"
    );
    ensure!(
        !keep(batches, opened, 7, now)?,
        "{reason}: kept a seed again"
    );
    ensure!(batches.seeds() == 0);
    ensure!(
        member_of(batches, 30, now).is_none(),
        "{reason}: has members"
    );
    ensure!(
        !batches.end(opened.id, Ended::Stopped),
        "{reason}: ended twice"
    );
    ensure!(
        opened.progress.borrow().ended == Some(reason),
        "the reason changed"
    );
    Ok(())
}

#[test]
fn a_batch_is_over_when_its_time_is_up() -> Result<()> {
    let now = Instant::now();
    let (mut batches, opened, stanza) = kept(&Table::usual(), now)?;
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &stanza, later(now, 599)?)?,
        Served::FileKey(Some(_))
    ));
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &stanza, later(now, 600)?)?,
        Served::NotKept
    ));
    // Not even at an earlier time again.
    over(&mut batches, &opened, &stanza, Ended::TimeUp, now)?;

    // Asking who is a member notices it too, and so does keeping.
    let (mut batches, opened, stanza) = kept(&Table::usual(), now)?;
    ensure!(member_of(&mut batches, 30, later(now, 600)?).is_none());
    over(&mut batches, &opened, &stanza, Ended::TimeUp, now)?;
    let mut batches = Batches::new(Table::usual(), LIMIT);
    let opened = open(&mut batches, 10, now)?;
    ensure!(
        !keep(&mut batches, &opened, 7, later(now, 600)?)?,
        "kept after the time"
    );
    ensure!(opened.progress.borrow().ended == Some(Ended::TimeUp));
    Ok(())
}

#[test]
fn a_batch_is_over_when_its_tool_is_gone() -> Result<()> {
    let now = Instant::now();
    let table = Table::usual();
    let (mut batches, opened, stanza) = kept(&table, now)?;
    table.exit(10);
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &stanza, now)?,
        Served::NotKept
    ));
    // Not even for a process that got the tool's pid.
    table.reuse(10, 1);
    over(&mut batches, &opened, &stanza, Ended::ToolGone, now)?;

    let table = Table::usual();
    let (mut batches, opened, stanza) = kept(&table, now)?;
    table.exit(10);
    ensure!(member_of(&mut batches, 30, now).is_none());
    over(&mut batches, &opened, &stanza, Ended::ToolGone, now)?;

    let table = Table::usual();
    let mut batches = Batches::new(table.clone(), LIMIT);
    let opened = open(&mut batches, 10, now)?;
    table.exit(10);
    ensure!(
        !keep(&mut batches, &opened, 7, now)?,
        "kept for a tool that is gone"
    );
    Ok(())
}

#[test]
fn a_batch_is_over_when_the_security_key_is_unplugged() -> Result<()> {
    let now = Instant::now();
    let (mut batches, opened, stanza) = kept(&Table::usual(), now)?;
    let asked = std::cell::Cell::new(None);
    let served = batches.unwrap(
        opened.id,
        &credential(7),
        &Identity::AtHand,
        std::slice::from_ref(&stanza),
        now,
        |device| {
            asked.set(Some(device.clone() == self::device(1)));
            false
        },
    )?;
    ensure!(matches!(served, Served::NotKept));
    ensure!(
        asked.take() == Some(true),
        "not asked about the seed's security key"
    );
    // Plugged in again, it is another plug-in: the batch stays over.
    over(&mut batches, &opened, &stanza, Ended::Unplugged, now)?;
    Ok(())
}

#[test]
fn a_batch_is_over_when_it_is_stopped_or_pins_are_evicted() -> Result<()> {
    let now = Instant::now();
    let (mut batches, opened, stanza) = kept(&Table::usual(), now)?;
    ensure!(batches.end(opened.id, Ended::Stopped));
    over(&mut batches, &opened, &stanza, Ended::Stopped, now)?;

    let (mut batches, opened, stanza) = kept(&Table::usual(), now)?;
    let second = open(&mut batches, 10, now)?;
    ensure!(batches.end_all(Ended::PinsEvicted) == 2);
    ensure!(second.progress.borrow().ended == Some(Ended::PinsEvicted));
    over(&mut batches, &opened, &stanza, Ended::PinsEvicted, now)?;
    ensure!(batches.end_all(Ended::PinsEvicted) == 0);
    Ok(())
}

#[test]
fn the_sweep_ends_batches_nobody_asks() -> Result<()> {
    let now = Instant::now();
    let present = |_: &DeviceIdentity| true;

    let (mut batches, opened, stanza) = kept(&Table::usual(), now)?;
    ensure!(batches.sweep(later(now, 599)?, present).is_empty());
    ensure!(batches.seeds() == 1, "swept a running batch");
    ensure!(batches.sweep(later(now, 600)?, present) == vec![(opened.id, Ended::TimeUp)]);
    over(&mut batches, &opened, &stanza, Ended::TimeUp, now)?;
    ensure!(
        batches.sweep(later(now, 700)?, present).is_empty(),
        "swept twice"
    );

    let table = Table::usual();
    let (mut batches, opened, stanza) = kept(&table, now)?;
    table.exit(10);
    ensure!(batches.sweep(now, present) == vec![(opened.id, Ended::ToolGone)]);
    over(&mut batches, &opened, &stanza, Ended::ToolGone, now)?;

    let (mut batches, opened, stanza) = kept(&Table::usual(), now)?;
    // A batch without a seed doesn't mind which security keys are there.
    let without = open(&mut batches, 10, now)?;
    ensure!(
        batches.sweep(now, |device| *device != self::device(1))
            == vec![(opened.id, Ended::Unplugged)]
    );
    ensure!(without.progress.borrow().ended.is_none());
    ensure!(batches.end(without.id, Ended::Stopped));
    over(&mut batches, &opened, &stanza, Ended::Unplugged, now)?;
    Ok(())
}

#[test]
fn closing_a_batch_drops_its_seed_and_tells_how_it_went() -> Result<()> {
    let now = Instant::now();
    let (mut batches, opened, stanza) = kept(&Table::usual(), now)?;
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &stanza, now)?,
        Served::FileKey(Some(_))
    ));
    ensure!(
        batches
            .close(opened.id)
            .map(|(counts, ended)| (counts.files, ended))
            == Some((2, None))
    );
    ensure!(batches.is_empty() && batches.seeds() == 0);
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &stanza, now)?,
        Served::NotKept
    ));
    ensure!(!keep(&mut batches, &opened, 7, now)?);
    ensure!(member_of(&mut batches, 30, now).is_none());
    // Whoever shows the batch learns that it is gone.
    ensure!(
        opened.progress.has_changed().is_err(),
        "the progress is still open"
    );
    Ok(())
}

#[test]
fn the_notification_of_a_batch_says_what_it_does_and_how_it_ended() {
    let running = Notice::running(
        "agenix rekey",
        files(37, None),
        Duration::from_millis(540_001),
    );
    assert_eq!(running.summary, "skagent batch: agenix rekey");
    assert_eq!(
        running.body,
        "37 files decrypted without a touch. Ends with the command, or in 10 minutes at most."
    );
    assert!(
        Notice::running("x", files(1, None), LIMIT)
            .body
            .starts_with("1 file decrypted")
    );
    // The first file may have been for somebody else.
    assert!(
        Notice::running("x", files(0, None), LIMIT)
            .body
            .starts_with("No file decrypted")
    );

    let ended = Notice::ended("agenix rekey", files(37, None), Ended::Unplugged);
    assert_eq!(ended.summary, running.summary);
    assert_eq!(
        ended.body,
        "Ended: the security key was unplugged. 37 files decrypted; the command's further ones \
         take a touch each."
    );
    for reason in [
        Ended::Stopped,
        Ended::TimeUp,
        Ended::PinsEvicted,
        Ended::ToolGone,
    ] {
        assert!(
            Notice::ended("x", files(1, None), reason)
                .body
                .starts_with(&format!("Ended: {reason}. 1 file "))
        );
    }
}

/// A batch for a number of files counts the first one, which took the
/// touch, and those served from its seed, and ends with the last.
#[test]
fn a_batch_for_a_number_of_files_ends_with_the_last() -> Result<()> {
    let now = Instant::now();
    let mut batches = Batches::new(Table::usual(), LIMIT);
    let opened = open_for(&mut batches, 10, Some(3), now)?;
    ensure!(
        opened.numbers.files == Some(3) && opened.progress.borrow().counts.numbers.files == Some(3)
    );
    ensure!(
        running_member(&mut batches, 30, now)
            .context("a member")?
            .allowed
            == Some(3)
    );
    let (_, stanza) = file_for(&seed(7)?, 1)?;
    ensure!(keep(&mut batches, &opened, 7, now)?);
    // A file for somebody else opens nothing, and doesn't count.
    let (_, foreign) = file_for(&seed(8)?, 2)?;
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &foreign, now)?,
        Served::FileKey(None)
    ));
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &stanza, now)?,
        Served::FileKey(Some(_))
    ));
    ensure!(opened.progress.borrow().ended.is_none());
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &stanza, now)?,
        Served::FileKey(Some(_))
    ));
    // The third was the last: nothing kept, and nothing served after it.
    let told = *opened.progress.borrow();
    ensure!(
        told.counts.files == 3 && told.ended == Some(Ended::UsedUp) && !told.keeps,
        "{told:?}"
    );
    ensure!(batches.seeds() == 0 && batches.running() == 0);
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &stanza, now)?,
        Served::UsedUp
    ));
    ensure!(
        batches.count(opened.id, Counted::Files) == Err(UsedUp(Counted::Files)),
        "a touched file counted past the last"
    );
    Ok(())
}

/// The members of a batch that decrypted its files are refused, not
/// served as strangers with a touch, as long as its tool runs.
#[test]
fn a_used_up_batch_keeps_its_members_to_refuse_them() -> Result<()> {
    let now = Instant::now();
    let table = Table::usual();
    let mut batches = Batches::new(table.clone(), LIMIT);
    let opened = open_for(&mut batches, 10, Some(1), now)?;
    // The one file it is for: counted, and its seed isn't kept.
    ensure!(
        !keep(&mut batches, &opened, 7, now)?,
        "kept a seed after the last file"
    );
    ensure!(batches.seeds() == 0);
    ensure!(used_up_for(&mut batches, 30, now) == Some(1));
    ensure!(member_of(&mut batches, 30, now).is_none());
    ensure!(
        used_up_for(&mut batches, 40, now).is_none(),
        "an outsider is refused"
    );
    // Its time running out changes nothing about that.
    ensure!(used_up_for(&mut batches, 30, later(now, 601)?) == Some(1));
    // A batch that ended otherwise has no members.
    let stopped = open(&mut batches, 20, now)?;
    ensure!(batches.end(stopped.id, Ended::Stopped));
    ensure!(
        used_up_for(&mut batches, 30, now) == Some(1),
        "the outer one refuses"
    );
    table.exit(30);
    table.exit(20);
    table.exit(10);
    ensure!(
        batches
            .close(opened.id)
            .map(|(counts, ended)| (counts.files, ended))
            == Some((1, Some(Ended::UsedUp)))
    );
    Ok(())
}

/// Files asked for at once can't go past the number: a file that took a
/// touch while another member's took the last one isn't handed out.
#[test]
fn files_asked_for_at_once_dont_go_past_the_number() -> Result<()> {
    let now = Instant::now();
    let mut batches = Batches::new(Table::usual(), LIMIT);
    let opened = open_for(&mut batches, 10, Some(2), now)?;
    ensure!(keep(&mut batches, &opened, 7, now)?);
    let (_, stanza) = file_for(&seed(7)?, 1)?;
    // Meanwhile another member is at the security key for identity 8.
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &stanza, now)?,
        Served::FileKey(Some(_))
    ));
    ensure!(batches.count(opened.id, Counted::Files) == Err(UsedUp(Counted::Files)));
    ensure!(opened.progress.borrow().counts.files == 2);
    Ok(())
}

#[test]
fn a_batch_for_no_files_isnt_opened() -> Result<()> {
    let mut batches = Batches::new(Table::usual(), LIMIT);
    ensure!(open_for(&mut batches, 10, Some(0), Instant::now()).is_err());
    ensure!(batches.is_empty());
    Ok(())
}

#[test]
fn the_notification_of_a_batch_for_a_number_of_files_counts_down() {
    let running = Notice::running("agenix rekey", files(12, Some(30)), LIMIT);
    assert_eq!(
        running.body,
        "12 of 30 files decrypted without a touch. Ends with the command, after its last \
         file, or in 10 minutes at most."
    );
    assert!(
        Notice::running("x", files(0, Some(1)), LIMIT)
            .body
            .starts_with("0 of 1 file decrypted")
    );
    assert_eq!(
        Notice::ended("agenix rekey", files(30, Some(30)), Ended::UsedUp).body,
        "Ended: 30 of 30 files decrypted. The command's further ones are refused."
    );
    assert!(
        Notice::ended("x", files(3, Some(30)), Ended::TimeUp)
            .body
            .starts_with("Ended: its time is up. 3 of 30 files decrypted;")
    );
}

/// A request whose identity names several keys is served from the seed of
/// any of them, named in full or by its hash, and of no other.
#[test]
fn a_seed_serves_an_identity_of_several_keys_that_names_it() -> Result<()> {
    let now = Instant::now();
    let table = Table::usual();
    let (mut batches, opened, stanza) = kept(&table, now)?;
    let own = seed(7)?.recipient()?;
    let other = seed(8)?.recipient()?;
    let naming = Identity::AnyOf(vec![
        Entry::Full(other.clone()),
        Entry::Hashed(RecipientHash::of(&own)),
    ]);
    ensure!(matches!(
        ask_for(&mut batches, &opened, 7, &naming, &stanza, now)?,
        Served::FileKey(Some(_))
    ));
    let elsewhere = Identity::AnyOf(vec![Entry::Hashed(RecipientHash::of(&other))]);
    ensure!(matches!(
        ask_for(&mut batches, &opened, 7, &elsewhere, &stanza, now)?,
        Served::AnotherIdentity
    ));
    Ok(())
}

/// A batch of `tool` with `numbers`.
fn open_with(
    batches: &mut Batches<Table>,
    tool: u32,
    numbers: Numbers,
    now: Instant,
) -> Result<Opened> {
    batches.open(
        process(tool),
        format!("command of {tool}"),
        (Duration::ZERO, numbers),
        now,
    )
}

/// The batch the process `pid` belongs to for `what`: its command, or the
/// number it is used up at.
fn membership(
    batches: &mut Batches<Table>,
    pid: u32,
    what: Counted,
    now: Instant,
) -> Option<Result<String, u64>> {
    let (pid, pin) = process(pid);
    match batches.member(Pinned { pid, pin: &pin }, what, now)? {
        Membership::Running(member) => Some(Ok(member.command)),
        Membership::UsedUp { number, .. } => Some(Err(number)),
    }
}

/// An SSH key, as tickets and a batch know it.
fn ssh_key(byte: u8) -> KeyId {
    KeyId::of(CredentialKey::new("ssh:", &[byte; 32]))
}

fn derived_seed(byte: u8) -> Result<DerivedSeed> {
    DerivedSeed::from_device_output(KeyType::Ed25519, &SecretBuffer::from_slice(&[byte; 32])?)
}

const LOGINS: Scope = Scope {
    logins: true,
    data: false,
    forwarded: false,
};

const DATA: Scope = Scope {
    logins: false,
    data: true,
    forwarded: false,
};

/// Counts the signature that started the batch for the SSH key `byte`, and
/// keeps what lets it sign `covers`: its seed `byte`, or a grant.
fn keep_ssh(
    batches: &mut Batches<Table>,
    opened: &Opened,
    (byte, seed): (u8, Option<&DerivedSeed>),
    covers: Scope,
    now: Instant,
) -> Result<bool> {
    batches
        .count(opened.id, Counted::Signatures)
        .map_err(anyhow::Error::new)?;
    let keeping = seed.map_or(Keeping::Grant, Keeping::Seed);
    batches.keep_key(opened.id, ssh_key(byte), (keeping, covers), device(1), now)
}

/// What the batch does with a request of the SSH key `byte` that needs
/// `needs`, with every security key plugged in.
fn sign(
    batches: &mut Batches<Table>,
    opened: &Opened,
    byte: u8,
    needs: Scope,
    now: Instant,
) -> Result<Signed> {
    batches.sign(opened.id, &ssh_key(byte), (needs, b"to sign"), now, |_| {
        true
    })
}

/// A batch serves decryptions and signatures; with numbers, only what it
/// has one for: the other kind is an ordinary request of the batch's
/// command, neither served nor refused.
#[test]
fn a_batch_serves_what_it_has_a_number_for() -> Result<()> {
    let now = Instant::now();
    for (numbers, files, signatures) in [
        (Numbers::default(), true, true),
        (files_only(Some(3)), true, false),
        (
            Numbers {
                files: None,
                signatures: Some(5),
            },
            false,
            true,
        ),
        (
            Numbers {
                files: Some(3),
                signatures: Some(5),
            },
            true,
            true,
        ),
    ] {
        let mut batches = Batches::new(Table::usual(), LIMIT);
        open_with(&mut batches, 10, numbers, now)?;
        ensure!(
            membership(&mut batches, 30, Counted::Files, now).is_some() == files,
            "{numbers:?}"
        );
        ensure!(
            membership(&mut batches, 30, Counted::Signatures, now).is_some() == signatures,
            "{numbers:?}"
        );
        ensure!(membership(&mut batches, 40, Counted::Signatures, now).is_none());
    }
    // Nested: the newest that serves it.
    let table = Table::usual();
    table.start(50, 30);
    let mut batches = Batches::new(table, LIMIT);
    open_with(&mut batches, 10, files_only(Some(3)), now)?;
    let inner = Numbers {
        files: None,
        signatures: Some(5),
    };
    batches.open(
        process(30),
        "inner".to_owned(),
        (Duration::ZERO, inner),
        now,
    )?;
    ensure!(membership(&mut batches, 50, Counted::Files, now) == Some(Ok("command of 10".into())));
    ensure!(membership(&mut batches, 50, Counted::Signatures, now) == Some(Ok("inner".into())));
    ensure!(
        batches
            .open(
                process(10),
                "x".to_owned(),
                (
                    Duration::ZERO,
                    Numbers {
                        files: None,
                        signatures: Some(0)
                    }
                ),
                now
            )
            .is_err(),
        "a batch for no signatures"
    );
    Ok(())
}

/// A credential whose PIN can't be cached any more takes what batches keep
/// for its keys with it, a seed and a grant alike; the batch goes on, and
/// keeps what it keeps for other credentials.
#[test]
fn a_credential_that_keeps_no_pin_takes_what_batches_keep_for_it() -> Result<()> {
    let now = Instant::now();
    let mut batches = Batches::new(Table::usual(), LIMIT);
    let opened = open(&mut batches, 10, now)?;
    let seed = derived_seed(1)?;
    ensure!(keep_ssh(
        &mut batches,
        &opened,
        (1, Some(&seed)),
        LOGINS,
        now
    )?);
    ensure!(keep_ssh(&mut batches, &opened, (2, None), LOGINS, now)?);
    ensure!(batches.forget_credential(&CredentialKey::new("ssh:", &[9; 32])) == 0);
    ensure!(batches.forget_credential(ssh_key(1).credential()) == 1);
    ensure!(matches!(
        sign(&mut batches, &opened, 1, LOGINS, now)?,
        Signed::NotKept
    ));
    ensure!(matches!(
        sign(&mut batches, &opened, 2, LOGINS, now)?,
        Signed::Granted
    ));
    ensure!(batches.forget_credential(ssh_key(2).credential()) == 1);
    ensure!(matches!(
        sign(&mut batches, &opened, 2, LOGINS, now)?,
        Signed::NotKept
    ));
    ensure!(batches.seeds() == 0 && opened.progress.borrow().ended.is_none());
    Ok(())
}

/// What a batch keeps for an SSH key after its first signature: a derived
/// key's seed signs, a native key's grant lets it sign with `up=false`;
/// each only what its settings covered, and only for its own key.
#[test]
fn an_ssh_key_signs_from_what_the_batch_keeps_for_it() -> Result<()> {
    let now = Instant::now();
    let mut batches = Batches::new(Table::usual(), LIMIT);
    let opened = open(&mut batches, 10, now)?;
    ensure!(matches!(
        sign(&mut batches, &opened, 1, LOGINS, now)?,
        Signed::NotKept
    ));
    let seed = derived_seed(1)?;
    ensure!(keep_ssh(
        &mut batches,
        &opened,
        (1, Some(&seed)),
        LOGINS,
        now
    )?);
    ensure!(keep_ssh(
        &mut batches,
        &opened,
        (2, None),
        LOGINS.and(DATA),
        now
    )?);
    ensure!(batches.seeds() == 2 && opened.progress.borrow().keeps);
    let Signed::Signature(signature) = sign(&mut batches, &opened, 1, LOGINS, now)? else {
        bail!("the kept seed didn't sign");
    };
    ensure!(seed.public_key()?.verify(b"to sign", &signature).is_ok());
    // Signed data, which the derived key's settings didn't cover: ordinary.
    ensure!(matches!(
        sign(&mut batches, &opened, 1, DATA, now)?,
        Signed::NotKept
    ));
    ensure!(matches!(
        sign(&mut batches, &opened, 2, DATA, now)?,
        Signed::Granted
    ));
    // Another key, nothing kept.
    ensure!(matches!(
        sign(&mut batches, &opened, 3, LOGINS, now)?,
        Signed::NotKept
    ));
    // Two first signatures, one from the seed, one granted.
    ensure!(opened.progress.borrow().counts.signatures == 4);
    ensure!(
        Notice::running("x", opened.progress.borrow().counts, LIMIT).body
            == "4 signatures made without a touch. Ends with the command, or in 10 minutes at most."
    );

    // A removed key goes, the batch goes on.
    ensure!(batches.forget(&ssh_key(1)) == 1);
    ensure!(matches!(
        sign(&mut batches, &opened, 1, LOGINS, now)?,
        Signed::NotKept
    ));
    ensure!(matches!(
        sign(&mut batches, &opened, 2, LOGINS, now)?,
        Signed::Granted
    ));
    ensure!(opened.progress.borrow().ended.is_none());

    // Unplugged: over.
    ensure!(matches!(
        batches.sign(opened.id, &ssh_key(2), (LOGINS, b"x"), now, |_| false)?,
        Signed::NotKept
    ));
    ensure!(opened.progress.borrow().ended == Some(Ended::Unplugged));
    ensure!(batches.seeds() == 0);
    ensure!(!keep_ssh(&mut batches, &opened, (2, None), LOGINS, now)?);
    Ok(())
}

/// A batch for a number of signatures counts each, the first included,
/// and refuses its members' further signatures; decryptions go on to
/// their own number, and the batch is over once both are reached.
#[test]
fn a_batch_for_a_number_of_signatures_counts_each_kind_apart() -> Result<()> {
    let now = Instant::now();
    let mut batches = Batches::new(Table::usual(), LIMIT);
    let numbers = Numbers {
        files: Some(2),
        signatures: Some(2),
    };
    let opened = open_with(&mut batches, 10, numbers, now)?;
    ensure!(keep(&mut batches, &opened, 7, now)?);
    let seed = derived_seed(1)?;
    ensure!(keep_ssh(
        &mut batches,
        &opened,
        (1, Some(&seed)),
        LOGINS,
        now
    )?);
    ensure!(matches!(
        sign(&mut batches, &opened, 1, LOGINS, now)?,
        Signed::Signature(_)
    ));
    // The signatures are done: refused, and nothing is kept for them.
    ensure!(matches!(
        sign(&mut batches, &opened, 1, LOGINS, now)?,
        Signed::UsedUp
    ));
    ensure!(batches.count(opened.id, Counted::Signatures) == Err(UsedUp(Counted::Signatures)));
    ensure!(!batches.keep_key(
        opened.id,
        ssh_key(3),
        (Keeping::Grant, LOGINS),
        device(1),
        now
    )?);
    ensure!(membership(&mut batches, 30, Counted::Signatures, now) == Some(Err(2)));
    ensure!(batches.seeds() == 1, "the identity's seed goes on");
    // Decryptions go on to their own number.
    ensure!(membership(&mut batches, 30, Counted::Files, now) == Some(Ok("command of 10".into())));
    ensure!(opened.progress.borrow().ended.is_none());
    let (_, stanza) = file_for(&seed_for_files()?, 7)?;
    ensure!(matches!(
        ask(&mut batches, &opened, 7, None, &stanza, now)?,
        Served::FileKey(Some(_))
    ));
    ensure!(opened.progress.borrow().ended == Some(Ended::UsedUp));
    ensure!(membership(&mut batches, 30, Counted::Files, now) == Some(Err(2)));
    ensure!(
        Notice::ended("x", opened.progress.borrow().counts, Ended::UsedUp).body
            == "Ended: 2 of 2 files decrypted and 2 of 2 signatures made. The command's further \
                ones are refused."
    );
    Ok(())
}

/// The seed `keep` keeps for the identity 7.
fn seed_for_files() -> Result<Seed> {
    seed(7)
}

#[test]
fn the_notification_counts_signatures_next_to_files() {
    let signatures = |count, number| Counts {
        files: 0,
        signatures: count,
        numbers: Numbers {
            files: None,
            signatures: number,
        },
    };
    assert_eq!(
        Notice::running("ansible", signatures(12, Some(50)), LIMIT).body,
        "12 of 50 signatures made without a touch. Ends with the command, after its last \
         signature, or in 10 minutes at most."
    );
    assert_eq!(
        Notice::running("x", signatures(1, None), LIMIT).body,
        "1 signature made without a touch. Ends with the command, or in 10 minutes at most."
    );
    let both = Counts {
        files: 3,
        signatures: 1,
        numbers: Numbers::default(),
    };
    assert_eq!(
        Notice::ended("x", both, Ended::Stopped).body,
        "Ended: stopped by the user. 3 files decrypted and 1 signature made; the command's \
         further ones take a touch each."
    );
    assert_eq!(
        Notice::running(
            "x",
            Counts {
                numbers: Numbers {
                    files: Some(3),
                    signatures: Some(9),
                },
                ..both
            },
            LIMIT
        )
        .body,
        "3 of 3 files decrypted and 1 of 9 signatures made without a touch. Ends with the \
         command, after its last file and signature, or in 10 minutes at most."
    );
}

/// A signature the batch granted is handed out while the batch runs, and
/// once it did all it was started for (the signature counted), never once
/// it ended otherwise or is gone, its time is up or its tool gone, also
/// after it did all it was for.
#[test]
fn what_a_batch_granted_is_handed_out_only_while_it_serves() -> Result<()> {
    let now = Instant::now();
    let table = Table::usual();
    let mut batches = Batches::new(table.clone(), LIMIT);
    let running = open(&mut batches, 10, now)?;
    ensure!(batches.still_serves(running.id, now));
    let one = Numbers {
        files: None,
        signatures: Some(1),
    };
    let used_up = open_with(&mut batches, 10, one, now)?;
    // Its one signature is counted: it did all it was for, and keeps
    // nothing for more.
    ensure!(!keep_ssh(&mut batches, &used_up, (2, None), LOGINS, now)?);
    ensure!(used_up.progress.borrow().ended == Some(Ended::UsedUp));
    ensure!(batches.still_serves(used_up.id, now));
    // Its time is up: whatever was counted before isn't handed out after.
    ensure!(!batches.still_serves(used_up.id, later(now, 600)?));
    ensure!(!batches.still_serves(running.id, later(now, 600)?));
    ensure!(batches.still_serves(used_up.id, later(now, 599)?));
    ensure!(batches.end(running.id, Ended::Stopped));
    ensure!(!batches.still_serves(running.id, now));
    // Its tool is gone.
    table.exit(10);
    ensure!(!batches.still_serves(used_up.id, now));
    ensure!(batches.close(used_up.id).is_some());
    ensure!(!batches.still_serves(used_up.id, now));
    Ok(())
}

/// A member's prompt offers what is left of the batch's number, not the
/// number: a second key's first signature comes after the first key's.
#[test]
fn a_member_is_offered_what_is_left() -> Result<()> {
    let now = Instant::now();
    let mut batches = Batches::new(Table::usual(), LIMIT);
    let numbers = Numbers {
        files: Some(3),
        signatures: Some(5),
    };
    let opened = open_with(&mut batches, 10, numbers, now)?;
    let allowed = |batches: &mut Batches<Table>, what| -> Result<Option<u64>> {
        let (pid, pin) = process(30);
        match batches.member(Pinned { pid, pin: &pin }, what, now) {
            Some(Membership::Running(member)) => Ok(member.allowed),
            other => bail!("{other:?}"),
        }
    };
    ensure!(allowed(&mut batches, Counted::Signatures)? == Some(5));
    ensure!(keep_ssh(&mut batches, &opened, (1, None), LOGINS, now)?);
    ensure!(matches!(
        sign(&mut batches, &opened, 1, LOGINS, now)?,
        Signed::Granted
    ));
    ensure!(allowed(&mut batches, Counted::Signatures)? == Some(3));
    ensure!(allowed(&mut batches, Counted::Files)? == Some(3));
    Ok(())
}
