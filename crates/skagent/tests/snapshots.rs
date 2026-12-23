//! Count actual file replacements, including redundant ones, in resident loads.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use anyhow::{Result, ensure};
use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
use rustix::io::Errno;
use skagent::bindings::Bindings;
use skagent::identities::{IdentityStore, SkIdentity};
use skagent_core::device::DeviceIdentity;
use skagent_core::pin_cache::CredentialKey;
use std::mem::MaybeUninit;

#[test]
fn one_snapshot_per_changed_file() -> Result<()> {
    for count in [1_u8, 25, 100] {
        let dir = tempfile::tempdir()?;
        let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        inotify::add_watch(&fd, dir.path(), WatchFlags::MOVED_TO)?;
        let mut buffer = vec![MaybeUninit::uninit(); 4096];
        let mut reader = inotify::Reader::new(&fd, &mut buffer);
        let mut replacements = || -> Result<usize> {
            let mut total = 0_usize;
            loop {
                match reader.next() {
                    Ok(_) => total = total.saturating_add(1),
                    Err(Errno::AGAIN) => return Ok(total),
                    Err(error) => return Err(error.into()),
                }
            }
        };
        let device = DeviceIdentity::new("/dev/hidraw1", 1, 1, (100, 0));
        let keys: Vec<_> = (1..=count)
            .map(|id| CredentialKey::new("ssh:test", &[id]))
            .collect();
        let mut bindings = Bindings::remembered_in(dir.path().join("bindings.toml"));
        let mut identities = IdentityStore::remembered_in(dir.path().join("keys.toml"));
        for expected in [1, 0] {
            bindings.bind_many(&keys, &device, Some(123), None);
            ensure!(replacements()? == expected, "binding {count} keys");
            let imports = (1..=count)
                .map(|id| {
                    SkIdentity::from_credential(support::sk_credential(id, "resident")?, None)
                })
                .collect::<Result<_>>()?;
            identities.add_resident(imports)?;
            ensure!(replacements()? == expected, "adding {count} keys");
        }
        bindings.forget_many(&keys);
        ensure!(replacements()? == 1);
        ensure!(identities.clear() == usize::from(count));
        ensure!(replacements()? == 1);
    }
    Ok(())
}
