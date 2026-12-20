//! What ssh was offered on a connection: the keys a login's request knows
//! ssh offers after its own.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use anyhow::{Result, ensure};
use skagent_core::offered::Offered;

/// ssh offers the listed keys in their order and asks for those the server
/// accepts: after a key come the ones listed after it that it didn't ask
/// for.
#[test]
fn ssh_offers_next_what_it_was_listed_after_and_didnt_ask_for() -> Result<()> {
    let mut offered = Offered::default();
    ensure!(offered.after(&1).is_empty(), "nothing listed");
    offered.listed(vec![1, 2, 3, 4]);
    ensure!(offered.after(&1) == [&2, &3, &4]);
    ensure!(offered.after(&3) == [&4]);
    ensure!(offered.after(&4).is_empty(), "the last one");
    ensure!(offered.after(&9).is_empty(), "a key that wasn't listed");
    // Asked for: not offered next any more.
    offered.asked(&1);
    offered.asked(&3);
    ensure!(offered.after(&1) == [&2, &4]);
    // Asking again, or for a key that wasn't listed, changes nothing.
    offered.asked(&3);
    offered.asked(&9);
    ensure!(offered.after(&2) == [&4]);
    // A new listing keeps what was asked for.
    offered.listed(vec![4, 3, 2, 1]);
    ensure!(offered.after(&4) == [&2]);
    Ok(())
}

/// Once the user ended a wait on the connection, it stays ended.
#[test]
fn a_declined_wait_stays_declined() -> Result<()> {
    let mut offered: Offered<u8> = Offered::default();
    ensure!(!offered.declined());
    offered.decline();
    offered.listed(vec![1, 2]);
    offered.asked(&1);
    ensure!(offered.declined());
    Ok(())
}
