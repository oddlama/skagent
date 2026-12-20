//! Where a request comes from, as the session binds of its connection
//! tell (`destination.rs` in the agent decodes them).

/// Where a connection's requests come from, as far as its session binds
/// tell. Ordered: of two, the later one is less trusted, and a connection
/// is the least trusted that any of its binds made it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    /// This machine: no bind was attempted, or every one succeeded and
    /// bound for authentication (ssh's own connection, authenticating).
    Local,
    /// Another machine, through a forwarded agent: a hop bound for
    /// forwarding.
    Forwarded,
    /// A bind failed: a host key skagent can't decode, a signature that
    /// doesn't verify, a contradiction. OpenSSH forwards the agent all the
    /// same (`clientloop.c`), so this is never taken for local, whatever
    /// came before or after.
    Unverified,
}
