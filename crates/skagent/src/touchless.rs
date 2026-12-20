//! Signing without a touch (`docs/ssh-derived.md`, sk keys without a touch
//! and consent): what a key's flags and configuration offer, what a request
//! needs, and whether what the user granted covers it.
//!
//! Nothing here goes without a touch by itself. The key's flags and the
//! configuration only say what a prompt may offer; the user grants it, with
//! a PIN typed into a prompt that named it or a confirmation, and the grant
//! lives on the cached PIN (`crate::pin_cache`): whatever ends the PIN ends
//! it. A key without `verify-required` is never offered it: dropping the
//! PIN has to end silent use.

use std::fmt;

use serde::Deserialize;

use crate::destination::{Purpose, Reach};

/// When a key may sign without a touch: `touch-logins` and
/// `touch-signatures` in the configuration. Ordered: each allows more than the one before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Touch {
    /// Never: every signature takes a touch.
    Always,
    /// For the members of a batch (`skagent batch`), once its first
    /// request for the key was touched for on a prompt that said so.
    Batch,
    /// For requests from this machine, once granted.
    Local,
}

/// What forwarded requests get: `forwarded` in the configuration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Forwarded {
    /// A touch, whatever is granted.
    #[default]
    Touch,
    /// Refused.
    Refuse,
    /// The same as a local request, and never more: what `touch-logins`
    /// and `touch-signatures` say, if granted.
    Allow,
}

/// What a grant covers, or what a request needs it to cover.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Scope {
    /// SSH logins (user authentication requests the agent parsed).
    pub logins: bool,
    /// Signed data (SSHSIG: git commits and tags, `ssh-keygen -Y sign`).
    pub data: bool,
    /// Requests through a forwarded agent.
    pub forwarded: bool,
}

impl Scope {
    /// Whether this grant covers everything `needed` asks for.
    #[must_use]
    pub fn covers(self, needed: Self) -> bool {
        (self.logins || !needed.logins)
            && (self.data || !needed.data)
            && (self.forwarded || !needed.forwarded)
    }

    /// What kind of signature a request that needs this is.
    #[must_use]
    pub fn kind(self) -> Kind {
        if self.logins { Kind::Login } else { Kind::Data }
    }

    /// Everything either covers.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        Self {
            logins: self.logins || other.logins,
            data: self.data || other.data,
            forwarded: self.forwarded || other.forwarded,
        }
    }
}

impl fmt::Display for Scope {
    /// What the user is told it covers: "logins", "logins and signed data",
    /// "signed data, also through forwarded agents".
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match (self.logins, self.data) {
            (true, true) => "logins and signed data",
            (true, false) => "logins",
            (false, true) => "signed data",
            (false, false) => "nothing",
        };
        formatter.write_str(what)?;
        if self.forwarded {
            formatter.write_str(", also through forwarded agents")?;
        }
        Ok(())
    }
}

/// What a signature is for, as far as touching goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An SSH user authentication request, as the agent parsed it.
    Login,
    /// SSHSIG data.
    Data,
    /// Anything else: always a touch.
    Other,
}

impl Kind {
    /// The kind of a signature for `purpose`.
    #[must_use]
    pub fn of(purpose: &Purpose) -> Self {
        match purpose {
            Purpose::Login { .. } => Self::Login,
            Purpose::SignData { .. } => Self::Data,
            Purpose::Unknown { .. } => Self::Other,
        }
    }
}

/// A key's settings for touching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// The key needs the PIN for every signature (`verify-required`).
    pub verify_required: bool,
    /// Logins.
    pub logins: Touch,
    /// Signed data.
    pub data: Touch,
    /// Forwarded requests.
    pub forwarded: Forwarded,
}

impl Settings {
    /// A key's settings: what the configuration says, else what its flags
    /// say. A key whose flags don't require presence
    /// (`no-touch-required`) offers logins without a touch; signed data is
    /// touched for unless the configuration says otherwise, since nothing
    /// that verifies it looks at the flag.
    #[must_use]
    pub fn of(
        verify_required: bool,
        presence_required: bool,
        configured: (Option<Touch>, Option<Touch>, Option<Forwarded>),
    ) -> Self {
        let (logins, data, forwarded) = configured;
        Self {
            verify_required,
            logins: logins.unwrap_or(if presence_required {
                Touch::Always
            } else {
                Touch::Local
            }),
            data: data.unwrap_or(Touch::Always),
            forwarded: forwarded.unwrap_or_default(),
        }
    }

    /// What a grant for this key covers.
    #[must_use]
    pub fn offers(self) -> Scope {
        Scope {
            logins: self.logins == Touch::Local,
            data: self.data == Touch::Local,
            forwarded: self.forwarded == Forwarded::Allow,
        }
    }

    /// What a batch's grant for this key covers: what goes without a touch
    /// in a batch or from this machine. Never forwarded requests, which are
    /// never a batch's.
    #[must_use]
    pub fn batch_offers(self) -> Scope {
        Scope {
            logins: self.logins >= Touch::Batch,
            data: self.data >= Touch::Batch,
            forwarded: false,
        }
    }
}

/// What a signature request gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// A touch.
    Touch,
    /// No touch if what is granted covers `needs`. Else a touch, which
    /// grants `offers` if the user saw that before.
    Touchless {
        /// What the request needs a grant to cover.
        needs: Scope,
        /// What a grant given now covers.
        offers: Scope,
    },
    /// No touch for a member of a batch whose grant for the key covers
    /// `needs`. A member's first request takes a touch, which grants the
    /// batch `offers` if the user saw that before. Anyone else's request
    /// takes a touch.
    Batch {
        /// What the batch's grant has to cover.
        needs: Scope,
        /// What a batch's grant given now covers.
        offers: Scope,
    },
    /// Refused (`forwarded = "refuse"`).
    Refuse,
}

/// What a request of `kind` from a connection that `reach`es this far gets
/// from a key with `settings`. Unverified connections are touched for or
/// refused, never more, whatever `forwarded` says; forwarded ones are
/// never a batch's.
#[must_use]
pub fn decide(settings: Settings, kind: Kind, reach: Reach) -> Decision {
    let forwarded = match reach {
        Reach::Local => false,
        Reach::Forwarded => match settings.forwarded {
            Forwarded::Refuse => return Decision::Refuse,
            Forwarded::Touch => return Decision::Touch,
            Forwarded::Allow => true,
        },
        Reach::Unverified => {
            return if settings.forwarded == Forwarded::Refuse {
                Decision::Refuse
            } else {
                Decision::Touch
            };
        }
    };
    if !settings.verify_required {
        return Decision::Touch;
    }
    let (touch, needs) = match kind {
        Kind::Login => (
            settings.logins,
            Scope {
                logins: true,
                ..Scope::default()
            },
        ),
        Kind::Data => (
            settings.data,
            Scope {
                data: true,
                ..Scope::default()
            },
        ),
        Kind::Other => return Decision::Touch,
    };
    match touch {
        Touch::Always => Decision::Touch,
        Touch::Local => Decision::Touchless {
            needs: Scope { forwarded, ..needs },
            offers: settings.offers(),
        },
        Touch::Batch if forwarded => Decision::Touch,
        Touch::Batch => Decision::Batch {
            needs,
            offers: settings.batch_offers(),
        },
    }
}
