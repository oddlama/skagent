//! Operational settings. Both file loading and `check-config` use this validator.
use std::path::PathBuf;
use std::time::Duration;

use crate::cli::{SecretMemory, ServeArgs, parse_duration};
use anyhow::{Result, bail, ensure};
use serde::Deserialize;
use skagent_core::pin_cache::{CachePolicy, KeyPinPolicy, KeySelector};

/// Which routes may carry age requests. Forwarding requires local age support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgeAccess {
    /// No discovery or age requests.
    Disabled,
    /// Local requests only.
    Local,
    /// Additionally accept forwarded unwrap requests.
    Forwarding,
}

/// Agent defaults, overridden by the configuration and finally explicit launch arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Default lifetime and idle limit.
    pub cache: CachePolicy,
    /// Ordered, first-match overrides.
    pub rules: Vec<KeyPinPolicy>,
    /// Maximum duration of an SSH or age batch.
    pub batch_lifetime: Duration,
    /// Allow age operations, including credential discovery at load.
    pub age: AgeAccess,
    /// Secret memory backend for this process.
    pub memory: SecretMemory,
    /// Time to wait for an absent security key.
    pub plug_in_timeout: Duration,
    /// Pair new security keys on first use.
    pub pairing: bool,
    /// Notify when a key blinks without a popup.
    pub touch_notification: bool,
    /// Files to use instead of OpenSSH's default host files.
    pub known_hosts: Vec<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            cache: CachePolicy::default(),
            rules: Vec::new(),
            batch_lifetime: crate::signer::DEFAULT_BATCH_LIFETIME,
            age: AgeAccess::Local,
            memory: SecretMemory::Locked,
            plug_in_timeout: Duration::from_mins(2),
            pairing: true,
            touch_notification: true,
            known_hosts: Vec::new(),
        }
    }
}

/// A duration in the same spelling as command-line timeouts.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
struct Span(Duration);
impl TryFrom<String> for Span {
    type Error = String;
    fn try_from(value: String) -> Result<Self, String> {
        parse_duration(&value).map(Self)
    }
}

/// Structured rules do not split application names at commas.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    application: Option<String>,
    fingerprint: Option<String>,
    lifetime: Option<Span>,
    idle: Option<Span>,
}

impl TryFrom<Rule> for KeyPinPolicy {
    type Error = anyhow::Error;
    fn try_from(rule: Rule) -> Result<Self> {
        let selector = match (rule.application, rule.fingerprint) {
            (Some(app), None) if !app.trim().is_empty() => KeySelector::Application(app),
            (None, Some(fingerprint)) => {
                super::check_fingerprint(&fingerprint)?;
                KeySelector::Fingerprint(fingerprint)
            }
            _ => bail!("each cache rule needs exactly one application or fingerprint"),
        };
        ensure!(
            rule.lifetime.is_some() || rule.idle.is_some(),
            "each cache rule needs lifetime or idle"
        );
        Ok(Self {
            selector,
            lifetime: rule.lifetime.map(|span| span.0),
            idle: rule.idle.map(|span| span.0),
        })
    }
}

/// The `[cache]` table, including ordered `[[cache.rules]]` entries.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Cache {
    lifetime: Option<Span>,
    idle: Option<Span>,
    rules: Vec<Rule>,
}
/// The `[batch]` table governs both kinds of work.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Batch {
    lifetime: Option<Span>,
}
/// The `[age]` table never controls socket activation.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Age {
    enable: Option<bool>,
    forwarding: Option<bool>,
}
/// Device settings, independent of presentation style.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(super) struct Agent {
    secret_memory: Option<SecretMemory>,
    plug_in_timeout: Option<Span>,
    pairing: Option<bool>,
    touch_notification: Option<bool>,
    known_hosts: Vec<PathBuf>,
}

impl Settings {
    pub(super) fn from_tables(
        cache: Cache,
        batch: &Batch,
        age: &Age,
        agent: Agent,
    ) -> Result<Self> {
        let defaults = Self::default();
        let settings = Self {
            cache: CachePolicy {
                lifetime: cache
                    .lifetime
                    .map_or(defaults.cache.lifetime, |span| span.0),
                idle_timeout: cache.idle.map(|span| span.0),
            },
            rules: cache
                .rules
                .into_iter()
                .map(KeyPinPolicy::try_from)
                .collect::<Result<_>>()?,
            batch_lifetime: batch
                .lifetime
                .map_or(defaults.batch_lifetime, |span| span.0),
            age: match (age.enable.unwrap_or(true), age.forwarding.unwrap_or(false)) {
                (false, true) => bail!("age.forwarding requires age.enable"),
                (false, false) => AgeAccess::Disabled,
                (true, false) => AgeAccess::Local,
                (true, true) => AgeAccess::Forwarding,
            },
            memory: agent.secret_memory.unwrap_or(defaults.memory),
            plug_in_timeout: agent
                .plug_in_timeout
                .map_or(defaults.plug_in_timeout, |span| span.0),
            pairing: agent.pairing.unwrap_or(defaults.pairing),
            touch_notification: agent
                .touch_notification
                .unwrap_or(defaults.touch_notification),
            known_hosts: agent.known_hosts,
        };
        settings.validate()?;
        Ok(settings)
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            u32::try_from(self.batch_lifetime.as_secs()).is_ok(),
            "batch.lifetime is too long"
        );
        ensure!(
            self.known_hosts
                .iter()
                .all(|path| !path.as_os_str().is_empty()),
            "empty agent.known-hosts path"
        );
        Ok(())
    }

    pub(crate) fn apply(&mut self, args: &ServeArgs) -> Result<()> {
        if let Some(value) = args.pin_lifetime {
            self.cache.lifetime = value;
        }
        if args.pin_idle.is_some() {
            self.cache.idle_timeout = args.pin_idle;
        }
        if !args.pin_policies.is_empty() {
            self.rules.clone_from(&args.pin_policies);
        }
        if let Some(value) = args.batch_lifetime {
            self.batch_lifetime = value;
        }
        if let Some(value) = args.secret_memory {
            self.memory = value;
        }
        if let Some(value) = args.plug_in_timeout {
            self.plug_in_timeout = value;
        }
        if !args.known_hosts.is_empty() {
            self.known_hosts.clone_from(&args.known_hosts);
        }
        self.pairing &= !args.no_pairing;
        self.touch_notification &= !args.no_touch_notification;
        if args.age_forwarding {
            ensure!(
                self.age != AgeAccess::Disabled,
                "--age-forwarding requires age.enable"
            );
            self.age = AgeAccess::Forwarding;
        }
        self.validate()
    }
}
