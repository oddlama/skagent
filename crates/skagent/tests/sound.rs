//! The popup's sounds: which one goes with what, how they are configured
//! and what plays them. When they play is `tests/popup.rs`' to test.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use skagent::config::Config;
use skagent::sound::{Cue, LONGEST_SOUND, Player, Sounds};
use skagent_popup::{Failure, Forwarded, Host, Key, ReplugStep, Request, Requester, State, Wait};

const FOX: &str = "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ";
const OWL: &str = "SHA256:AAAAjDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ";

/// Every sound configured, and one key's own.
fn all() -> Result<Sounds> {
    let config = Config::parse(&format!(
        r#"
[popup.sounds]
default = "/s/default"
pin = "/s/pin"
touch = "/s/touch"
plug-in = "/s/plug-in"
failed = "/s/failed"
remote = "/s/remote"

[keys."{FOX}"]
sound = "/s/fox"
"#
    ))?;
    ensure!(config.warnings().is_empty(), "{:?}", config.warnings());
    Ok(config.sounds().clone())
}

fn key(fingerprint: &str) -> Key {
    Key {
        emoji: None,
        label: "github-work".to_owned(),
        fingerprint: fingerprint.to_owned(),
        kind: None,
    }
}

fn login(host: Host, via: Option<Host>) -> Request {
    Request::Login {
        user: "git".to_owned(),
        host,
        via,
        further: Vec::new(),
        by: None,
    }
}

fn named(name: &str) -> Host {
    Host::Named {
        name: name.to_owned(),
        others: 0,
    }
}

fn local() -> Request {
    login(named("github.com"), None)
}

fn pin(fingerprint: &str, request: Request) -> State {
    State::Pin {
        key: key(fingerprint),
        request,
        security_key: None,
        mistake: None,
        grant: None,
        warning: None,
    }
}

fn touch(fingerprint: &str, request: Request) -> State {
    State::Touch {
        key: key(fingerprint),
        request,
        security_key: None,
        timeout_ms: 15_000,
        again: false,
        grant: None,
        warning: None,
    }
}

fn no_key(fingerprint: &str, request: Option<Request>) -> State {
    State::NoKey {
        key: Some(key(fingerprint)),
        security_key: None,
        request,
        wait: None,
    }
}

fn failed(fingerprint: &str, request: Request) -> State {
    State::Failed {
        key: Some(key(fingerprint)),
        security_key: None,
        reason: Failure::Unplugged,
        request: Some(request),
        named: None,
        used_up: None,
    }
}

fn replug(wait: Option<Wait>) -> State {
    State::Replug {
        key: Some(key(OWL)),
        security_key: None,
        tries_left: Some(5),
        request: Some(local()),
        step: ReplugStep::Unplug,
        wait,
    }
}

/// Everything that isn't known to be asked on this machine.
fn from_elsewhere() -> Vec<Request> {
    let from = |host| Forwarded {
        host,
        via: None,
        further: Vec::new(),
    };
    vec![
        login(named("github.com"), Some(named("build01"))),
        login(Host::Unverified, None),
        Request::Sign {
            namespace: "git".to_owned(),
            by: None,
            from: Some(from(named("build01"))),
        },
        Request::Unknown {
            from: Some(from(Host::Unverified)),
        },
        Request::Decrypt {
            by: Requester::Forwarded {
                host: named("build01"),
                via: None,
                further: Vec::new(),
            },
        },
    ]
}

fn ensure_sound(sounds: &Sounds, state: &State, expected: Option<&str>) -> Result<()> {
    let sound = sounds.sound_of(state);
    ensure!(
        sound == expected.map(Path::new),
        "{sound:?} instead of {expected:?} for {state:?}"
    );
    Ok(())
}

#[test]
fn a_sound_says_what_the_user_has_to_do() -> Result<()> {
    let sounds = all()?;
    let timeout_ms = 15_000;
    let wait = Some(Wait {
        total_ms: 1,
        left_ms: 1,
    });
    let expected = [
        (pin(OWL, local()), "/s/pin"),
        (
            State::LoadPin {
                security_key: None,
                mistake: None,
            },
            "/s/pin",
        ),
        (touch(OWL, local()), "/s/touch"),
        (
            State::Pair {
                security_key: None,
                timeout_ms,
            },
            "/s/touch",
        ),
        (
            State::Select {
                key: None,
                devices: 2,
                timeout_ms,
                security_keys: Vec::new(),
                request: None,
            },
            "/s/touch",
        ),
        (no_key(OWL, Some(local())), "/s/plug-in"),
        (
            State::WrongKey {
                key: key(OWL),
                security_key: None,
                other: None,
                request: Some(local()),
                wait: None,
            },
            "/s/plug-in",
        ),
        (
            State::AnyKey {
                keys: vec![key(OWL), key(FOX)],
                security_keys: Vec::new(),
                holders: Vec::new(),
                request: Some(local()),
                wait: None,
            },
            "/s/plug-in",
        ),
        // Waited for, it is a plug-in; without the wait the request is over.
        (replug(wait), "/s/plug-in"),
        (replug(None), "/s/failed"),
        (failed(OWL, local()), "/s/failed"),
        (
            State::Timeout {
                key: Some(key(OWL)),
                security_key: None,
                request: Some(local()),
            },
            "/s/failed",
        ),
    ];
    for (state, sound) in expected {
        ensure_sound(&sounds, &state, Some(sound))?;
    }
    Ok(())
}

/// The popup looks for the key first, for a moment, and says when it is
/// done: neither needs anybody.
#[test]
fn what_needs_nobody_is_silent() -> Result<()> {
    let sounds = all()?;
    for state in [
        State::Finding {
            key: key(FOX),
            request: local(),
            security_key: None,
        },
        State::Signed {
            key: key(FOX),
            request: local(),
            security_key: None,
            grant: None,
        },
        State::Loaded {
            derived_keys: 0,
            age_identities: 0,
            security_key: None,
            keys: vec![key(FOX)],
        },
    ] {
        ensure!(Cue::of(&state).is_none(), "{state:?}");
        ensure_sound(&sounds, &state, None)?;
    }
    Ok(())
}

#[test]
fn a_keys_own_sound_replaces_all_but_the_failure() -> Result<()> {
    let sounds = all()?;
    ensure_sound(&sounds, &pin(FOX, local()), Some("/s/fox"))?;
    ensure_sound(&sounds, &touch(FOX, local()), Some("/s/fox"))?;
    ensure_sound(&sounds, &no_key(FOX, Some(local())), Some("/s/fox"))?;
    ensure_sound(&sounds, &failed(FOX, local()), Some("/s/failed"))
}

/// A familiar sound would have the user touch before reading where the
/// request comes from.
#[test]
fn a_request_from_elsewhere_never_sounds_like_the_key() -> Result<()> {
    let sounds = all()?;
    let without_remote = Config::parse(&format!(
        "[popup.sounds]\ndefault = \"/s/default\"\ntouch = \"/s/touch\"\n\
         [keys.\"{FOX}\"]\nsound = \"/s/fox\"\n"
    ))?;
    let only_the_keys = Config::parse(&format!("[keys.\"{FOX}\"]\nsound = \"/s/fox\"\n"))?;
    for request in from_elsewhere() {
        ensure!(!request.is_local(), "{request:?}");
        for state in [
            pin(FOX, request.clone()),
            touch(FOX, request.clone()),
            no_key(FOX, Some(request.clone())),
        ] {
            ensure_sound(&sounds, &state, Some("/s/remote"))?;
            ensure_sound(without_remote.sounds(), &state, Some("/s/default"))?;
            ensure_sound(only_the_keys.sounds(), &state, None)?;
        }
        ensure_sound(&sounds, &failed(FOX, request), Some("/s/failed"))?;
    }
    // Nor one that doesn't say whose request it is.
    ensure_sound(&sounds, &no_key(FOX, None), Some("/s/plug-in"))
}

#[test]
fn whatever_has_no_sound_of_its_own_gets_the_default() -> Result<()> {
    let config = Config::parse("[popup.sounds]\ndefault = \"/s/default\"\n")?;
    let sounds = config.sounds();
    ensure!(!sounds.silent());
    ensure!(*sounds.player() == Player::default());
    for state in [
        pin(FOX, local()),
        touch(FOX, local()),
        no_key(FOX, Some(local())),
        failed(FOX, local()),
    ] {
        ensure_sound(sounds, &state, Some("/s/default"))?;
    }

    let config = Config::parse("[popup.sounds]\npin = \"/s/pin\"\n")?;
    ensure_sound(config.sounds(), &pin(FOX, local()), Some("/s/pin"))?;
    ensure_sound(config.sounds(), &touch(FOX, local()), None)
}

#[test]
fn there_are_no_sounds_unless_configured() -> Result<()> {
    ensure!(Config::default().sounds().silent());
    ensure!(Config::parse("[popup]\nscale = 1.25\n")?.sounds().silent());
    let only_a_player = Config::parse("[popup.sounds]\nplayer = [\"/bin/play\"]\n")?;
    ensure!(only_a_player.sounds().silent());
    ensure!(only_a_player.sounds().player().program() == Path::new("/bin/play"));
    let only_a_key = Config::parse(&format!("[keys.\"{FOX}\"]\nsound = \"/s/fox\"\n"))?;
    ensure!(!only_a_key.sounds().silent());
    Ok(())
}

/// As for the rest of `[popup]`: a typo in a sound can't stop the agent.
#[test]
fn sounds_that_cant_be_used_are_skipped_with_a_warning() -> Result<()> {
    let config = Config::parse(
        r#"
[popup.sounds]
player = "pw-play"
default = "~/ask.oga"
pin = 3
touch = "/s/touch"
plugin = "/s/plug-in"
"#,
    )?;
    let expected = [
        "popup.sounds.player: not a command like [\"pw-play\"",
        "popup.sounds.default: \"~/ask.oga\" isn't a sound's absolute path",
        "popup.sounds.pin: not a sound's absolute path",
        "popup.sounds.plugin: no such sound (known: player, default,",
    ];
    for start in expected {
        ensure!(
            config
                .warnings()
                .iter()
                .any(|warning| warning.starts_with(start)),
            "no warning starting {start:?} in {:#?}",
            config.warnings()
        );
    }
    ensure!(
        config.warnings().len() == expected.len(),
        "{:#?}",
        config.warnings()
    );
    ensure_sound(config.sounds(), &touch(FOX, local()), Some("/s/touch"))?;
    ensure_sound(config.sounds(), &pin(FOX, local()), None)?;

    for table in [
        "[popup]\nsounds = \"/s/ask\"\n",
        "[popup.sounds]\nplayer = []\n",
        "[popup.sounds]\nplayer = [\"\"]\n",
        "[popup.sounds]\nplayer = [\"pw-play\", 1]\n",
    ] {
        let config = Config::parse(table)?;
        ensure!(
            config.warnings().len() == 1,
            "{table}: {:?}",
            config.warnings()
        );
        ensure!(config.sounds().silent());
        ensure!(*config.sounds().player() == Player::default());
    }
    Ok(())
}

/// As for the rest of a key's table: what can't be used is refused.
#[test]
fn a_keys_sound_that_isnt_an_absolute_path_is_refused() -> Result<()> {
    let error = Config::parse(&format!("[keys.\"{FOX}\"]\nsound = \"fox.oga\"\n"))
        .err()
        .context("accepted a relative path")?;
    let error = format!("{error:#}");
    ensure!(
        error.contains("the sound of key SHA256:4NU8") && error.contains("\"fox.oga\""),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn the_player_gets_its_arguments_and_then_the_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let log = dir.path().join("log");
    let program = support::executable_script(
        dir.path(),
        "player",
        &format!("printf '<%s>' \"$@\" > {}", log.display()),
    )?;
    Player::new(program, vec!["--role".to_owned(), "a b".to_owned()])
        .play(Path::new("/s/my sound.oga"))
        .await?;
    let passed = std::fs::read_to_string(&log)?;
    ensure!(passed == "<--role><a b></s/my sound.oga>", "{passed}");
    Ok(())
}

#[tokio::test]
async fn a_player_that_fails_or_isnt_there_is_an_error_that_says_so() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let failing = support::executable_script(dir.path(), "player", "exit 3")?;
    let error = Player::new(failing, Vec::new())
        .play(Path::new("/s/ask"))
        .await
        .err()
        .context("a player that failed was taken for one that played")?;
    ensure!(format!("{error:#}").contains("exit status: 3"), "{error:#}");

    let missing = dir.path().join("missing");
    let error = Player::new(missing, Vec::new())
        .play(Path::new("/s/ask"))
        .await
        .err()
        .context("a player that isn't there played")?;
    ensure!(
        format!("{error:#}").contains("popup.sounds.player"),
        "{error:#}"
    );
    Ok(())
}

/// Paused time: the wait is over as soon as nothing else happens.
#[tokio::test(start_paused = true)]
async fn a_player_that_doesnt_end_is_ended() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let endless = support::executable_script(dir.path(), "player", "exec sleep 600")?;
    let started = tokio::time::Instant::now();
    let error = Player::new(endless, Vec::new())
        .play(Path::new("/s/ask"))
        .await
        .err()
        .context("waited for a player that doesn't end")?;
    ensure!(started.elapsed() >= LONGEST_SOUND);
    ensure!(format!("{error:#}").contains("was ended"), "{error:#}");
    Ok(())
}
