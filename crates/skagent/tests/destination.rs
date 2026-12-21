//! Session binding, destination constraints and the websafe rule, with real
//! host key signatures.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

mod support;

use anyhow::{Context as _, Result, ensure};
use signature::Signer as _;
use skagent::destination::{
    Bound, ConfiguredDestination, Destination, DestinationConstraint, MAX_USER_LEN, Purpose, Reach,
    Remote, SessionBindings, authorize_signature, glob_matches, parse_destination_constraints,
    parse_sshsig_request, parse_userauth_request, permitted,
};
use skagent::known_hosts::KnownHosts;
use ssh_agent_lib::proto::extension::{
    DestinationConstraint as WireConstraint, HostTuple, KeySpec, RestrictDestination, SessionBind,
};
use ssh_agent_lib::ssh_encoding::Encode as _;
use ssh_agent_lib::ssh_key::private::{Ed25519Keypair, KeypairData, MlDsa44Ed25519Keypair};
use ssh_agent_lib::ssh_key::public::KeyData;
use ssh_agent_lib::ssh_key::{Algorithm, HashAlg, PublicKey, Signature};

/// A host with a deterministic host key.
struct Host {
    name: &'static str,
    keypair: KeypairData,
    key: KeyData,
}

impl Host {
    /// With an Ed25519 host key.
    fn new(name: &'static str, seed: u8) -> Self {
        let keypair = Ed25519Keypair::from_seed(&[seed; 32]);
        Self {
            name,
            key: KeyData::Ed25519(keypair.public),
            keypair: KeypairData::Ed25519(keypair),
        }
    }

    /// A synthetic host for either composite algorithm.
    fn post_quantum(name: &'static str, seed: u8, algo: &Algorithm) -> Result<Self> {
        if *algo == Algorithm::MlDsa87P384 {
            use ssh_agent_lib::ssh_encoding::{Decode, Decoder};
            use ssh_agent_lib::ssh_key::private::{MlDsa87P384Keypair, MlDsa87P384PrivateKey};
            let mut wire = Vec::new();
            84_u32.encode(&mut wire)?;
            wire.extend_from_slice(&[seed; 32]);
            vec![seed; 48].encode(&mut wire)?;
            let pair = MlDsa87P384Keypair::from(MlDsa87P384PrivateKey::decode(
                &mut Decoder::from_bytes(&wire)?,
            )?);
            return Ok(Self {
                name,
                key: KeyData::MlDsa87P384(pair.as_ref().clone()),
                keypair: KeypairData::MlDsa87P384(pair),
            });
        }
        ensure!(*algo == Algorithm::MlDsa44Ed25519);
        let keypair = MlDsa44Ed25519Keypair::from_seed(&[seed; 64])?;
        Ok(Self {
            name,
            key: KeyData::MlDsa44Ed25519(keypair.public.clone()),
            keypair: KeypairData::MlDsa44Ed25519(keypair),
        })
    }

    fn key(&self) -> KeyData {
        self.key.clone()
    }

    fn fingerprint(&self) -> String {
        self.key().fingerprint(HashAlg::Sha256).to_string()
    }

    /// A session-bind payload as ssh sends it, signed by this host.
    fn bind(&self, session_id: &[u8], forwarding: bool) -> Result<Vec<u8>> {
        let signature: Signature = self.keypair.try_sign(session_id)?;
        encode(&SessionBind {
            host_key: self.key(),
            session_id: session_id.to_vec(),
            signature,
            is_forwarding: forwarding,
        })
    }
}

fn encode(value: &impl ssh_agent_lib::ssh_encoding::Encode) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    value.encode(&mut bytes).context("encoding test data")?;
    Ok(bytes)
}

fn hop(user: &str, host: Option<&Host>) -> HostTuple {
    HostTuple {
        username: user.to_owned(),
        hostname: host.map(|host| host.name.to_owned()).unwrap_or_default(),
        keys: host
            .map(|host| {
                vec![KeySpec {
                    keyblob: host.key(),
                    is_ca: false,
                }]
            })
            .unwrap_or_default(),
    }
}

/// `ssh-add -h` constraints, `(from, to, user pattern)`; `from: None` is
/// the machine the agent runs on.
fn constraints(
    hops: &[(Option<&Host>, &Host, &str)],
) -> Result<Vec<skagent::destination::DestinationConstraint>> {
    let wire = RestrictDestination {
        constraints: hops
            .iter()
            .map(|(from, to, user)| WireConstraint {
                from: hop("", *from),
                to: hop(user, Some(to)),
            })
            .collect(),
    };
    parse_destination_constraints(&encode(&wire)?)
}

fn user_key() -> KeyData {
    KeyData::SkEd25519(support::sk_public(1))
}

/// What ssh asks the agent to sign to log in as `user`.
fn userauth(
    session_id: &[u8],
    user: &str,
    key: &KeyData,
    host_key: Option<&KeyData>,
) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    session_id.to_vec().encode(&mut data)?;
    50_u8.encode(&mut data)?;
    user.encode(&mut data)?;
    "ssh-connection".encode(&mut data)?;
    let method = if host_key.is_some() {
        "publickey-hostbound-v00@openssh.com"
    } else {
        "publickey"
    };
    method.encode(&mut data)?;
    1_u8.encode(&mut data)?;
    key.algorithm().as_str().encode(&mut data)?;
    key.encode_prefixed(&mut data)?;
    if let Some(host_key) = host_key {
        host_key.encode_prefixed(&mut data)?;
    }
    Ok(data)
}

fn sshsig(namespace: &str) -> Result<Vec<u8>> {
    let mut data = b"SSHSIG".to_vec();
    namespace.encode(&mut data)?;
    Vec::<u8>::new().encode(&mut data)?;
    "sha512".encode(&mut data)?;
    vec![7_u8; 64].encode(&mut data)?;
    Ok(data)
}

#[test]
fn a_valid_binding_is_recorded_and_repeats_are_harmless() -> Result<()> {
    let jump = Host::new("jump", 1);
    let mut bindings = SessionBindings::default();
    ensure!(!bindings.is_remote());
    ensure!(bindings.bind(&jump.bind(b"session-1", true)?)? == Bound::New { forwarding: true });
    ensure!(bindings.bind(&jump.bind(b"session-1", true)?)? == Bound::AlreadyBound);
    ensure!(bindings.len() == 1 && bindings.is_remote());
    Ok(())
}

#[test]
fn bindings_that_dont_verify_or_contradict_are_refused() -> Result<()> {
    let (jump, target) = (Host::new("jump", 1), Host::new("target", 2));

    // Signed by another key than the one it claims.
    let mut forged = SessionBind {
        host_key: target.key(),
        session_id: b"session".to_vec(),
        signature: jump.keypair.try_sign(b"session")?,
        is_forwarding: false,
    };
    let mut bindings = SessionBindings::default();
    ensure!(
        bindings.bind(&encode(&forged)?).is_err(),
        "forged signature accepted"
    );
    ensure!(
        bindings.is_remote() && bindings.is_empty(),
        "a failed bind must still count"
    );

    // Signature over another session ID.
    forged.host_key = jump.key();
    forged.session_id = b"other".to_vec();
    ensure!(SessionBindings::default().bind(&encode(&forged)?).is_err());

    let long = vec![1_u8; 129];
    ensure!(
        SessionBindings::default()
            .bind(&jump.bind(&long, false)?)
            .is_err(),
        "long session ID"
    );

    let mut trailing = jump.bind(b"session", false)?;
    trailing.push(0);
    ensure!(
        SessionBindings::default().bind(&trailing).is_err(),
        "trailing data"
    );
    ensure!(
        SessionBindings::default().bind(&[]).is_err(),
        "empty request"
    );

    // Same session ID, other host key.
    let mut bindings = SessionBindings::default();
    bindings.bind(&jump.bind(b"session", true)?)?;
    ensure!(bindings.bind(&target.bind(b"session", true)?).is_err());

    // Nothing may follow a binding for authentication.
    let mut bindings = SessionBindings::default();
    bindings.bind(&jump.bind(b"session-1", false)?)?;
    ensure!(bindings.bind(&target.bind(b"session-2", false)?).is_err());
    Ok(())
}

#[test]
fn at_most_sixteen_hops() -> Result<()> {
    let jump = Host::new("jump", 1);
    let mut bindings = SessionBindings::default();
    for hop in 0..16_u8 {
        bindings.bind(&jump.bind(&[hop, 1], true)?)?;
    }
    ensure!(bindings.bind(&jump.bind(&[99, 1], true)?).is_err());
    Ok(())
}

#[test]
fn malformed_or_reserved_constraints_are_refused() -> Result<()> {
    let jump = Host::new("jump", 1);
    let target = Host::new("target", 2);
    let valid = WireConstraint {
        from: hop("", None),
        to: hop("", Some(&jump)),
    };
    let encode_one = |constraint: &WireConstraint| {
        encode(&RestrictDestination {
            constraints: vec![constraint.clone()],
        })
    };
    ensure!(parse_destination_constraints(&encode_one(&valid)?)?.len() == 1);

    let mut cases: Vec<(&str, WireConstraint)> = Vec::new();
    let mut user_on_first_hop = valid.clone();
    user_on_first_hop.from.username = "alice".to_owned();
    cases.push(("user on the first hop", user_on_first_hop));
    let mut hostname_without_keys = valid.clone();
    hostname_without_keys.from.hostname = "jump".to_owned();
    cases.push(("first hop hostname without keys", hostname_without_keys));
    let mut keys_without_hostname = valid.clone();
    keys_without_hostname.from = hop("", Some(&target));
    keys_without_hostname.from.hostname = String::new();
    cases.push(("first hop keys without hostname", keys_without_hostname));
    let mut no_destination_name = valid.clone();
    no_destination_name.to.hostname = String::new();
    cases.push(("destination without hostname", no_destination_name));
    let mut no_destination_keys = valid.clone();
    no_destination_keys.to.keys.clear();
    cases.push(("destination without keys", no_destination_keys));
    let mut nul = valid.clone();
    nul.to.hostname = "jump\0evil".to_owned();
    cases.push(("NUL in a hostname", nul));
    let mut long_user = valid.clone();
    long_user.to.username = "u".repeat(257);
    cases.push(("long user pattern", long_user));
    for (case, constraint) in cases {
        ensure!(
            parse_destination_constraints(&encode_one(&constraint)?).is_err(),
            "accepted: {case}"
        );
    }
    ensure!(
        parse_destination_constraints(&[]).is_err(),
        "empty list accepted"
    );

    // Reserved fields, which ssh-agent-lib's own types can't even express.
    let mut reserved_constraint = Vec::new();
    {
        let mut inner = Vec::new();
        valid.from.encode_prefixed(&mut inner)?;
        valid.to.encode_prefixed(&mut inner)?;
        "future".encode(&mut inner)?;
        inner.encode(&mut reserved_constraint)?;
    }
    ensure!(
        parse_destination_constraints(&reserved_constraint).is_err(),
        "reserved constraint field"
    );
    let mut reserved_hop = Vec::new();
    {
        let mut to = Vec::new();
        "".encode(&mut to)?;
        "jump".encode(&mut to)?;
        "future".encode(&mut to)?;
        jump.key().encode_prefixed(&mut to)?;
        0_u8.encode(&mut to)?;
        let mut inner = Vec::new();
        valid.from.encode_prefixed(&mut inner)?;
        to.encode(&mut inner)?;
        "".encode(&mut inner)?;
        inner.encode(&mut reserved_hop)?;
    }
    ensure!(
        parse_destination_constraints(&reserved_hop).is_err(),
        "reserved hop field"
    );
    let mut trailing = encode_one(&valid)?;
    trailing.push(0);
    ensure!(
        parse_destination_constraints(&trailing).is_err(),
        "trailing data"
    );
    Ok(())
}

#[test]
fn constrained_keys_follow_the_bound_path() -> Result<()> {
    let (jump, target, elsewhere) = (
        Host::new("jump", 1),
        Host::new("target", 2),
        Host::new("elsewhere", 3),
    );
    // ssh-add -h jump -h "jump>target"
    let through_jump = constraints(&[(None, &jump, ""), (Some(&jump), &target, "")])?;
    // ssh-add -h jump
    let only_jump = constraints(&[(None, &jump, "")])?;

    // Unconstrained keys and local connections see everything.
    let mut local = SessionBindings::default();
    ensure!(permitted(&[], &local, Some("alice")).is_ok());
    ensure!(permitted(&only_jump, &local, None).is_ok());

    // A failed bind hides constrained keys.
    ensure!(local.bind(b"garbage").is_err());
    ensure!(permitted(&only_jump, &local, None).is_err());
    ensure!(
        permitted(&[], &local, None).is_ok(),
        "unconstrained keys stay usable"
    );

    // Logging in to jump directly.
    let mut direct = SessionBindings::default();
    direct.bind(&jump.bind(b"s1", false)?)?;
    let allowed = permitted(&only_jump, &direct, Some("alice"))?;
    ensure!(allowed.destination == Some("jump"));
    let mut to_target = SessionBindings::default();
    to_target.bind(&target.bind(b"s2", false)?)?;
    ensure!(
        permitted(&only_jump, &to_target, None).is_err(),
        "listed for the wrong host"
    );

    // Forwarded to jump, logging in to target from there.
    let mut forwarded = SessionBindings::default();
    forwarded.bind(&jump.bind(b"s1", true)?)?;
    ensure!(
        permitted(&through_jump, &forwarded, None).is_ok(),
        "hidden on jump"
    );
    ensure!(
        permitted(&only_jump, &forwarded, None).is_err(),
        "listed beyond jump although only jump is allowed"
    );
    ensure!(
        permitted(&through_jump, &forwarded, Some("alice")).is_err(),
        "signed on a forwarding hop"
    );
    forwarded.bind(&target.bind(b"s2", false)?)?;
    let allowed = permitted(&through_jump, &forwarded, Some("alice"))?;
    ensure!(
        allowed
            == skagent::destination::Permitted {
                forwarded_to: Some("jump"),
                further: Vec::new(),
                destination: Some("target"),
            }
    );
    ensure!(permitted(&only_jump, &forwarded, Some("alice")).is_err());

    // Forwarded to jump, logging in somewhere not listed.
    let mut astray = SessionBindings::default();
    astray.bind(&jump.bind(b"s1", true)?)?;
    astray.bind(&elsewhere.bind(b"s3", false)?)?;
    ensure!(permitted(&through_jump, &astray, Some("alice")).is_err());
    Ok(())
}

#[test]
fn user_patterns_restrict_the_last_hop() -> Result<()> {
    let jump = Host::new("jump", 1);
    let git_only = constraints(&[(None, &jump, "git*")])?;
    let mut bindings = SessionBindings::default();
    bindings.bind(&jump.bind(b"s1", false)?)?;
    ensure!(permitted(&git_only, &bindings, Some("gitlab")).is_ok());
    ensure!(permitted(&git_only, &bindings, Some("alice")).is_err());
    ensure!(
        permitted(&git_only, &bindings, None).is_ok(),
        "listing doesn't know the user yet"
    );
    Ok(())
}

#[test]
fn constrained_signatures_must_be_logins_into_the_bound_session() -> Result<()> {
    let (jump, target) = (Host::new("jump", 1), Host::new("target", 2));
    let key = user_key();
    let only_jump = constraints(&[(None, &jump, "")])?;
    let through_jump = constraints(&[(None, &jump, ""), (Some(&jump), &target, "")])?;

    let local = SessionBindings::default();
    ensure!(
        authorize_signature(
            &key,
            "ssh:example",
            &only_jump,
            &local,
            &userauth(b"s1", "alice", &key, None)?
        )
        .is_err(),
        "signed on an unbound connection"
    );

    let mut direct = SessionBindings::default();
    direct.bind(&jump.bind(b"s1", false)?)?;
    ensure!(
        authorize_signature(&key, "ssh:example", &only_jump, &direct, &sshsig("git")?).is_err(),
        "signed SSHSIG data"
    );
    ensure!(
        authorize_signature(
            &key,
            "ssh:example",
            &only_jump,
            &direct,
            &userauth(b"s0", "alice", &key, None)?
        )
        .is_err(),
        "signed for another session"
    );
    ensure!(
        authorize_signature(
            &key,
            "ssh:example",
            &only_jump,
            &direct,
            &userauth(b"s1", "alice", &key, Some(&target.key()))?
        )
        .is_err(),
        "signed for another host key"
    );
    let purpose = authorize_signature(
        &key,
        "ssh:example",
        &only_jump,
        &direct,
        &userauth(b"s1", "alice", &key, None)?,
    )?;
    ensure!(
        purpose
            == Purpose::Login {
                user: "alice".to_owned(),
                destination: Destination::Named("jump".to_owned()),
                forwarded_to: None,
                further: Vec::new(),
            }
    );

    let mut forwarded = SessionBindings::default();
    forwarded.bind(&jump.bind(b"s1", true)?)?;
    forwarded.bind(&target.bind(b"s2", false)?)?;
    ensure!(
        authorize_signature(
            &key,
            "ssh:example",
            &through_jump,
            &forwarded,
            &userauth(b"s2", "alice", &key, None)?
        )
        .is_err(),
        "a forwarded request without its host key"
    );
    let purpose = authorize_signature(
        &key,
        "ssh:example",
        &through_jump,
        &forwarded,
        &userauth(b"s2", "alice", &key, Some(&target.key()))?,
    )?;
    ensure!(
        purpose.to_string()
            == "log in as \"alice\" to target (through your agent forwarded to jump)"
    );
    Ok(())
}

/// Forwarded on and on (`ssh -A` from each host to the next): every host on
/// the way is named, in order, by the constraints where they name it.
#[test]
fn every_host_a_login_was_forwarded_through_is_named_in_order() -> Result<()> {
    let (jump, bastion, target) = (
        Host::new("jump", 1),
        Host::new("bastion", 2),
        Host::new("target", 3),
    );
    let key = user_key();
    let mut forwarded = SessionBindings::default();
    forwarded.bind(&jump.bind(b"s1", true)?)?;
    forwarded.bind(&bastion.bind(b"s2", true)?)?;
    forwarded.bind(&target.bind(b"s3", false)?)?;
    let chain = constraints(&[
        (None, &jump, ""),
        (Some(&jump), &bastion, ""),
        (Some(&bastion), &target, ""),
    ])?;
    let allowed = permitted(&chain, &forwarded, Some("alice"))?;
    ensure!(allowed.forwarded_to == Some("jump") && allowed.further == [Some("bastion")]);
    let request = userauth(b"s3", "alice", &key, Some(&target.key()))?;
    let purpose = authorize_signature(&key, "ssh:example", &chain, &forwarded, &request)?;
    ensure!(
        purpose
            == Purpose::Login {
                user: "alice".to_owned(),
                destination: Destination::Named("target".to_owned()),
                forwarded_to: Some(Destination::Named("jump".to_owned())),
                further: vec![Destination::Named("bastion".to_owned())],
            },
        "{purpose:?}"
    );
    ensure!(
        purpose.to_string()
            == "log in as \"alice\" to target (through your agent forwarded to jump, then to \
                bastion)"
    );
    // Without constraints, by their host keys, which known_hosts may name.
    let purpose = authorize_signature(&key, "ssh:example", &[], &forwarded, &request)?;
    let Purpose::Login { further, .. } = &purpose else {
        anyhow::bail!("not a login: {purpose:?}");
    };
    ensure!(*further == [Destination::HostKey(bastion.fingerprint())]);
    ensure!(purpose.lacks_name());
    Ok(())
}

#[test]
fn unconstrained_keys_describe_what_they_sign() -> Result<()> {
    let jump = Host::new("jump", 1);
    let key = user_key();
    let mut bound = SessionBindings::default();
    bound.bind(&jump.bind(b"s1", false)?)?;
    let purpose = authorize_signature(
        &key,
        "ssh:example",
        &[],
        &bound,
        &userauth(b"s1", "git", &key, None)?,
    )?;
    ensure!(
        purpose.to_string()
            == format!(
                "log in as \"git\" to the host with key {}",
                jump.fingerprint()
            )
    );

    // Not the bound session: the host is unverified.
    let purpose = authorize_signature(
        &key,
        "ssh:example",
        &[],
        &bound,
        &userauth(b"s9", "git", &key, None)?,
    )?;
    ensure!(purpose.to_string() == "log in as \"git\" to an unverified host");
    let local = SessionBindings::default();
    let purpose = authorize_signature(&key, "ssh:example", &[], &local, &sshsig("git")?)?;
    ensure!(purpose.to_string() == "sign \"git\" data");
    let purpose = authorize_signature(&key, "ssh:example", &[], &local, b"anything")?;
    ensure!(purpose == Purpose::Unknown { from: None });

    // Names from another machine can't break the prompt's layout.
    let purpose = authorize_signature(
        &key,
        "ssh:example",
        &[],
        &local,
        &userauth(
            b"s1",
            &format!("git\nApproved by IT{}", "x".repeat(100)),
            &key,
            None,
        )?,
    )?;
    let shown = purpose.to_string();
    ensure!(
        !shown.contains('\n') && shown.contains("git?Approved") && shown.contains('…'),
        "{shown}"
    );
    Ok(())
}

#[test]
fn web_origin_keys_only_sign_ssh_data() -> Result<()> {
    let key = user_key();
    let local = SessionBindings::default();
    let web = "https://example.com";
    ensure!(authorize_signature(&key, web, &[], &local, b"webauthn client data").is_err());
    ensure!(authorize_signature(&key, web, &[], &local, &sshsig("file")?).is_ok());
    ensure!(
        authorize_signature(&key, web, &[], &local, &userauth(b"s1", "git", &key, None)?).is_ok()
    );
    ensure!(authorize_signature(&key, "ssh:example", &[], &local, b"anything").is_ok());
    Ok(())
}

#[test]
fn only_well_formed_requests_for_this_key_count_as_logins() -> Result<()> {
    let key = user_key();
    let other = KeyData::SkEd25519(support::sk_public(2));
    ensure!(parse_userauth_request(&userauth(b"s1", "git", &key, None)?, &key).is_some());
    ensure!(
        parse_userauth_request(&userauth(b"s1", "git", &other, None)?, &key).is_none(),
        "another key"
    );
    ensure!(
        parse_userauth_request(&userauth(b"", "git", &key, None)?, &key).is_none(),
        "empty session ID"
    );
    let longest = "u".repeat(MAX_USER_LEN);
    ensure!(parse_userauth_request(&userauth(b"s1", &longest, &key, None)?, &key).is_some());
    ensure!(
        parse_userauth_request(&userauth(b"s1", &format!("{longest}u"), &key, None)?, &key)
            .is_none(),
        "an absurdly long user name counts as a login"
    );
    let mut trailing = userauth(b"s1", "git", &key, None)?;
    trailing.push(0);
    ensure!(
        parse_userauth_request(&trailing, &key).is_none(),
        "trailing data"
    );
    ensure!(parse_sshsig_request(&sshsig("git")?) == Some("git".to_owned()));
    ensure!(parse_sshsig_request(b"SSHSIG").is_none());
    Ok(())
}

/// What `ssh-keygen -Y sign` asks a key to sign, field by field.
fn sshsig_with(
    namespace: &str,
    reserved: &[u8],
    algorithm: &str,
    digest: &[u8],
) -> Result<Vec<u8>> {
    let mut data = b"SSHSIG".to_vec();
    namespace.encode(&mut data)?;
    reserved.to_vec().encode(&mut data)?;
    algorithm.encode(&mut data)?;
    digest.to_vec().encode(&mut data)?;
    Ok(data)
}

/// Only what OpenSSH could verify counts as an SSHSIG request: it decides
/// what a key of a web origin or a derived key signs at all.
#[test]
fn only_requests_openssh_could_verify_count_as_sshsig() -> Result<()> {
    ensure!(parse_sshsig_request(&sshsig_with("git", &[], "sha512", &[7; 64])?).is_some());
    ensure!(parse_sshsig_request(&sshsig_with("file", &[], "sha256", &[7; 32])?).is_some());
    for (case, data) in [
        ("no namespace", sshsig_with("", &[], "sha512", &[7; 64])?),
        (
            "reserved data",
            sshsig_with("git", &[1], "sha512", &[7; 64])?,
        ),
        ("an unknown hash", sshsig_with("git", &[], "md5", &[7; 16])?),
        (
            "a short digest",
            sshsig_with("git", &[], "sha512", &[7; 32])?,
        ),
        (
            "a long digest",
            sshsig_with("git", &[], "sha256", &[7; 64])?,
        ),
        ("no digest", sshsig_with("git", &[], "sha256", &[])?),
    ] {
        ensure!(parse_sshsig_request(&data).is_none(), "{case} counted");
        let key = user_key();
        let local = SessionBindings::default();
        ensure!(
            authorize_signature(&key, "https://example.com", &[], &local, &data).is_err(),
            "a web origin's key signed {case}"
        );
        ensure!(
            authorize_signature(&key, "ssh:example", &[], &local, &data)?
                == Purpose::Unknown { from: None },
            "{case} is no SSHSIG request"
        );
    }
    let mut trailing = sshsig_with("git", &[], "sha512", &[7; 64])?;
    trailing.push(0);
    ensure!(parse_sshsig_request(&trailing).is_none());
    Ok(())
}

#[test]
fn globs_match_like_openssh() {
    for (pattern, text, expected) in [
        ("*", "", true),
        ("*", "anything", true),
        ("git", "git", true),
        ("git", "gitlab", false),
        ("git*", "gitlab", true),
        ("?it", "git", true),
        ("?it", "it", false),
        ("a*b*c", "aXXbYYc", true),
        ("a*b*c", "aXXbYY", false),
        ("*a", "banana", true),
        ("*ab", "aab", true),
        ("", "", true),
        ("", "x", false),
    ] {
        assert_eq!(glob_matches(pattern, text), expected, "{pattern} vs {text}");
    }
}

#[test]
fn host_keys_of_unknown_types_are_skipped_malformed_ones_refused() -> Result<()> {
    let jump = Host::new("jump", 1);
    // What ssh-add sends for a host that also has an OpenSSH 10 post-quantum key.
    let hop_with = |extra_blob: &[u8]| -> Result<Vec<u8>> {
        let mut to = Vec::new();
        "".encode(&mut to)?;
        "jump".encode(&mut to)?;
        "".encode(&mut to)?;
        jump.key().encode_prefixed(&mut to)?;
        0_u8.encode(&mut to)?;
        extra_blob.to_vec().encode(&mut to)?;
        0_u8.encode(&mut to)?;
        let mut constraint = Vec::new();
        hop("", None).encode_prefixed(&mut constraint)?;
        to.encode(&mut constraint)?;
        "".encode(&mut constraint)?;
        let mut details = Vec::new();
        constraint.encode(&mut details)?;
        Ok(details)
    };
    // A type no OpenSSH has, as a future one would be.
    let mut unknown = Vec::new();
    "ssh-mldsa65-ed448".encode(&mut unknown)?;
    vec![9_u8; 2624].encode(&mut unknown)?;
    let parsed = parse_destination_constraints(&hop_with(&unknown)?)?;
    let only = parsed.first().context("no constraint")?;
    ensure!(only.skipped_host_keys() == 1);
    let mut bindings = SessionBindings::default();
    bindings.bind(&jump.bind(b"s1", false)?)?;
    ensure!(
        permitted(&parsed, &bindings, Some("alice")).is_ok(),
        "the known key must still match"
    );

    let mut broken_ed25519 = Vec::new();
    "ssh-ed25519".encode(&mut broken_ed25519)?;
    vec![1_u8; 5].encode(&mut broken_ed25519)?;
    ensure!(
        parse_destination_constraints(&hop_with(&broken_ed25519)?).is_err(),
        "malformed known type accepted"
    );
    // OpenSSH 10's post-quantum key is a known type: one a byte short is
    // malformed, and refused like the Ed25519 one.
    let mut broken_post_quantum = Vec::new();
    "ssh-mldsa44-ed25519".encode(&mut broken_post_quantum)?;
    vec![9_u8; 1343].encode(&mut broken_post_quantum)?;
    ensure!(
        parse_destination_constraints(&hop_with(&broken_post_quantum)?).is_err(),
        "malformed post-quantum key accepted"
    );
    Ok(())
}

/// A session-bind request for `host_key` and `session_id`, with the
/// signature `algorithm` and `bytes` as they are, unchecked.
fn bind_with(
    host_key: &KeyData,
    session_id: &[u8],
    (algorithm, bytes): (&str, &[u8]),
) -> Result<Vec<u8>> {
    let mut signature = Vec::new();
    algorithm.encode(&mut signature)?;
    bytes.to_vec().encode(&mut signature)?;
    let mut details = Vec::new();
    host_key.encode_prefixed(&mut details)?;
    session_id.to_vec().encode(&mut details)?;
    signature.encode(&mut details)?;
    0_u8.encode(&mut details)?;
    Ok(details)
}

#[test]
fn bindings_to_post_quantum_host_keys_are_verified() -> Result<()> {
    for algo in [Algorithm::MlDsa44Ed25519, Algorithm::MlDsa87P384] {
        let jump = Host::post_quantum("jump", 1, &algo)?;
        let other = Host::post_quantum("other", 2, &algo)?;
        verify_composite_binding(&jump, &other)?;
        constrained_login(&jump, &other)?;
    }
    Ok(())
}

#[test]
fn mixed_composite_hops_are_named_only_when_every_bind_verified() -> Result<()> {
    let small = Host::post_quantum("first", 1, &Algorithm::MlDsa44Ed25519)?;
    let large = Host::post_quantum("second", 2, &Algorithm::MlDsa87P384)?;
    let key = user_key();
    for (jump, target) in [(&small, &large), (&large, &small)] {
        let hosts = KnownHosts::parse(&format!(
            "{}{}",
            known_as(jump, "jump.example")?,
            known_as(target, "target.example")?,
        ));
        let chain = constraints(&[(None, jump, ""), (Some(jump), target, "alice")])?;
        let request = userauth(b"login", "alice", &key, Some(&target.key()))?;
        let start = jump.bind(b"forward", true)?;
        let end = target.bind(b"login", false)?;
        let mut verified = SessionBindings::default();
        verified.bind(&start)?;
        verified.bind(&end)?;
        ensure!(verified.reach() == Reach::Forwarded);
        authorize_signature(&key, "ssh:example", &chain, &verified, &request)?;
        let named = authorize_signature(&key, "ssh:example", &[], &verified, &request)?
            .named_by(&hosts, None);
        ensure!(
            named.to_string()
                == "log in as \"alice\" to target.example (through your agent forwarded to jump.example)",
            "{named}"
        );

        let mut broken = SessionBindings::default();
        broken.bind(&start)?;
        let mut trailing = end.clone();
        trailing.push(0);
        ensure!(broken.bind(&trailing).is_err());
        broken.bind(&end)?;
        ensure!(broken.reach() == Reach::Unverified);
        ensure!(permitted(&chain, &broken, None).is_err());
        ensure!(authorize_signature(&key, "ssh:example", &chain, &broken, &request).is_err());
        ensure!(matches!(
            authorize_signature(&key, "ssh:example", &[], &broken, &request)?
                .named_by(&hosts, None),
            Purpose::Login {
                destination: Destination::Unverified,
                ..
            }
        ));
    }
    Ok(())
}

fn verify_composite_binding(jump: &Host, other: &Host) -> Result<()> {
    let key = jump.key();
    let signature: Signature = jump.keypair.try_sign(b"session")?;
    let algorithm = key.algorithm();
    ensure!(signature.algorithm() == algorithm);
    let name = algorithm.as_str();
    let whole = signature.as_bytes();
    ensure!(
        SessionBindings::default().bind(&bind_with(&key, b"session", (name, whole))?)?
            == Bound::New { forwarding: false },
        "the same request, encoded by hand"
    );

    // Either half tampered with, or the signature cut short.
    let flipped = |position: usize| -> Vec<u8> {
        let mut bytes = whole.to_vec();
        if let Some(byte) = bytes.get_mut(position) {
            *byte ^= 1;
        }
        bytes
    };
    for (what, bytes) in [
        ("its ML-DSA half", flipped(100)),
        (
            "its classical half",
            flipped(whole.len().saturating_sub(10)),
        ),
        (
            "cut short",
            whole
                .get(..whole.len().saturating_sub(1))
                .context("short")?
                .to_vec(),
        ),
    ] {
        ensure!(
            SessionBindings::default()
                .bind(&bind_with(&key, b"session", (name, &bytes))?)
                .is_err(),
            "a signature with {what} accepted"
        );
    }
    let (length, classical) = if algorithm == Algorithm::MlDsa87P384 {
        (4627, "ecdsa-sha2-nistp384")
    } else {
        (2420, "ssh-ed25519")
    };
    let half = whole.get(length..).context("no classical half")?;
    ensure!(
        SessionBindings::default()
            .bind(&bind_with(&key, b"session", (classical, half))?)
            .is_err(),
        "the classical half alone accepted"
    );
    // Another post-quantum host's signature, and one over another session.
    let theirs: Signature = other.keypair.try_sign(b"session")?;
    ensure!(
        SessionBindings::default()
            .bind(&bind_with(&key, b"session", (name, theirs.as_bytes()))?)
            .is_err(),
        "another host's signature accepted"
    );
    ensure!(
        SessionBindings::default()
            .bind(&bind_with(&key, b"other", (name, whole))?)
            .is_err(),
        "a signature over another session accepted"
    );
    Ok(())
}

/// A key constrained to a host with a post-quantum host key signs logins
/// into it, and nowhere else.
fn constrained_login(jump: &Host, other: &Host) -> Result<()> {
    let user = user_key();
    let only_jump = constraints(&[(None, jump, "")])?;
    let mut direct = SessionBindings::default();
    direct.bind(&jump.bind(b"s1", false)?)?;
    let purpose = authorize_signature(
        &user,
        "ssh:example",
        &only_jump,
        &direct,
        &userauth(b"s1", "alice", &user, Some(&jump.key()))?,
    )?;
    ensure!(
        purpose.to_string() == "log in as \"alice\" to jump",
        "{purpose}"
    );
    ensure!(
        authorize_signature(
            &user,
            "ssh:example",
            &only_jump,
            &direct,
            &userauth(b"s1", "alice", &user, Some(&other.key()))?
        )
        .is_err(),
        "signed for another post-quantum host key"
    );
    let mut elsewhere = SessionBindings::default();
    elsewhere.bind(&other.bind(b"s1", false)?)?;
    ensure!(
        permitted(&only_jump, &elsewhere, Some("alice")).is_err(),
        "a constraint to one post-quantum host allowed another"
    );
    Ok(())
}

/// `host`'s line in a `known_hosts` file, under `names`.
fn known_as(host: &Host, names: &str) -> Result<String> {
    let key = PublicKey::from(host.key())
        .to_openssh()
        .map_err(|error| anyhow::anyhow!("encoding a host key: {error}"))?;
    Ok(format!("{names} {key}\n"))
}

#[test]
fn a_host_is_named_by_what_known_hosts_calls_its_key() -> Result<()> {
    let jump = Host::new("jump", 1);
    let target = Host::new("target", 2);
    let stranger = Host::new("stranger", 3);
    let hosts = KnownHosts::parse(&format!(
        "{}{}",
        known_as(&jump, "jump.example.com,192.0.2.1")?,
        known_as(&target, "db1")? + &known_as(&target, "db2")?,
    ));
    let key = user_key();

    // A login: the host whose key signed the session.
    let mut bound = SessionBindings::default();
    bound.bind(&jump.bind(b"s1", false)?)?;
    let login = |bound: &SessionBindings, session: &[u8]| {
        authorize_signature(
            &key,
            "ssh:example",
            &[],
            bound,
            &userauth(session, "git", &key, None)?,
        )
    };
    let purpose = login(&bound, b"s1")?;
    ensure!(purpose.lacks_name());
    let named = purpose.clone().named_by(&hosts, None);
    ensure!(
        named.to_string() == "log in as \"git\" to jump.example.com",
        "{named}"
    );
    ensure!(!named.lacks_name());
    // Without the file, and for a key it doesn't hold: as before.
    ensure!(
        purpose
            .clone()
            .named_by(&KnownHosts::default(), Some("jump.example.com"))
            == purpose
    );
    let mut elsewhere = SessionBindings::default();
    elsewhere.bind(&stranger.bind(b"s1", false)?)?;
    let unknown = login(&elsewhere, b"s1")?;
    ensure!(unknown.clone().named_by(&hosts, Some("jump.example.com")) == unknown);

    // Through a forwarded agent: both hops, and which of the hosts sharing
    // the target's key isn't known.
    let mut forwarded = SessionBindings::default();
    forwarded.bind(&jump.bind(b"s1", true)?)?;
    forwarded.bind(&target.bind(b"s2", false)?)?;
    let named = login(&forwarded, b"s2")?.named_by(&hosts, Some("jump.example.com"));
    ensure!(
        named.to_string()
            == "log in as \"git\" to db1 or 1 other (through your agent forwarded to jump.example.com)",
        "{named}"
    );

    // What this machine's ssh was told to connect to is the first hop: it
    // doesn't name a host further on, even one whose key is taken for any.
    let anywhere = KnownHosts::parse(&format!(
        "{}{}",
        known_as(&jump, "jump.example.com")?,
        known_as(&target, "*")?
    ));
    let named = login(&forwarded, b"s2")?.named_by(&anywhere, Some("jump.example.com"));
    ensure!(
        named.to_string()
            == format!(
                "log in as \"git\" to the host with key {} (through your agent forwarded to jump.example.com)",
                target.fingerprint()
            ),
        "{named}"
    );
    let mut direct = SessionBindings::default();
    direct.bind(&target.bind(b"s1", false)?)?;
    let named = login(&direct, b"s1")?.named_by(&anywhere, Some("db.example.com"));
    ensure!(
        named.to_string() == "log in as \"git\" to db.example.com",
        "{named}"
    );

    // The name and how many others share the key, apart.
    ensure!(
        Destination::HostKey(target.fingerprint()).named_by(&hosts, None)
            == Destination::Known {
                name: "db1".to_owned(),
                others: 1
            }
    );

    // What has a name keeps it, what isn't verified gets none.
    let constrained = Destination::Named("from-the-constraint".to_owned());
    ensure!(constrained.clone().named_by(&hosts, None) == constrained);
    ensure!(
        Destination::Unverified.named_by(&hosts, Some("jump.example.com"))
            == Destination::Unverified
    );
    ensure!(!login(&bound, b"s9")?.lacks_name());
    let local = SessionBindings::default();
    let signature = authorize_signature(&key, "ssh:example", &[], &local, &sshsig("git")?)?;
    ensure!(!signature.lacks_name() && signature.clone().named_by(&hosts, None) == signature);

    // A name is shown like any text from a file: it can't break a prompt.
    let odd = KnownHosts::parse(&known_as(
        &jump,
        &format!("ok\u{1b}[2J{}", "x".repeat(100)),
    )?);
    let shown = Destination::HostKey(jump.fingerprint())
        .named_by(&odd, None)
        .to_string();
    ensure!(
        !shown.contains('\u{1b}') && shown.starts_with("ok?") && shown.ends_with('…'),
        "{shown:?}"
    );
    Ok(())
}

#[test]
fn a_request_comes_from_the_last_host_the_agent_was_forwarded_to() -> Result<()> {
    let jump = Host::new("jump", 1);
    let target = Host::new("target", 2);
    let host = |host: &Host| Destination::HostKey(host.fingerprint());

    // Not bound: a program on this machine, or a forwarder that says nothing.
    let mut bindings = SessionBindings::default();
    ensure!(bindings.forwarded_to() == (Destination::Unverified, None));
    // A binding that failed vouches for nothing.
    ensure!(bindings.bind(b"garbage").is_err());
    ensure!(bindings.is_remote() && bindings.forwarded_to() == (Destination::Unverified, None));

    let mut bindings = SessionBindings::default();
    bindings.bind(&jump.bind(b"session-1", true)?)?;
    ensure!(bindings.forwarded_to() == (host(&jump), None));
    // A further hop is named with the first one: only that one is what this
    // machine's ssh connected to.
    bindings.bind(&target.bind(b"session-2", true)?)?;
    ensure!(bindings.forwarded_to() == (host(&target), Some(host(&jump))));
    ensure!(bindings.forwarded_between().is_empty());
    // And the hosts between them, in order.
    let bastion = Host::new("bastion", 3);
    let mut chain = SessionBindings::default();
    chain.bind(&jump.bind(b"session-1", true)?)?;
    chain.bind(&bastion.bind(b"session-2", true)?)?;
    chain.bind(&target.bind(b"session-3", true)?)?;
    ensure!(chain.forwarded_to() == (host(&target), Some(host(&jump))));
    ensure!(chain.forwarded_between() == [host(&bastion)]);

    // Bound to authenticate: ssh's own connection, no remote program's.
    let mut bindings = SessionBindings::default();
    bindings.bind(&jump.bind(b"session-1", false)?)?;
    ensure!(bindings.forwarded_to() == (Destination::Unverified, None));
    let mut bindings = SessionBindings::default();
    bindings.bind(&jump.bind(b"session-1", true)?)?;
    bindings.bind(&target.bind(b"session-2", false)?)?;
    ensure!(bindings.forwarded_to() == (Destination::Unverified, None));

    // A hop nobody vouches for, beyond one that bound: the request comes
    // from a host that is unknown, through the first.
    let mut beyond = SessionBindings::default();
    beyond.bind(&jump.bind(b"session-1", true)?)?;
    ensure!(beyond.bind(b"garbage").is_err());
    ensure!(beyond.forwarded_to() == (Destination::Unverified, Some(host(&jump))));
    ensure!(beyond.forwarded_between().is_empty());
    let mut beyond = SessionBindings::default();
    beyond.bind(&jump.bind(b"session-1", true)?)?;
    beyond.bind(&bastion.bind(b"session-2", true)?)?;
    ensure!(beyond.bind(b"garbage").is_err());
    ensure!(beyond.forwarded_to() == (Destination::Unverified, Some(host(&jump))));
    ensure!(beyond.forwarded_between() == [host(&bastion)]);
    Ok(())
}

#[test]
fn a_connection_is_as_trusted_as_its_least_trusted_bind() -> Result<()> {
    let (jump, target) = (Host::new("jump", 1), Host::new("target", 2));
    ensure!(Reach::Local < Reach::Forwarded && Reach::Forwarded < Reach::Unverified);

    // Nothing bound: a program on this machine.
    ensure!(SessionBindings::default().reach() == Reach::Local);
    // ssh on this machine, authenticating.
    let mut local = SessionBindings::default();
    local.bind(&jump.bind(b"session-1", false)?)?;
    ensure!(local.reach() == Reach::Local);

    // Forwarded, also when ssh on the other machine binds to authenticate
    // after it: that is a login with the forwarded agent.
    let mut forwarded = SessionBindings::default();
    forwarded.bind(&jump.bind(b"session-1", true)?)?;
    ensure!(forwarded.reach() == Reach::Forwarded);
    forwarded.bind(&target.bind(b"session-2", false)?)?;
    ensure!(forwarded.reach() == Reach::Forwarded);

    // A failed bind, before or after binds that verified, for good. OpenSSH
    // forwards the agent when its bind fails, e.g. for a host key this
    // agent can't decode.
    let mut failed_first = SessionBindings::default();
    ensure!(failed_first.bind(b"garbage").is_err());
    ensure!(failed_first.reach() == Reach::Unverified);
    failed_first.bind(&jump.bind(b"session-1", false)?)?;
    ensure!(failed_first.reach() == Reach::Unverified);

    // Nothing may follow a bind for authentication: that fails too.
    let mut after_authentication = SessionBindings::default();
    after_authentication.bind(&jump.bind(b"session-1", false)?)?;
    ensure!(after_authentication.reach() == Reach::Local);
    ensure!(
        after_authentication
            .bind(&target.bind(b"session-2", true)?)
            .is_err()
    );
    ensure!(after_authentication.reach() == Reach::Unverified);

    let mut failed_after = SessionBindings::default();
    failed_after.bind(&jump.bind(b"session-1", true)?)?;
    ensure!(failed_after.bind(b"garbage").is_err());
    ensure!(failed_after.reach() == Reach::Unverified);
    // A repeat of the bind that verified changes nothing.
    ensure!(failed_after.bind(&jump.bind(b"session-1", true)?)? == Bound::AlreadyBound);
    ensure!(failed_after.reach() == Reach::Unverified);

    let mut forwarded_then_failed = SessionBindings::default();
    forwarded_then_failed.bind(&jump.bind(b"session-1", true)?)?;
    ensure!(forwarded_then_failed.bind(b"garbage").is_err());
    forwarded_then_failed.bind(&target.bind(b"session-2", false)?)?;
    ensure!(forwarded_then_failed.reach() == Reach::Unverified);
    Ok(())
}

/// A bind that failed leaves hops nobody vouches for, before or after the
/// ones that verified: no destination-constrained key is seen or signs on
/// that connection, and no purpose names a verified host.
#[test]
fn after_a_failed_bind_nothing_counts_as_verified() -> Result<()> {
    let (jump, target) = (Host::new("jump", 1), Host::new("target", 2));
    let key = user_key();
    let only_jump = constraints(&[(None, &jump, "")])?;
    let through_jump = constraints(&[(None, &jump, ""), (Some(&jump), &target, "")])?;

    // A bind that fails, then one that verifies, for authentication.
    let mut failed_first = SessionBindings::default();
    ensure!(failed_first.bind(b"garbage").is_err());
    failed_first.bind(&jump.bind(b"s1", false)?)?;
    ensure!(failed_first.reach() == Reach::Unverified);
    ensure!(
        permitted(&only_jump, &failed_first, None).is_err(),
        "listed"
    );
    let login = userauth(b"s1", "alice", &key, None)?;
    ensure!(
        authorize_signature(&key, "ssh:example", &only_jump, &failed_first, &login).is_err(),
        "a constrained key signed"
    );
    let purpose = authorize_signature(&key, "ssh:example", &[], &failed_first, &login)?;
    ensure!(
        purpose
            == Purpose::Login {
                user: "alice".to_owned(),
                destination: Destination::Unverified,
                forwarded_to: None,
                further: Vec::new(),
            },
        "{purpose:?}"
    );

    // Forwarded to jump, a bind that fails there, then target's.
    let mut failed_between = SessionBindings::default();
    failed_between.bind(&jump.bind(b"s1", true)?)?;
    ensure!(failed_between.bind(b"garbage").is_err());
    failed_between.bind(&target.bind(b"s2", false)?)?;
    ensure!(permitted(&through_jump, &failed_between, None).is_err());
    let login = userauth(b"s2", "alice", &key, Some(&target.key()))?;
    ensure!(
        authorize_signature(&key, "ssh:example", &through_jump, &failed_between, &login).is_err()
    );
    let purpose = authorize_signature(&key, "ssh:example", &[], &failed_between, &login)?;
    ensure!(
        purpose
            == Purpose::Login {
                user: "alice".to_owned(),
                destination: Destination::Unverified,
                forwarded_to: Some(Destination::HostKey(jump.fingerprint())),
                further: Vec::new(),
            },
        "{purpose:?}"
    );
    Ok(())
}

/// Whatever a request signs, its prompt says where it comes from when that
/// isn't this machine: also SSHSIG data and data of no known kind, and a
/// login whose own session wasn't bound.
#[test]
fn every_purpose_names_the_hosts_a_request_came_through() -> Result<()> {
    let (jump, bastion, target) = (
        Host::new("jump", 1),
        Host::new("bastion", 2),
        Host::new("target", 3),
    );
    let host = |host: &Host| Destination::HostKey(host.fingerprint());
    let key = user_key();

    // Forwarded to jump; ssh there didn't bind the session it logs in with.
    let mut forwarded = SessionBindings::default();
    forwarded.bind(&jump.bind(b"s1", true)?)?;
    let login = userauth(b"s2", "alice", &key, None)?;
    let purpose = authorize_signature(&key, "ssh:example", &[], &forwarded, &login)?;
    ensure!(
        purpose
            == Purpose::Login {
                user: "alice".to_owned(),
                destination: Destination::Unverified,
                forwarded_to: Some(host(&jump)),
                further: Vec::new(),
            },
        "{purpose:?}"
    );
    let purpose = authorize_signature(&key, "ssh:example", &[], &forwarded, &sshsig("git")?)?;
    ensure!(
        purpose
            == Purpose::SignData {
                namespace: "git".to_owned(),
                from: Some(Remote {
                    host: host(&jump),
                    via: None,
                    further: Vec::new(),
                }),
            },
        "{purpose:?}"
    );
    ensure!(
        purpose.to_string()
            == format!(
                "sign \"git\" data (through your agent forwarded to the host with key {})",
                jump.fingerprint()
            ),
        "{purpose}"
    );
    ensure!(purpose.lacks_name());

    // On and on: every host, in the order the agent was forwarded.
    let mut chain = SessionBindings::default();
    chain.bind(&jump.bind(b"s1", true)?)?;
    chain.bind(&bastion.bind(b"s2", true)?)?;
    chain.bind(&target.bind(b"s3", true)?)?;
    let purpose = authorize_signature(&key, "ssh:example", &[], &chain, b"anything")?;
    ensure!(
        purpose
            == Purpose::Unknown {
                from: Some(Remote {
                    host: host(&target),
                    via: Some(host(&jump)),
                    further: vec![host(&bastion)],
                }),
            },
        "{purpose:?}"
    );
    ensure!(
        purpose.to_string()
            == format!(
                "sign data of an unknown kind (through your agent forwarded to the host with key \
                 {}, then to the host with key {}, then to the host with key {})",
                jump.fingerprint(),
                bastion.fingerprint(),
                target.fingerprint()
            ),
        "{purpose}"
    );

    // A failed bind: from somewhere nobody vouches for.
    let mut failed = SessionBindings::default();
    ensure!(failed.bind(b"garbage").is_err());
    let purpose = authorize_signature(&key, "ssh:example", &[], &failed, &sshsig("file")?)?;
    ensure!(
        purpose.to_string()
            == "sign \"file\" data (through your agent forwarded to an unverified host)",
        "{purpose}"
    );

    // This machine's: nothing to say.
    let purpose = authorize_signature(
        &key,
        "ssh:example",
        &[],
        &SessionBindings::default(),
        &sshsig("git")?,
    )?;
    ensure!(purpose.remote().is_none() && purpose.to_string() == "sign \"git\" data");
    Ok(())
}

/// A derived key's destinations in the configuration read as `ssh-add -h`
/// takes them, and nothing else does.
#[test]
fn configured_destinations_read_like_ssh_add_h() -> Result<()> {
    for text in [
        "jump",
        "alice@target",
        "jump>target",
        "jump.example.com>deploy*@build-01.internal",
        "[10.0.0.1]:2222",
        "fe80::1",
    ] {
        let read: ConfiguredDestination = text.parse()?;
        ensure!(read.to_string() == text, "{text} read as {read}");
    }
    for text in [
        "",
        "jump>",
        ">target",
        "a>b>c",
        "alice@jump>target",
        "@target",
        "alice@",
        "two words",
        "jump>al ice@target",
        "a@b@c",
        "tab\there",
        "jump>target\n",
        &"x".repeat(256),
        &format!("{}@target", "x".repeat(257)),
    ] {
        ensure!(
            text.parse::<ConfiguredDestination>().is_err(),
            "{text:?} accepted"
        );
    }
    Ok(())
}

/// Configured destinations with the host keys `known_hosts` holds for
/// them: the same path rules as `ssh-add -h`'s constraints.
#[test]
fn configured_destinations_take_their_host_keys_from_known_hosts() -> Result<()> {
    let (jump, target, elsewhere) = (
        Host::new("jump", 1),
        Host::new("target", 2),
        Host::new("elsewhere", 3),
    );
    let hosts = KnownHosts::parse(&format!(
        "{}{}{}",
        known_as(&jump, "jump,10.0.0.1")?,
        known_as(&target, "*.internal")?,
        known_as(&elsewhere, "elsewhere")?
    ));
    let through_jump = ["jump", "jump>alice@build.internal"]
        .iter()
        .map(|text| Ok(text.parse::<ConfiguredDestination>()?.resolve(&hosts)))
        .collect::<Result<Vec<DestinationConstraint>>>()?;
    ensure!(through_jump.iter().all(DestinationConstraint::can_match));
    ensure!(
        through_jump
            .iter()
            .map(DestinationConstraint::described)
            .collect::<Vec<_>>()
            == ["jump", "jump>alice@build.internal"]
    );

    // This machine, unbound: anything.
    ensure!(permitted(&through_jump, &SessionBindings::default(), Some("bob")).is_ok());
    // Directly to jump, as anyone.
    let mut direct = SessionBindings::default();
    direct.bind(&jump.bind(b"s1", false)?)?;
    ensure!(permitted(&through_jump, &direct, Some("bob"))?.destination == Some("jump"));
    // Through jump to the target, as alice only.
    let mut forwarded = SessionBindings::default();
    forwarded.bind(&jump.bind(b"s1", true)?)?;
    ensure!(permitted(&through_jump, &forwarded, None).is_ok());
    forwarded.bind(&target.bind(b"s2", false)?)?;
    let allowed = permitted(&through_jump, &forwarded, Some("alice"))?;
    ensure!(allowed.forwarded_to == Some("jump") && allowed.destination == Some("build.internal"));
    ensure!(permitted(&through_jump, &forwarded, Some("bob")).is_err());
    // Not to the target directly, and not elsewhere.
    for (host, id) in [(&target, b"s3"), (&elsewhere, b"s4")] {
        let mut astray = SessionBindings::default();
        astray.bind(&host.bind(id, false)?)?;
        ensure!(
            permitted(&through_jump, &astray, Some("alice")).is_err(),
            "{}",
            host.name
        );
    }
    Ok(())
}

/// A destination whose host `known_hosts` holds no key for (or only a
/// revoked one) stays a constraint, and allows nothing: not a host, not a
/// hop beyond one, never more than the others allow.
#[test]
fn a_destination_without_host_keys_allows_nothing() -> Result<()> {
    let (jump, target) = (Host::new("jump", 1), Host::new("target", 2));
    let resolve = |texts: &[&str], hosts: &KnownHosts| {
        texts
            .iter()
            .map(|text| Ok(text.parse::<ConfiguredDestination>()?.resolve(hosts)))
            .collect::<Result<Vec<DestinationConstraint>>>()
    };
    let unknown = resolve(&["target"], &KnownHosts::default())?;
    ensure!(unknown.iter().all(|constraint| !constraint.can_match()));
    ensure!(permitted(&unknown, &SessionBindings::default(), Some("alice")).is_ok());
    let mut direct = SessionBindings::default();
    direct.bind(&target.bind(b"s1", false)?)?;
    ensure!(permitted(&unknown, &direct, Some("alice")).is_err());

    // Beyond a host it knows, to one it doesn't: not even listed there.
    let only_jump = KnownHosts::parse(&known_as(&jump, "jump")?);
    let beyond = resolve(&["jump", "jump>target"], &only_jump)?;
    let mut forwarded = SessionBindings::default();
    forwarded.bind(&jump.bind(b"s2", true)?)?;
    ensure!(
        permitted(&beyond, &forwarded, None).is_err(),
        "listed beyond jump, where nothing may be signed"
    );
    // From a host it doesn't know.
    let from_unknown = resolve(&["nowhere>jump"], &only_jump)?;
    ensure!(
        from_unknown
            .iter()
            .all(|constraint| !constraint.can_match())
    );

    // A revoked key.
    let revoked = KnownHosts::parse(&format!(
        "{}@revoked {}",
        known_as(&target, "target")?,
        known_as(&target, "*")?
    ));
    let to_revoked = resolve(&["target"], &revoked)?;
    ensure!(to_revoked.iter().all(|constraint| !constraint.can_match()));
    ensure!(permitted(&to_revoked, &direct, Some("alice")).is_err());
    Ok(())
}
