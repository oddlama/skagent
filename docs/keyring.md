# Secret Service: idea

Not planned in detail, not built. Could skagent be the keyring of a desktop,
in place of gnome-keyring, with the keyring unlocked by a security key? Yes,
as far as the protocol goes; whether it is worth it depends on one decision
below, who may read a secret.

## what it would be

An implementation of the Secret Service API (`org.freedesktop.secrets` on the
session bus), which libsecret, Chromium and Electron, git's credential helper,
NetworkManager's applets, GNOME Online Accounts and Python's `secretstorage`
use. gnome-keyring does more: its SSH agent is what skagent already replaces;
its PKCS#11 module and GPG parts are out of scope.

## what skagent brings

- **Unlocked by a security key:** the keyring's key is wrapped for the user's
  age identities, so one touch of any of the user's YubiKeys opens it, a
  backup key too, with the PIN cached as for SSH. No login password, no PAM
  module.
- **Written without a touch:** new secrets can be encrypted to the public
  recipients while the keyring is locked, and merged when it is opened next.
- **Locked when the machine is:** the keyring's key is dropped on lock, sleep
  and `skagent forget`, like PINs (or kept longer, if the user says so), and
  lives in locked memory meanwhile.
- **Who asks:** the peer identification and the popup the agent has.

## sketch

- **A process of its own,** `skagent-keyring`, not the agent. The Secret
  Service API is a large surface (collections, items, sessions, prompts,
  aliases, properties, signals, the Flatpak portal's backend), parsed from
  every program on the bus; the agent holds PINs and should parse as little
  as it does now. The keyring asks the agent for the keyring's key the way
  the age plugin asks for a file key: on the socket for age requests, as one
  of skagent's own programs, one touch.
- **Storage:** per collection a random 256-bit key, stored as an age file to
  the user's recipients; items encrypted with it (an AEAD with the item's
  identity as associated data). How attributes are kept so that lookups work
  while the collection is locked, without giving away the secrets' names,
  is open; gnome-keyring hashes them.
- **Sessions:** both of the API's transfer modes, `plain` and
  `dh-ietf1024-sha256-aes128-cbc-pkcs7` (what libsecret uses), from RustCrypto
  crates.
- **Migration:** reading gnome-keyring's `login.keyring` once, with the login
  password, into the new storage.

## the decision: who may read a secret

gnome-keyring hands every secret of an unlocked collection to every program
that asks on the session bus. Copied as it is, skagent's keyring would be
gnome-keyring with a security key instead of a password. Doing better means
access control per item, and that is where it gets hard:

- The caller is known: the D-Bus daemon tells the sender's pid (and a pidfd,
  with dbus-broker), so its executable can be read, as the age socket does.
- But on NixOS an executable's path changes with every update, and
  interpreters (python, node) say nothing about the script they run. A rule
  by path breaks on updates; a rule by name can be spoofed by any program of
  the user.
- Prompts get old fast: Chromium and Electron programs read their key at
  every start, mail clients and GNOME Online Accounts poll.

Possible middle grounds: a touch or a click for the first read of an item by
a program in a session, remembered until the keyring locks; items marked as
"ask every time" for the few that matter. None of this is decided.

## an alternative

oo7, GNOME's Secret Service implementation in Rust, has a client, a daemon
meant to replace gnome-keyring and a portal backend; it reads gnome-keyring's
files. How far its daemon is along hasn't been checked for this. Teaching it
to unlock with skagent (a key from the agent instead of a password) could be
far less work than a keyring of skagent's own, and leave the access-control
question to a project that has to answer it anyway.

## feasibility

About the size of the age work: a protocol, a storage format, prompts and VM
tests with `secret-tool`, `secretstorage` and a Chromium-like client. The
cryptography is the easy part; access control and compatibility with every
client's quirks are the work.

## open questions

- Access control (above), before anything else.
- Contributing to oo7 instead.
- Attributes while locked.
- How long an unlocked keyring stays open: the PIN cache's rules, or longer.
