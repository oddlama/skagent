<p align="center">
  <img width="880" src="https://github.com/user-attachments/assets/743fb518-faf0-4171-a93f-45123a11852e" alt="skagent asking for a PIN, a touch or the right security key, signing a git commit and starting a batch of age decryptions, in light and dark themes" />
</p>

[Installation](#-installation) \| [Getting started](#-getting-started) \| [Choosing an SSH key](#-choosing-an-ssh-key) \| [Recovery](#-backup-and-recovery) \| [Security](#-security) \| [User guide](USAGE.md) \| [Reference](docs/reference.md)

# 🔑 skagent

skagent is an ssh-agent optimized for FIDO2 security keys like the YubiKey,
which aims to deliver a smooth experience when using a security key regularly.
It comes with many features like secure PIN caching, [age](https://age-encryption.org)
support, derived post-quantum SSH keys, a better pinentry popup, information
about who or what started a request, support for multiple security keys and
much more.

> I quite like touching my YubiKey, that's sort of the point of having one (/s).
> But I would prefer not having to type in the same PIN every 5 seconds..

By default skagent will cache your PIN, but you'll still have to touch your
security key for every signature.

- 📥 **No stub files.** [Load your resident SSH keys](USAGE.md#loading-keys) directly from the security key, optionally when you log in.
- 🔍 **[Request tracking](#custom-pinentry).** Ever wondered why your YubiKey is suddenly blinking? skagent can tell you which program initiated the request, what it's trying to do and which key it wants to use.
- 🗝️ **Multiple security keys** with separate PINs, [names and emojis](USAGE.md#naming-keys). [Sign git commits](#signing-git-commits-with-whichever-key-is-plugged-in) with whichever one is plugged in.
- 🔒 **Keeps PINs in locked memory** and forgets them on screen lock, suspend, unplug or after a [timeout you can set per key](USAGE.md#pin-caching).
- 🤝 **[Pairing](USAGE.md#pairing).** When skagent knows which security key to expect, it checks that it's really yours before sending it your PIN.
- 🔐 **Post-quantum [SSH keys](#-choosing-an-ssh-key) and [age recipients](#encrypting-files-with-age)**, even if your YubiKey doesn't support any post-quantum algorithms.
- ⏩ **[Agent forwarding](USAGE.md#agent-forwarding)** with destination constraints, optionally even for age.
- 🖥️ **[A different SSH key for each machine](#per-host-keys-using-the-tpm)** by using its TPM in addition to your YubiKey.
- 🔓 **[Unlockable keys](#how-often-do-i-have-to-touch-the-key).** You can unlock derived SSH keys for a configurable amount of time and optionally even unplug your security key afterwards.
- 👆 **One touch for a whole command.** Particularly useful for [batch operations](#batch-operations).
- 🎨 **[Custom pinentry](#custom-pinentry)** with configurable colors, fonts, size and sounds. You can of course also use your existing pinentry.

## 📦 Installation

You'll need Linux 5.11 or newer (6.5 for batches).
You don't need Nix to use skagent, but it is the recommended way of installing
it. See [manual installation](USAGE.md#without-home-manager) for the build
dependencies and `cargo install` command.

If you're using [home-manager](https://github.com/nix-community/home-manager),
add skagent to your `flake.nix`:

```nix
inputs.skagent.url = "github:oddlama/skagent";
```

Then import the module in your home-manager configuration:

```nix
{ inputs, ... }:
{
  imports = [ inputs.skagent.homeModules.default ];
  services.skagent = {
    enable = true;
    loadAtLogin = true; # optional, runs skagent load when you log in
  };
}
```

This sets up the systemd user service, `SSH_AUTH_SOCK` and the graphical popup.
If you already use another agent, you can also [use skagent only for certain hosts](USAGE.md#home-manager).

<details>
<summary>I'd just like to try it without installing anything</summary>

In one terminal:

```sh
nix shell github:oddlama/skagent github:oddlama/skagent#pinentry
skagent serve --popup "$(command -v skagent-pinentry)"
```

In another terminal:

```sh
nix shell github:oddlama/skagent
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/skagent/default/ssh.sock"
```

If you'd prefer to use the graphical `pinentry` in your `PATH` instead of the
one provided by skagent, just run `skagent serve` without `--popup`.

</details>

## 🧭 Getting started

If you already have resident `ed25519-sk` keys on your security key, using
skagent is as simple as running `skagent load`. This will discover your keys
and cache your PIN. If you have several security keys plugged in, touch the
one you want to load. For non-resident keys you can still use
`ssh-add ~/.ssh/id_ed25519_sk` with the stub file created by `ssh-keygen`.

Otherwise, you can use the interactive wizard to create a new key:

```console
$ skagent new
┌  skagent new
│
◆  What do you want to make?
│  ● An SSH key derived and used on this machine (Ed25519 or post-quantum)
│  ○ A hardware-backed SSH key that signs on the security key
│  ○ An age identity
└
```

For a regular `ed25519-sk` key, pick the **second** option. The wizard will
guide you through the available options, load the SSH key and print the public
key for your `authorized_keys`. It also prints the equivalent non-interactive
command in case you want to automate this.

`skagent status` shows you [which keys are on which device](USAGE.md#what-the-agent-holds)
and how long their PINs are still cached. Here's an excerpt:

```console
$ skagent status
🦊 Desk 5C NFC:
            Status: ● plugged in
             Model: YubiKey 5C NFC
            Serial: 41 183 222

  🐙 github-work:
       Fingerprint: SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ
               PIN: ✓ cached for 12 min

🐸 Travel key:
            Status: ○ not plugged in
           Pairing: pairing-9f86d081884c7d65

  🛰️ deploy-prod:
       Fingerprint: SHA256:Zx6RsvKWz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA
               PIN: not cached
```

`skagent devices` shows what your security keys support without asking for a PIN.
`skagent forget` drops cached PINs and ends grants, unlocks and batches without
removing the keys.

## 🔐 Choosing an SSH key

Apart from regular FIDO2 SSH keys (`ed25519-sk`), skagent also supports
**deriving SSH keys** from your security key using the FIDO2 `hmac-secret`
extension.

This has a couple of interesting implications. For example, you can use your
YubiKey to log in to servers that don't support FIDO2 keys at all. You can even
use post-quantum SSH keys without having to wait for Yubico to implement the
corresponding algorithms.

So why would you still want to use an `ed25519-sk` key?

- With a **hardware-backed key**, the private key never leaves the device.
  The security key itself signs, so sshd can check that you touched it.
  With `verify-required` in `authorized_keys` it can also check that the
  security key verified your identity.
- With a **derived key**, your PIN and a touch allow skagent to derive the
  private key in memory on your computer. Your computer then signs with it.
  As far as the server is concerned, this is a perfectly ordinary SSH key.
  It can't tell whether you used a security key or a TPM.

| `skagent ssh new --type` | Where it signs | When to use it |
| --- | --- | --- |
| `ed25519-sk` | Security key | A resident, hardware-backed SSH key. You can find it again with `skagent load`. |
| `ed25519` | Computer | You'd like to use your YubiKey but the service only accepts ordinary Ed25519 keys. The default for `skagent ssh new`. |
| `mldsa44-ed25519` | Computer | ML-DSA-44 and Ed25519. Recommended for derived keys if both ends support it (OpenSSH 10.6+). |
| `mldsa87-p384` | Computer | ML-DSA-87 and ECDSA P-384. [Experimental](docs/briefs/mldsa87-derivation.md), not in OpenSSH 10.6p1. |

The `ed25519` option makes a new key. You can't import an existing software
private key like `~/.ssh/id_ed25519` into skagent.

### Per-host keys using the TPM

If you're using the same security key on multiple machines, you might want to
restrict certain SSH keys to a specific machine. For this purpose skagent can
derive a key from **both your security key and the machine's TPM**. You can
optionally also require the same Secure Boot configuration.

This allows you to individually authorize and revoke machines without having
to manage a separate YubiKey for each of them. Just create an SSH key on each
machine and register the public keys separately.

You can combine any of the three derived key types with any of these modes:

| Mode | Requirements | `skagent ssh new` | Mode in the public key line |
| --- | --- | --- | --- |
| Portable | FIDO2 security key | Default | `portable` |
| Per-host | FIDO2 security key + TPM (any boot) | `--host-any-boot` | `host-any-boot` |
| Per-host with Secure Boot | FIDO2 security key + TPM + matching Secure Boot measurements (PCR 7) | `--host-secure-boot` | `host` |

**Portable doesn't mean discoverable.** Your YubiKey stores one shared credential,
not the random ID of each derived SSH key. That's in the `skagent:` comment, so
keep the **complete public key line** for all three modes.

Missing the TPM options in the wizard? Run `skagent ssh check-host`. You'll
need access to `/dev/tpmrm0` (on NixOS, `security.tpm2.enable = true` and
membership in the `tss` group). `--host-secure-boot` is only available if
skagent can verify that Secure Boot is enabled.

<details>
<summary>How do I create these keys without the wizard?</summary>

```sh
# A resident key. Pick an unused application name on this security key.
skagent ssh new --type ed25519-sk --application ssh:work > work.pub

# A portable key for a service that doesn't accept -sk keys.
skagent ssh new --type ed25519 --create-credential --comment legacy > legacy.pub

# A per-host key, unlocked once for local logins, with Secure Boot enabled.
skagent ssh new --type mldsa44-ed25519 --host-secure-boot \
  --create-credential --policy unlocked --comment desktop > desktop.pub
```

`--create-credential` allows skagent to create the shared credential if it
doesn't exist yet. Only the first derived SSH key on that device needs it.
Subsequent keys don't take up any more resident slots.

</details>

**Test a backup login first.** If you clear or replace the TPM, you lose access
to both kinds of per-host keys. A Secure Boot update can also change PCR 7.
Make sure your backup depends on neither the same TPM nor the same security key.
[What exactly does the TPM protect?](USAGE.md#a-key-for-this-machine)

### How often do I have to touch the key?

A cached PIN on its own doesn't save you any touches. For a derived key,
`--policy` lets you choose how long skagent may keep the private key in memory:

| Policy | What happens after the first touch? |
| --- | --- |
| `touch` (default) | Sign once and wipe the private key from memory, unless you've approved a [batch](#batch-operations). |
| `unlocked` | Allow further SSH logins from this machine until you unplug the security key, lock the screen, suspend or reach the timeout. |
| `unlocked-detached` | Same as `unlocked`, but you can unplug the security key and take it with you. The PIN is still forgotten on unplug. |

You can [unlock a key](USAGE.md#keys-that-unlock) on the first login or ahead
of time with `skagent ssh unlock`. By default, signing git commits and using
a forwarded agent still require a touch. Changing the policy or host mode
makes a **different** key, so you'll have to register it again.

<details>
<summary>Can I skip touches without having the private key in memory?</summary>

Yes, if you're happy to leave the security key plugged in. For an `ed25519-sk`
key with `verify-required`, set `touch-logins = "local"` or `"batch"` for that
key and allow `no-touch-required` in `authorized_keys` on the server. You still
have to approve this first. The device signs every request and skagent forgets
the permission along with the PIN.
[Details and examples](USAGE.md#keys-that-sign-without-a-touch)

</details>

## 🛠️ A few examples

### Signing git commits with whichever key is plugged in

If you have a second security key as a backup, it's a little annoying to have
to change `user.signingKey` whenever you switch between the two. Instead,
remove that setting and let git ask skagent which key to use:

```ini
# ~/.gitconfig
[gpg]
    format = ssh
[gpg "ssh"]
    defaultKeyCommand = skagent git-signing-key
[skagent]
    signingKey = ~/.ssh/desk.pub
    signingKey = ~/.ssh/travel.pub
```

Now `git commit -S` uses the first available key in that list. You can also
[use fingerprints or configure this per repository](USAGE.md#signing-git-commits-with-any-of-your-keys).

### Encrypting files with age

```sh
recipient=$(skagent age new)
skagent age identity "$recipient" > identity.txt

echo 'Hello World!' | age -r "$recipient" -o hello.age
age -d -i identity.txt hello.age
```

You get a regular post-quantum `age1pq1…` recipient. Anyone with age 1.3 or
newer can encrypt a file for you without installing skagent. `identity.txt`
contains no secrets. It just tells `age-plugin-skagent` which identity to use.

Unlike derived SSH keys, [age identities](USAGE.md#age) each have their own
discoverable credential. You can find them again with `skagent load` on
another machine. For an initrd or a rescue system there's also a
[standalone plugin](docs/age.md#the-standalone-plugin) that doesn't need the agent.

**Make sure to encrypt your secrets to a second independent recipient, too.**
Otherwise, if you lose your YubiKey, you'll also lose access to your secrets.
Have a look at the [agenix-rekey configuration](docs/age.md#what-it-is-for)
for an example with a backup key.

Normally you'll have to touch your security key once per file you decrypt.
If you have a lot of them, you might be interested in [batch operations](#batch-operations).

### Batch operations

While requiring a touch for every operation is generally desirable, there are
situations where this can get a little excessive. Imagine having to touch your
YubiKey 300 times because you decided to rekey all the secrets in your
infrastructure.

Luckily, you can just wrap the command in `skagent batch`:

```sh
skagent batch -- ./deploy.sh
skagent batch --for 5m -- ./a-command-using-ssh-often.sh
skagent batch -- agenix rekey
```

The first time the command uses a key, you'll be asked to approve the batch.
That one touch is enough for **this command and its subprocesses** to keep
using the same key. Other programs running on your machine don't benefit
from this, nor does a remote host you forwarded your agent to.

A batch ends when the command exits or after 10 minutes by default. You can
stop it from the notification, or simply unplug the key. Locking the screen,
suspending the machine and `skagent forget` also end the batch.

- **[SSH](USAGE.md#many-logins-with-one-touch):** This works out of the box for
  logins with derived keys using the `touch` policy. For `ed25519-sk` keys with
  `verify-required`, set `touch-logins = "batch"` and allow `no-touch-required`
  on the server.
- **[age](USAGE.md#many-files-with-one-touch):** No additional configuration is
  needed. This is particularly useful in combination with
  [agenix-rekey](https://github.com/oddlama/agenix-rekey).

If you know how many operations to expect, you can also set a hard limit.
For example, `skagent batch --files 30 -- agenix rekey` will refuse to decrypt
a 31st file. There's a corresponding `--signatures` option for SSH.

### Using a forwarded agent

Say you run `ssh -A jump` and from there `ssh build01`. The popup back on
your machine tells you that the login to `build01` came through `jump`.
The names come from verified host keys and your `known_hosts`. You can
[restrict a key to that route](USAGE.md#agent-forwarding) with `ssh-add -h`,
or use [`destinations`](USAGE.md#where-a-key-may-be-used) for derived keys.

With `--age-forwarding`, a remote host can also ask you to decrypt a file.
Keep in mind that even if skagent can identify the host, it can't tell you
**which file** you're decrypting.

### Custom pinentry

skagent comes with its own graphical pinentry implementation based on
[GPUI](https://gpui.rs/), which you can see in the screenshots above.

Unlike a regular pinentry, the [popup](USAGE.md#the-popup) knows about the
state of your security key. It can tell you which key to plug in, ask for your
PIN, prompt you to touch the key and show you any errors, all in the same
window. Press Alt to see more details about the request, e.g. which command
started it and in which git repository.

You can customize the colors, fonts and size, configure [sounds](USAGE.md#sounds)
and even assign individual emojis to your keys. Because why wouldn't you.

```nix
services.skagent = {
  securityKeys."41183222" = { # serial number from skagent status, without spaces
    name = "Desk 5C NFC";
    emoji = "🦊";
  };

  popup = {
    appearance = "dark";
    dark.accent = "#88c0d0";
    scale = 1.25;
  };
};
```

Have a look at the [themes from the screenshot](nix/screenshots/themes) and
the [available options](USAGE.md#styling-the-popup). You can try out your
changes with `skagent-pinentry --preview touch`.

## 🛟 Backup and recovery

For a resident SSH key, `skagent load` is all you need on a new machine.
For a portable derived key, take the public line along, too. If you didn't
save it at the time, `skagent ssh list` prints it again.

```sh
skagent ssh export recovery.json         # Includes removed keys, too
skagent ssh recover "$(cat legacy.pub)"  # One complete derived public line, not the JSON
```

Keep a trusted copy of the export off the machine. It can't replace the
security key or the original TPM for a per-host key. Back up `ssh.toml`,
`age.toml` and your configuration separately. See the [recovery checklist](docs/reference.md#recovery-checklist).

### Migrate one service at a time

Leave your existing session open, install **only** the new public key and test
it in a second terminal. Check which key the server actually accepted before
removing the old one **on the server**. `ssh-add -d` only removes a key from
your agent. [Step-by-step instructions](USAGE.md#migrate-one-service-at-a-time)

## 🔒 Security

The default PIN lifetime is 8 hours. Using the PIN doesn't extend it. skagent
uses logind to watch for screen lock and sleep. If it can't do that, it won't
cache PINs or keep keys unlocked. If your screen locker doesn't notify logind,
[have it run `skagent forget`](USAGE.md#when-skagent-forgets-your-pin).

**What does this protect against?**

- Someone who finds your security key still needs your PIN for a `verify-required` key.
- Other unprivileged users can't use your agent. Its sockets are private and skagent checks the user ID of each client.
- A device pretending to be a known, paired security key has to prove the pairing before skagent sends it a PIN, even a cached one.
- PINs and retained seeds are kept in locked, guarded memory and wiped when they're no longer needed. The agent and popup disable core dumps and ptrace by ordinary processes.

**What doesn't it protect against?**

- Malware running as you can ask for signatures, just like with any other agent. While a key is unlocked it can use the permissions you granted without you doing anything.
- Anything you run in a batch can use the batch. Make sure you trust the command, including the scripts it runs.
- Root or a compromised OS can read secrets while they're in use. For per-host keys the TPM helps derive the key, but it doesn't sign SSH requests. There's no TPM-only mode, and PCR 7 doesn't identify a particular OS.
- Pairing doesn't protect the first use or rule out an active USB relay. Post-quantum SSH signatures and age recipients don't make the [connection to your security key](docs/ssh-derived.md#usb) post-quantum.

For the details, have a look at the [threat model](docs/design.md#threat-model),
[SSH key derivation](docs/ssh-derived.md), [age support](docs/age.md) and
[hardware compatibility checks](docs/research/conformance.md).

## ❤️ Contributing

Contributions are welcome! Enter the devshell with `nix develop` and run `menu`
to see the available commands. `smoke` tests the CLI and stock `ssh-add` without
a VM or a physical security key. See [AGENTS.md](AGENTS.md) and the
[development guide](docs/development.md) for the rest, including how to run
individual VM tests.

## 🤖 LLM-ware

As you may have noticed, skagent is LLM-ware. While I designed the software,
most of the actual implementation was done by an LLM.

## 📜 License

Licensed under the MIT license ([LICENSE](LICENSE) or <https://opensource.org/licenses/MIT>).
Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you, shall be licensed as above, without any additional terms or conditions.

The virtual security key used by the tests (`crates/skagent-testkey`) links
[soft-fido2](https://crates.io/crates/soft-fido2), which is AGPL-3.0. Builds of
that test-only crate therefore fall under the AGPL. skagent itself never depends
on it.
