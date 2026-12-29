<p align="center">
  <img width="880" src="https://github.com/user-attachments/assets/743fb518-faf0-4171-a93f-45123a11852e" alt="skagent asking for a PIN, a touch or the right security key, signing a git commit and starting a batch of age decryptions, in light and dark themes" />
</p>

[Installation](#-installation) \| [Getting started](#-getting-started) \| [Choosing an SSH key](#choosing-an-ssh-key) \| [Recovery](#-backup-and-recovery) \| [Security](#security) \| [User guide](USAGE.md) \| [Reference](docs/reference.md)

# 🔑 skagent

skagent is an ssh-agent for FIDO2 security keys like the YubiKey. It runs on Linux
and also comes with a plugin for [age](https://age-encryption.org).

I originally wanted to solve a rather simple problem. Say you use an `ed25519-sk`
key with `verify-required` to sign your git commits and to authenticate to GitHub.
You run `git commit -S`, enter your PIN and touch your YubiKey. So far so good.
Now you run `git push` and get to do the whole thing again.

I quite like having to touch my YubiKey. That's sort of the point of having one.
I'd just prefer not to type in the same PIN twice within 5 seconds. 🙂

So skagent **caches your PIN** and by default **still requires a touch for each
signature**. And since it's sometimes a little hard to tell why exactly your
YubiKey is blinking, the popup shows you which program is asking you to do what.

In the meantime I've added a few more things:

- 📥 **No stub files.** [Load your resident SSH keys](USAGE.md#loading-keys) directly from the security key, optionally when you log in.
- 🗝️ **Multiple security keys** with separate PINs, [names and emojis](USAGE.md#naming-keys). [Sign git commits](#signing-git-commits-with-whichever-key-is-plugged-in) with whichever one is plugged in.
- 🔒 **Keeps PINs in locked memory** and forgets them on screen lock, suspend, unplug or after a [timeout you can set per key](USAGE.md#pin-caching).
- 🤝 **[Pairing](USAGE.md#pairing).** When skagent knows which security key to expect, it checks that it's really yours before sending it your PIN.
- 🖥️ **[A different SSH key for each machine](#one-yubikey-two-machines)** by using its TPM in addition to your YubiKey.
- 🔐 **Post-quantum [SSH keys](#choosing-an-ssh-key) and [age recipients](#encrypting-files-with-age)**, even if your YubiKey doesn't support any post-quantum algorithms.
- ⏩ **[Agent forwarding](USAGE.md#agent-forwarding)** with destination constraints, optionally even for age.
- 👆 **One touch for a whole command.** Particularly useful for [Ansible](#how-often-do-i-have-to-touch-the-key) and [agenix-rekey](#encrypting-files-with-age).
- 🎨 **A customizable popup.** Change the [colors, fonts and size](USAGE.md#styling-the-popup), add [sounds](USAGE.md#sounds) or simply use your existing pinentry.

## 📦 Installation

You'll need Linux 5.11 or newer (6.5 for batches). If you're using
[home-manager](https://github.com/nix-community/home-manager), add skagent to your `flake.nix`:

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

You can leave out `--popup` if you have a graphical `pinentry` in your `PATH`.

</details>

You don't need Nix to use skagent. See [manual installation](USAGE.md#without-home-manager)
for the build dependencies and `cargo install` command.

## 🧭 Getting started

Already have a resident `ed25519-sk` key on your YubiKey? Run `skagent load`,
enter your PIN and use `ssh` as usual. If you have several security keys plugged
in, touch the one you want to load. For a non-resident `ed25519-sk` key, use
`ssh-add ~/.ssh/id_ed25519_sk` with the stub file created by `ssh-keygen`.

To make a new key, run `skagent new`:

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

If you just want a normal `ed25519-sk` key, pick the **second** option.
The wizard loads the key, prints the public key for your `authorized_keys`
and shows you the equivalent command in case you want to script this.
If you're wondering what the first option does, [read on](#choosing-an-ssh-key).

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

## Choosing an SSH key

There are really only two ways skagent can sign something:

- **On the security key (hardware-backed).** The private key never leaves the
  device. If your server supports `ed25519-sk`, this is what I'd start with.
- **On your computer (derived).** With your PIN and a touch, skagent asks your
  security key for a secret using the FIDO2 `hmac-secret` extension. From that
  it derives an SSH private key in memory and signs with it. This even works
  for algorithms your YubiKey has never heard of.

The difference matters to the server, too. For an `-sk` key, sshd can check
that you touched the key and, with `verify-required` in `authorized_keys`,
that the device verified you. For a derived key, the server has no way of
knowing you used a security key or a TPM at all.

| `skagent ssh new --type` | Where it signs | When to use it |
| --- | --- | --- |
| `ed25519-sk` | Security key | A resident, hardware-backed SSH key. You can find it again with `skagent load`. |
| `ed25519` | Computer | You'd like to use your YubiKey but the service only accepts ordinary Ed25519 keys. The default for `skagent ssh new`. |
| `mldsa44-ed25519` | Computer | ML-DSA-44 and Ed25519. Recommended for derived keys if both ends support it (OpenSSH 10.6+). |
| `mldsa87-p384` | Computer | ML-DSA-87 and ECDSA P-384. [Experimental](docs/briefs/mldsa87-derivation.md), not in OpenSSH 10.6p1. |

The `ed25519` option makes a new key. You can't import an existing software
private key like `~/.ssh/id_ed25519` into skagent.

### One YubiKey, two machines

Say you want to give your laptop read-only access to a repository, but allow
your desktop to push, too. If you use the same SSH key on both, how is the
server supposed to tell them apart?

You could of course just make two keys on the same YubiKey. But then you can
also use the desktop key on your laptop. If you want a key per machine, skagent
can derive it from **both your YubiKey and the machine's TPM**. Register the two
public keys separately and give each one the permissions you want.

You can combine any of the three derived key types with any of these modes:

| Mode in the public key line | What you'll need besides the PIN and a touch | Option |
| --- | --- | --- |
| `portable` | Your security key. Works on another computer, too. | Neither flag (default) |
| `host-any-boot` | Your security key **and** this machine's TPM. Another OS on the same machine can use the TPM, too. | `--host-any-boot` |
| `host` | Both devices **and** the same Secure Boot measurements (PCR 7) as when you made the key. | `--host-secure-boot` |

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
| `touch` (default) | Sign once and wipe the private key from memory, unless you've approved a batch. |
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

What if you only want to log in to 50 machines once? Well, you could sit
there and touch your YubiKey 50 times. Or you could do this:

```sh
skagent batch --for 5m -- ansible-playbook site.yml
```

Approve the batch on the first login. One touch per key is enough for **this
command and its children**. This works by default for derived keys with the
`touch` policy. For `ed25519-sk` keys, [enable batches first](USAGE.md#many-logins-with-one-touch).
You can also limit the number of signatures with `--signatures` or stop the
batch from the notification.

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

If you're using [agenix-rekey](https://github.com/oddlama/agenix-rekey), you
probably don't want to touch your YubiKey once for every secret in your repo:

```sh
skagent batch -- agenix rekey
```

This takes [one touch per identity](USAGE.md#many-files-with-one-touch) for the
whole command, for up to 10 minutes by default. Have a look at the
[agenix-rekey configuration](docs/age.md#what-it-is-for) for an example with a
backup key. **Encrypt to a second independent recipient, too.** Otherwise, if
you lose your YubiKey, you'll also lose access to your secrets.

### Using a forwarded agent

Say you run `ssh -A jump` and from there `ssh build01`. The popup back on
your machine tells you that the login to `build01` came through `jump`.
The names come from verified host keys and your `known_hosts`. You can
[restrict a key to that route](USAGE.md#agent-forwarding) with `ssh-add -h`,
or use [`destinations`](USAGE.md#where-a-key-may-be-used) for derived keys.

With `--age-forwarding`, a remote host can also ask you to decrypt a file.
Keep in mind that even if skagent can identify the host, it can't tell you
**which file** you're decrypting.

### Where do I get the themes from the screenshot?

Have a look at [these examples](nix/screenshots/themes). You can also give
individual keys their own [sound](USAGE.md#sounds). A request from a forwarded
agent never plays the sound of your local key.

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

## Security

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

Contributions are welcome! For a first look, enter the devshell with `nix develop`
and run `./dev smoke`. This tests the CLI and stock `ssh-add` without a VM or a
physical security key. See [AGENTS.md](AGENTS.md) and the [development guide](docs/development.md)
for the rest, including how to run individual VM tests.

## 🤖 LLM-ware

I designed skagent, but most of the implementation was written by an LLM.
Given that this is an ssh-agent, I figured you might want to know.

## 📜 License

Licensed under the MIT license ([LICENSE](LICENSE) or <https://opensource.org/licenses/MIT>).
Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you, shall be licensed as above, without any additional terms or conditions.

The virtual security key used by the tests (`crates/skagent-testkey`) links
[soft-fido2](https://crates.io/crates/soft-fido2), which is AGPL-3.0. Builds of
that test-only crate therefore fall under the AGPL. skagent itself never depends
on it.
