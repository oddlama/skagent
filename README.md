# skagent

**SSH and [age](https://github.com/FiloSottile/age) with FIDO2 security keys on Linux.**
Use a resident SSH key without keeping a stub file, or derive post-quantum
SSH keys for different services and machines. The popup tells you who's
asking, what you'll sign or decrypt, and what else a touch would allow.

![Light and dark skagent prompts for loading keys, approving a signature, waiting for a key and starting a decryption batch](https://github.com/user-attachments/assets/743fb518-faf0-4171-a93f-45123a11852e)

[Installation](USAGE.md#-installation) · [User guide](USAGE.md) · [Reference](docs/reference.md) · [Recovery](docs/reference.md#recovery-checklist) · [Security](#security)

## Quick start

With Nix, `nix shell github:oddlama/skagent` puts skagent on your PATH.
Start `skagent serve` in one terminal (install pinentry for prompts). Or
[enable the Home Manager module](USAGE.md#home-manager) for socket activation,
the graphical popup and optional loading at login.

```sh
# In your client shell, if Home Manager hasn't set this:
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/skagent/default/ssh.sock"
skagent devices    # reported FIDO capabilities; no PIN or touch
skagent load       # if you already have resident keys
skagent new        # make a hardware-backed SSH key, a derived SSH key or an age identity
skagent status     # keys, PIN deadlines, unlocks and batches
```

The agent caches a verified PIN for a bounded time. **By default, you still
have to touch the key for each signature.** `skagent forget` ends caching,
grants, unlocks and batches without removing keys. Multiple security keys
can stay plugged in, with separate PINs, names and policies.

## Choosing an SSH key

| Choose | When | What the server can check |
| --- | --- | --- |
| Resident `ed25519-sk` | You want the private key to stay on the authenticator. Choose **hardware-backed** in `skagent new` or run `skagent ssh new --type ed25519-sk --application ssh:work`. | A FIDO signature including presence and verification flags. Use `verify-required` on the server to require verification. |
| `mldsa44-ed25519` | **Recommended derived key** when client and server accept it (OpenSSH 10.6+). | Both ML-DSA-44 and Ed25519 signatures. |
| `mldsa87-p384` | **Experimental**. Larger keys and signatures; both ends need explicit support. Not in OpenSSH 10.6p1. [Review status and test build](docs/briefs/mldsa87-derivation.md). | Both ML-DSA-87 and ECDSA P-384 signatures. |
| `ed25519` | Compatibility with services that don't accept the above. Still the default of the noninteractive `ssh new` for existing scripts. | An Ed25519 signature. |

For **hardware-backed keys**, the security key generates and stores the
private key and signs on-device. skagent loads the new key automatically and
prints its public line. [No stub file is needed](USAGE.md#hardware-backed-ssh-keys).

For **derived keys** the security key authorizes derivation with its PIN and
a touch. The computer holds the signing seed and signs. The server sees a
regular SSH key, **not proof** of a touch, a TPM or PIN verification. SSH
user signatures, host signatures and connection key exchange are three
separate choices. `ssh -Q key` only describes your local client.

### One security key, different machine identities

Give your laptop read-only access and your desktop deployment rights. Make
a key on each machine with the same security key and enroll the two lines
separately. You can later revoke just the laptop on the server.

**Test an independent way back in first.** A TPM clear or replacement can
cost you the key permanently. Secure Boot updates can also change PCR 7.

```sh
skagent ssh check-host            # offline: TPM, Secure Boot and PCR 7
# On the laptop, for example:
skagent ssh new --type mldsa44-ed25519 --host-secure-boot \
  --create-credential --comment laptop > laptop.pub
```

`--host-secure-boot` requires this TPM and the recorded PCR 7, not a
particular OS. `--host-any-boot` requires this TPM but permits another boot
state. Omit both for a **portable** key. `--create-credential` allows the
first derived key to create a shared FIDO credential. Subsequent derived
keys don't each take a resident slot. [Per-machine keys](USAGE.md#a-key-for-this-machine)

### Migrate one service at a time

1. Check what login methods the service actually accepts. Keep a working
   session open. A weaker key that's still authorized is still a way in.
2. Save the **entire** new public line, comment included, off the machine.
   Install just that line through the service's key settings or append it
   to `authorized_keys` through your existing login. Some `ssh-copy-id`
   versions require a matching private file, which derived keys don't have.
   Don't install the whole output of `ssh-add -L`.
3. Test a new connection without reusing a session or falling back to a
   password. Match the accepted fingerprint to `ssh-keygen -lf laptop.pub`.
   Substitute your key type and host:

   ```sh
   ssh -v -S none -o IdentitiesOnly=yes -i laptop.pub \
     -o PreferredAuthentications=publickey \
     -o PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519 user@host
   ```

4. Test Git and service-specific paths separately. Test a second credential
   with equivalent restrictions, independent of the first token and TPM.
5. Retire the old authorization **at the service**, then verify both that
   the old login fails and that the new one still works. `ssh-add -d` and
   `skagent forget` aren't remote revocation.

## Automation and encryption

- **[Forward SSH](USAGE.md#agent-forwarding)** with verified session bindings
  and destination constraints. The prompt distinguishes the remote hop from
  what a local program claims about itself.
- **[Sign Git commits](USAGE.md#signing-git-commits-with-any-of-your-keys)**
  with the first available key in your own preference list.
- **[Limit an approval to one command](USAGE.md#many-logins-with-one-touch)**
  with `skagent batch --for 5m --signatures 10 -- ansible-playbook site.yml`.
  A grant starts only on approval, for eligible keys and local descendants.
  [Unlocks](USAGE.md#keys-that-unlock) are a different, broader choice.
- **[Encrypt with age](USAGE.md#age)** to native post-quantum `age1pq1…`
  recipients. Senders need no plugin. Decrypt with `age-plugin-skagent`,
  with optional batches for many files, or use the [standalone plugin](docs/age.md)
  for recovery without the agent.

## Back up before you need to recover

```sh
skagent ssh list                       # active derived keys
skagent ssh list --removed             # retained, not offered
skagent ssh export recovery.json       # both; requires a new file
skagent age identity > identity.txt     # for a single known age identity
# To restore one chosen SSH key from its saved complete public line:
skagent ssh recover "$(cat laptop.pub)"
```

Keep trusted copies of `ssh.toml`, `age.toml`, configuration and recovery
lines off-host. The export is **not** an `authorized_keys` file. Hardware
alone can't reconstruct random SSH derivation IDs; metadata alone can't
replace hardware. Restore destination rules before use, check fingerprints,
then sign in and decrypt a real file. [Recovery checklist](docs/reference.md#recovery-checklist)

## Security

PINs and retained seeds use locked, guarded, zeroized storage. Screen lock,
sleep and explicit eviction revoke pending requests. [Cache policy](USAGE.md#pin-caching)
controls lifetimes. Unplugging ends ordinary unlocks; detached unlocks are
an explicit exception. Protect your session and host: malicious software
with access to the agent can request signatures, and a compromised host
can capture secrets while in use.

Pairing is trust on first use. When skagent knows which pairing to expect,
it requires a fresh proof before a PIN attempt, even for cached PINs. This
is not authentication of the USB channel. CTAP encrypts PIN verification
material and derivation traffic using classical key agreement. An active
relay is outside this guarantee, and post-quantum SSH or age doesn't make
that transport post-quantum. [Hardware capabilities and limits](docs/research/fido-pq.md)

[Threat model](docs/design.md) · [SSH derivations](docs/ssh-derived.md) · [age design](docs/age.md) · [Hardware checks](docs/research/conformance.md)

## ❤️ Contributing

Contributions are welcome! Please read [`AGENTS.md`](AGENTS.md)
before changing behavior. It has the rules this code base follows, and
[`docs/design.md`](docs/design.md) explains the reasoning behind them.

Start in `nix develop` or use direnv. Keep the edit loop in Cargo:

```sh
cargo test -p skagent --test wizard   # one suite, incremental
./dev smoke                           # local CLI and OpenSSH, no hardware or VM
./dev vm wizard                       # only if needed: one VM, Cargo binaries
```

See [development and testing](docs/development.md) for choosing tests,
rendering just the README, and the full release gate (`nix flake check -L`).

## 🤖 LLM-ware

As you may have noticed, skagent is LLM-ware. I designed it, but the
implementation was largely written by an LLM. I have manually reviewed the code
and tested it, but at the end of the day most of it is not written by a human.

## 📜 License

Licensed under the MIT license ([LICENSE](LICENSE) or <https://opensource.org/licenses/MIT>).
Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this project by you, shall be licensed as above, without any additional terms or conditions.

The virtual security key used by the tests (`crates/skagent-testkey`) links
[soft-fido2](https://crates.io/crates/soft-fido2), which is AGPL-3.0. Builds of
that test-only crate therefore fall under the AGPL. skagent itself never depends
on it.
