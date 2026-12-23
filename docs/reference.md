# Operating skagent

## Instance and endpoints

`--instance NAME` overrides `SKAGENT_INSTANCE`, otherwise `default` is used.
A name has 1–32 ASCII letters, digits, underscores or hyphens; a hyphen can't
come first. It selects one pair of sockets and one inventory, not a different
configuration file. Set `--config` separately for different policies.

| Resource | Location |
| --- | --- |
| OpenSSH (`SSH_AUTH_SOCK`) | `$XDG_RUNTIME_DIR/skagent/NAME/ssh.sock` |
| Local control | `$XDG_RUNTIME_DIR/skagent/NAME/control.sock` |
| State | `$XDG_STATE_HOME/skagent/NAME/` (default `~/.local/state/skagent/NAME/`) |
| Configuration | `$XDG_CONFIG_HOME/skagent/config.toml` (default `~/.config/skagent/config.toml`) |

Use an absolute runtime directory. On a desktop with Home Manager,
`services.skagent.instance` selects the instance for both units and clients.
For a shell using a second agent:

```sh
export SKAGENT_INSTANCE=work
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/skagent/$SKAGENT_INSTANCE/ssh.sock"
skagent serve --config "$HOME/.config/skagent/work.toml"
```

Export both variables in the client shell too. `--instance` on a skagent
command does not redirect an unrelated `ssh`. `skagent batch` sets **both**
variables in its child. A named local instance is never replaced with an
unrelated agent. With no explicit instance or local default socket, the age
plugin can use a forwarded `SSH_AUTH_SOCK` instead. The standalone plugin is
for machines without a local agent, not a fallback for an unavailable one.

Manual startup binds both paths. For systemd use two socket units targeting
one service with `SocketMode=0600`, `DirectoryMode=0700`, `ListenStream=%t/skagent/NAME/ssh.sock`
and `FileDescriptorName=ssh`, respectively `control.sock` and `control`. Require
and order the service after both. Either socket starts the agent; both names
and paths must match. See [the unit definitions](../nix/home-manager.nix).

## Commands and state

* `status [--all | --json]`: local snapshot. Times are Unix seconds. A PIN
  deadline is **not** permission to sign without touching the key. An sk
  key's `grant` says which operations it covers, whether forwarded requests
  qualify, and how often it was used; it ends with the PIN. A derived key's
  `unlocked_until` is separate. Batches show deadlines, counts and limits,
  never commands. With neither limit set both kinds of work are eligible;
  setting just one limit excludes the other kind. The deadline is an upper
  bound, not a promise the tool stays alive. `stores` gives the persistence
  status of `keys`, `ssh`, `age` (null when disabled) and `bindings`: `ready`,
  `memory`, `unreadable`, `read-only`, `pending` (write failed) or `uncertain`
  (directory sync failed). A healthy empty inventory is `ready`. Check the
  journal, repair storage, and retry a failed `ssh-add -d` or `-D` before
  restart: removal took effect in memory, but an old entry could return.
  Reloading retries pending age and binding snapshots. An unhealthy SSH recovery
  store has no available slots and cannot be exported or listed as complete.
  See [checked empty snapshot](../crates/skagent/tests/data/status.json).
* `devices [--json]` queries public CTAP capabilities locally. It never
  enumerates credentials, prompts or asks for a touch. JSON is an array
  (empty if no device) of `path`, `product` and `observation`. Its `state`
  is `reported` with `info`, `busy` (another operation), `missing` (changed
  during inspection), `unsupported` (not CTAP2) or `unknown` (query failed
  or timed out). Missing firmware and resident-key support are `null`;
  empty lists mean not reported. COSE numbers aren't SSH algorithms. See
  [hardware limits](research/fido-pq.md). `status` doesn't run this query.
* `load [--if-connected] [--json]` discovers resident SSH keys and age identities
  and adds matching configured derived SSH keys. JSON reports `resident_keys`,
  `age_identities` and `derived_keys` (newly added), or `null` when skipped
  by `--if-connected`. `forget` keeps the public
  inventory but drops PINs, grants, unlocks and batches.
* `new` is interactive. `ssh new`, `ssh recover`, `ssh unlock`, `age new`
  and `age identity` are the corresponding scriptable operations. `ssh list`
  and `ssh list --removed` print derived public lines; `age list` prints known
  recipients. Diagnostics go to stderr. Use `ssh-add -L` for the keys actually
  offered to OpenSSH. `ssh check-host` works offline.
* `ssh new --type ed25519-sk [--application ssh:NAME]` enrolls and loads
  one resident, verify-required credential. The default application is `ssh:`;
  the optional suffix accepts up to 60 ASCII letters, digits, dots, dashes or
  underscores, excluding `.` alone and `..` anywhere. An existing application
  on that device is never replaced. Derived-key options (`--comment`, `--policy`,
  `--create-credential` and the two host modes) do not apply. This key is not
  in `ssh list` or `ssh export`; use `skagent load` and `ssh-add -L`.
* `ssh export FILE` saves one local inventory of derived keys to a **new**
  owner-only file, including removed and not-yet-verified records. Version 1
  JSON has `version` and `keys`, each with `line`, `fingerprint`, `algorithm`,
  `policy`, `mode`, `removed` and `verified`. Verified describes the stored
  record, not today's hardware. No secrets, handles, grants or destination
  policies. Protect labels and machine associations; keep an authentic copy.
  Empty or incomplete inventories are refused. No bulk import.
* `git-signing-key` resolves an ordered list against the selected instance's
  sk and derived keys. An unloaded key is skipped, malformed input is an error.
* `batch [--for TIME] [--files N] [--signatures N] -- COMMAND ...` grants
  nothing by itself. Each first use must still be approved. A counted
  operation past its limit is refused, not silently retried with another touch.
  INT, QUIT, TERM or HUP while opening cancels the batch before launch. Once
  running, the wrapper passes these signals to the command if it hasn't
  exited. A terminal normally signals the whole foreground group directly.
  The wrapper can't distinguish that from a signal addressed to it alone:
  programs that catch signals should tolerate a repeated delivery.

## Configuration

`skagent check-config [--config FILE]` uses the startup loader but additionally
fails on skipped popup settings (style and sounds). Only an absent **default** file means
defaults. The file is read at startup; restart the agent after changing it.
Launch overrides are applied after the file. An explicit list of rules or
host files replaces the file's list. These tables coexist with `[keys]`,
`[security-keys]` and `[popup]` described in the [user guide](../USAGE.md).

```toml
[agent]
secret-memory = "locked"
plug-in-timeout = "2m"
touch-notification = true
pairing = true
known-hosts = [] # OpenSSH defaults; otherwise use literal paths

[cache]
lifetime = "8h"
idle = "30m" # optional; omitted by default

[[cache.rules]]
application = "ssh:personal,work"
lifetime = "1h"

[batch]
lifetime = "10m" # SSH and age; 0 disables batches

[age]
enable = true
forwarding = false
```

Rules are ordered, first match wins. Give exactly one of `application` and
`fingerprint`, and at least one of `lifetime` and `idle`. Zero lifetime means
no caching. `age.enable = false` disables discovery during load and age
operations, not either socket, SSH batches, or SSH management. Forwarding
requires age enabled. Home Manager generates and checks TOML, including the
ordered rules, rather than synthesizing a comma-separated policy.

## Recovery checklist

1. Keep a second tested login or recipient on another security key. Before
   replacing a device, authorize its replacement and test it separately.
2. Back up `ssh.toml` and exported **complete** public lines. A random
   derivation ID cannot be rediscovered from the device. Recovery of a
   per-host key needs the original machine, TPM, public key and, for `host`,
   matching boot measurements. `ssh check-host` is diagnostic only.
3. `capacity` counts active and removed derived records against 256. The
   OpenSSH listing has a separate byte budget. Removing a key frees listing
   bytes, **not** recovery slots. Nothing automatically prunes recovery
   records. Use a new instance for a fresh inventory, retaining the old state.
4. Keep `age.toml` and the exported identities and recipients. Inventory is
   limited to 256 identities. Encrypt to the new **and** backup recipients,
   test both, then re-encrypt old files before retiring a device. Full identity
   lines fit up to 33 recipients. `--short` supports up to 256 but is for
   decryption only. Use `age -r` with the full recipients for encryption.
   Separately, both skagent plugins refuse files with **more than 64 native
   post-quantum recipient stanzas**. Count all recipients of that type in a
   file, not just those in one identity line.
5. Shut down the writer before restoring state. The agent accepts only its
   current file version. Invalid or unreadable files are preserved. On a
   directory-sync failure after replacing `ssh.toml` the new file is visible
   but durability is uncertain and further changes are suspended. Inspect
   and back up the file, correct the storage problem and restart. Do not
   repeat key creation in an attempt to repair it.

### Rehearsing a restore

Keep the original instance and login intact. On the recovery machine, start
an empty, separately named instance with the right configuration (including
constraints and trusted host files). Set both environment variables as
[above](#instance-and-endpoints). Pick **one** intended `line` in the
export, not a removed key or an unverified record. Save it as `key.pub`.

```sh
ssh-keygen -lf key.pub  # compare with the separately trusted fingerprint
skagent ssh recover "$(cat key.pub)"
skagent ssh list
```

[Test the login](../README.md#migrate-one-service-at-a-time) with just this
key and check the accepted fingerprint. A known removal can be undone from
local state without deriving, so listing alone is no test. Decrypt a real
file with each backup age recipient, with only its authenticator connected.
Keep the state and configuration backups: the JSON isn't a copy of them.

## Protocol boundaries

OpenSSH uses the agent protocol with `query`, `session-bind@openssh.com`
and, only when enabled, `age-unwrap@skagent` for forwarded decryption.
Every age operation on this endpoint is treated as forwarded. Management
requests are never SSH extensions.

The local endpoint verifies the executable as well as the peer UID. Only the
co-installed plugin may request `Unwrap`. Only the agent executable may use
`Status`, `Devices`, `Load`, `Forget`, `GitKey`, `Batch`, `SshNew`, `SshRecover`,
`SshUnlock`, `SshEnroll`, `AgeNew` and `AgeList`. A batch belongs to its connection.
`SshEnroll` (13) takes the UTF-8 application and returns just the 32 public
Ed25519 bytes, or an empty answer for an occupied application. The client
encodes the OpenSSH key with the requested application. No handle or PIN
crosses the control connection.
`Load` returns three big-endian u32 counts: resident SSH, age, configured
SSH additions. It never carries a PIN.

[skagent-control](../crates/skagent-control/src/lib.rs) defines the exact
internal version, operation bytes and limits. A big-endian u32 body length
precedes `SK`, version 1, an operation byte and its payload. Replies echo
the operation and include an outcome byte before any payload. A refusal has
no payload. Malformed or unknown framing ends the connection. Restart the
agent and update clients together; no version negotiation. This is separate
from the [popup protocol](pinentry.md) and [age format](age.md).
