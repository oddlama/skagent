# derived SSH keys: plan

Not built. SSH keys derived from a security key's hmac-secret, the way age
identities are ([`age.md`](age.md)): `ssh-ed25519`, and OpenSSH's
post-quantum `ssh-mldsa44-ed25519`. Depending on the key, the agent holds one
for a single signature, for a batch, or until the PINs are forgotten; a key
can also be bound to one machine's TPM. Before any of that, skagent honours
`sk-ssh-ed25519` keys made with `no-touch-required`. Written down before any
code.

## what it is for

- **Post-quantum SSH keys.** No security key signs with ML-DSA. OpenSSH 10.6
  has `ssh-mldsa44-ed25519` user keys (`ssh-keygen -t mldsa44-ed25519`); this
  is a key of that type whose secret comes from the security key.
- **Keys unlocked once,** with the PIN and a touch, and then used without a
  touch until the PINs are forgotten: for automation, for many connections in
  a row.
- **Several keys with different rules from one security key:** one that
  takes a touch for every signature, one that is unlocked. The server tells
  them apart by their public keys and gives each its own rights.
- **`skagent batch` for SSH:** one touch for the signatures of one command
  (an Ansible run, a script that clones fifty repositories).
- **A key per machine:** derived with the machine's TPM, so the same
  security key gives every machine another key and no machine can compute
  another's. Host A may do things without a touch that host B has to touch
  for, with one security key, one credential and nothing to carry around.
- **Servers that don't take sk keys,** with a plain `ssh-ed25519`.

## decisions

Agreed in the design discussion.

- **`no-touch-required` on sk keys is honoured for local requests.** A
  forwarded request still asks for the touch, unless the key's entry in the
  configuration lets it through.
- **One credential for every derived SSH key,** relying party `skagent:ssh`,
  not the age credential. Keys differ by salt.
- **The agent makes these keys and never takes or gives one.** No security
  key does ML-DSA or ML-KEM, so keys derived in the agent are the one
  exception to "non-sk keys are refused" in [`design.md`](design.md).
  `ssh-add` of a key file stays refused, and a derived key is never written
  to a file or exported.
- **A key's policy is part of the key.** The salt names it: another policy
  is another public key, which the server doesn't know. The configuration
  only holds what someone able to change it couldn't use to gain anything
  (see policies).
- **A touch for every signature stays the native sk key's job.** Only there
  does the server see the touch: it checks the flag the security key signed.
  A derived key's touch is enforced by the agent alone, and every touch puts
  the private key into the agent's memory. Derived keys that take a touch
  exist for post-quantum keys and for servers without sk keys.
- **Per-host keys chain the TPM into the salt and mix it into the key,**
  so neither another machine nor the USB path is enough to get one.
- **Accepted:** a recording of the USB traffic broken later by a quantum
  computer (only a security key with a post-quantum PIN protocol would fix
  it), and a relay on the USB path for keys that aren't per host.
- **age keeps one kind of identity.** The never-batched identity
  (`skagent/age/v1/strict`) is given up: a batch is agreed to in its own
  prompt. See [`age.md`](age.md), decisions.

## which kind for what

| | private key | who enforces the touch | memory of the agent read at the wrong moment gives |
| --- | --- | --- | --- |
| `sk-ssh-ed25519` | on the security key | the security key; the server checks the flag | the PIN |
| `sk-ssh-ed25519`, `no-touch-required` | on the security key | the agent; none for local requests | the PIN |
| derived, `touch` | in the agent, for one signature | the agent | the key |
| derived, `unlocked` | in the agent, until the PINs are forgotten | nobody, once unlocked | the key |

So: a touch for every signature, an sk key. Unlocked while the security key
is plugged in, without post-quantum: an sk key with `no-touch-required`, whose
key never leaves the hardware. Post-quantum, unlocked past an unplug, per
host, or a server without sk keys: a derived key. A derived key can be
replaced (a new index) and the old one revoked on the servers; an age seed
can't, which is why there are no unlocked age identities.

## sk keys without a touch

**Today** `SignJob::work` (`signer.rs`) always asks with `up=true`, and
`accept` refuses a statement without the user-present flag.
`SK_USER_PRESENCE_REQUIRED` is never consulted, so a key made with
`ssh-keygen -O no-touch-required` blinks anyway.

In FIDO, presence is asked for per assertion; a credential doesn't carry it.
YubiKeys answer a plain `getAssertion` with `up=false` and a PIN token, with
the verified flag set and the present flag clear; the pairing challenge
already asks with `up=false`. The virtual key lets `up=false` through for
plain assertions and refuses it only with hmac-secret.

- **The key's flags say.** A key added from a stub with `ssh-add` carries
  them. A resident key found by `skagent load` always requires presence, as
  with OpenSSH's `ssh-keygen -K`, since the security key doesn't know; the
  configuration can say otherwise for it.
- **Configuration** under the key's fingerprint (`[keys."SHA256:…"]`):
  - `touch = "always" | "batch" | "local"`: when a request goes without a
    touch: never; for members of a running batch; for every local request.
    Default `"always"`, or `"local"` for a key whose flags don't require
    presence.
  - `forwarded = "touch" | "refuse" | "allow"`: forwarded requests ask for the
    touch (default), are refused, or are treated like local ones.
- **Local** is a connection with no session bind, or bound for
  authentication only. **Forwarded** is one with a hop bound for forwarding.
  A forwarded request asks with `up=true` by default, a flag every server
  accepts on top of what it requires.
- `accept` requires the present flag where the request asked for it, and the
  verified flag where it sent a PIN, as now.
- **The server decides last.** sshd and `ssh-keygen -Y verify` refuse a
  signature without the present flag unless `authorized_keys` or
  `allowed_signers` say `no-touch-required`. A changed stub, `keys.toml` or
  configuration doesn't make a server accept what it doesn't.
- **What shows:** with a cached PIN, nothing; with a typed PIN, the PIN and
  then the result. Every signature is logged as now. The popup's words for
  this are for [`pinentry.md`](pinentry.md).
- **Limit:** an SSH client that forwards the agent without binding the
  session (OpenSSH before 8.9, other implementations) looks like a local one.
  The age socket's answer, everything on the ssh-agent socket counts as
  forwarded, can't apply here: local ssh uses that socket.

## the credential

One per security key:

- relying party `skagent:ssh`: no web origin, and not `ssh:`, so OpenSSH's
  tools leave it alone;
- discoverable, credProtect 3, hmac-secret;
- Ed25519. Its key signs the assertions whose signatures are checked
  (below), and the touch for a forwarded request to an unlocked key;
- a random 16-byte user id, so creating one never replaces one.

`skagent ssh new` creates it when the security key has none, saying so in the
prompt (one more touch); nothing else creates one, and there is never a
second. No command deletes it (`ykman fido credentials delete` does).
Deleting it, resetting the FIDO application or blocking the PIN loses every
derived key; nothing is lost but access, and the servers get new keys.

**Not the age credential,** although a salt would keep the keys apart:

- Deleting a credential is one step in `ykman`. Clearing away "the SSH
  credential" must not destroy the key to one's age files.
- hmac-secret answers two salts for one touch, so one hijacked touch could
  return the age seed and an SSH seed together. One assertion reaches one
  credential.
- Credential management lists relying parties with the PIN and without a
  touch, so the purpose shows before anything is derived.

## derivation

```
salt = SHA-256("skagent/ssh/v1/<policy>/<index>")
out  = hmac-secret(salt)                              PIN and a touch, always
seed = HKDF-SHA-256(ikm = out, salt = "", info = "skagent/ssh/v1/<algorithm>")   32 bytes
```

- **`ssh-ed25519`:** `info = "skagent/ssh/v1/ed25519"`, the seed is the
  Ed25519 private key (RFC 8032).
- **`ssh-mldsa44-ed25519`:** `info = "skagent/ssh/v1/mldsa44-ed25519"`,
  `SHAKE256(seed, 64)` gives ML-DSA-44's key generation seed ξ (FIPS 204,
  `ML-DSA.KeyGen_internal`) and an Ed25519 private key, 32 bytes each. The
  public key is 1344 bytes, ML-DSA-44's 1312 and Ed25519's 32, in the order
  OpenSSH encodes them (`string "ssh-mldsa44-ed25519"` and a `string` of 1344
  bytes, checked against `ssh-keygen`'s output).
- **Policies** (below): `touch`, `unlocked`, `unlocked-detached`.
- **Index:** decimal, from 0. A new key with the same policy takes the next
  one, which is how a key is replaced. The old one can still be derived, so
  the servers revoke it.
- **Every key's own `info`:** the Ed25519 half of a post-quantum key isn't
  the plain Ed25519 key, so servers can't link the two.
- **Two salts, one touch:** hmac-secret answers two salts in one request.
  `skagent ssh new` derives a `touch` key and an `unlocked` one with one
  touch, and so does `skagent load` on a fresh machine. A signature asks only
  for its own key's salt.
- As for age: never `up=false` with hmac-secret, and no answer is used
  without both flags. The answer and the seed are `SecretBuffer`s.
- **The labels are fixed with the first key made on a real security key,**
  and never change after that: they decide every public key. Until then they
  may.

## policies

Programs running as the user can write the configuration and the state
files. If a key's policy were a setting, malware could turn a `touch` key
into an unlocked one, wait for the next real touch, and sign silently with a
key the servers trust for taking a touch each time. In the salt, another
policy is another key, which the servers don't know.

The rule: **the salt holds every choice whose change would give a program
running as the user something it hasn't got; the configuration holds the
rest.** Forwarding is the rest: whoever can change the configuration can
already sign on this machine.

- **`touch`:** every signature derives (PIN, touch), signs and wipes the
  seed. Inside a batch, the batch's members sign without a touch after the
  first (batches).
- **`unlocked`:** the first local use derives with the PIN and a touch, and
  the prompt says that it unlocks the key and until when; `skagent ssh unlock`
  does the same ahead of time. Then local requests sign without a touch,
  until the PINs would be forgotten: lifetime and idle time (`--pin-policy`),
  lock, sleep, losing logind, `skagent forget`, `ssh-add -D` and `-x`,
  removal, and unplugging its security key.
- **`unlocked-detached`:** the same, but unplugging the security key doesn't
  end it. The PIN is dropped as now; the seed stays until something else ends
  it, within the lifetime it started with. For a machine that goes on working
  when its user walks away with the security key.
- **Nothing is kept while PINs can't be cached** (no logind): every use takes
  a touch, and says so.
- **A held seed** is kept like a batch's: in `memfd_secret` memory where the
  kernel has it (`strongest_backend`), read where it lies under the signer's
  state lock, never copied out, ended through `Signer::evict` under the same
  lock as the PINs.
- **Open:** whether an unlocked key shows a standing notification with a
  Stop button, like a running batch.

## per-host keys

```
s    = HMAC_TPM("skagent/ssh/v1/host/salt/<policy>/<index>")   32 bytes, to the security key
m    = HMAC_TPM("skagent/ssh/v1/host/mix/<policy>/<index>")    32 bytes, never leaves the machine
out  = hmac-secret(s)
seed = HKDF-SHA-256(ikm = out, salt = m, info = "skagent/ssh/v1/<algorithm>")
```

- **Chained (`s`):** the security key's answer differs on every machine. Were
  a common answer combined with the TPM's afterwards, every machine the key
  is used on would see that answer, and host A's key would rest on A's TPM
  alone: whoever gets A's part once (root for a moment, the same boot state)
  could compute A's key without the security key.
- **Mixed (`m`):** what crosses USB is not enough. A recording, a relay or a
  later quantum computer gets `out`, not the key.
- So getting host A's key takes A's TPM and a derivation by the security key,
  with the PIN and a touch, of A's salt.
- **Policies combine:** host A puts its `unlocked` per-host key into
  `authorized_keys` with the rights it needs; host B its `touch` one.

The TPM:

- **The HMAC key** is a keyed-hash primary key under the storage hierarchy
  (`TPM2_CreatePrimary` with a fixed template). The TPM computes the same key
  from its seed and the template every time, so nothing is stored. Clearing
  the TPM (a firmware reset, some updates of firmware TPMs) changes it, and
  with it every per-host key: the new ones are enrolled. Never for age
  identities, which would lose files.
- **Who may ask it:** the TPM names the machine; the security key
  authorizes. A program that computes `s` and `m` still needs the PIN and a
  touch. So the agent may ask the TPM itself, with the user in the `tss`
  group or through a small service; [`tpm.md`](tpm.md)'s `skagent-tpmd`
  isn't needed for this. Open.
- **PCR 7:** not by default (the key belongs to the hardware); as an option,
  which is another key (the template differs), and one that changes with the
  Secure Boot databases ([`tpm.md`](tpm.md), boot state).
- **A discrete TPM's bus** can be sniffed like USB: the HMAC goes through a
  salted session with parameter encryption. A firmware TPM has no external
  bus.
- **`tss-esapi`** (tpm2-tss underneath), its `unsafe` confined as in the
  other crates; shared with `tpm.md`'s plan if that is built.
- **Not `tpm.md`'s keys:** there the key lives in the TPM and a security key
  may unlock it; here the security key's credential is the key and the TPM
  names the machine.

## USB

The PIN, the salt and the answer cross USB encrypted with a key that the
agent and the security key agree on for each request (ECDH on P-256, PIN
protocol 1 or 2). libfido2 agrees one key per `fido_dev_get_assert` and uses
it for the PIN and for the salt.

- **Recorded traffic** is safe until P-256 falls. Accepted: a security key
  with a post-quantum PIN protocol is what would change it. Per-host keys
  don't depend on it (`m`).
- **A fake security key** gets no PIN and so no salt: the salt only goes
  where the PIN goes, a cached PIN only to the plug-in it was verified on, a
  typed one only to a key that proved its pairing. Not on a key's first use,
  with `--no-pairing`, or on a fresh machine before the pairing is found; all
  accepted.
- **A relay** between the machine and the real key (a hub, a cable) passes
  the pairing challenge on, so pairing doesn't stop it. Accepted for keys
  that aren't per host. What can be done is noticing it:

### checking a derivation's signature

The security key's encrypted answer is part of the authenticator data, and
the credential signs that data. A relay that merely passes bytes on reads
nothing. To read, it has to agree a key with each end, and then the security
key's answer comes encrypted for the relay: passed on as it is, the agent
decrypts garbage and derives a public key that doesn't match; encrypted again
for the agent, the signed data changed and the signature doesn't verify.
Since the PIN goes under the same agreed key, a relay can't read the PIN of a
derivation unnoticed either. A plain signature carries nothing encrypted, so
there a relay can read the PIN unnoticed.

So the agent sends a random client data hash, checks the signature with the
credential's public key, and compares the derived public key with the one it
knows. Either failing refuses the request, keeps nothing and says the answer
was changed on the way: the key is to be replaced and the PIN changed. It
notices afterwards; the relay has what it read. It needs the credential's
public key from before, from creating it or remembered: one listed through
the relay may be the relay's.

`derive` doesn't look at the signature today (`skagent-fido/src/age.rs`, a
client data hash of zeros). Age's derivations get the same check.

## batches

- `skagent batch -- command` covers SSH requests too. A member is a local
  connection on the ssh-agent socket (no forwarding bind) whose peer descends
  from the batch's tool (`ancestry.rs`; the peer is pinned by its pidfd
  already).
- **Derived `touch` keys:** the first signature (PIN, touch, the prompt naming
  the batch) keeps the seed for the batch; members sign without a touch.
- **sk keys with `touch = "batch"`:** members sign with `up=false`, other
  requests with a touch. The key stays on the hardware; servers need
  `no-touch-required`.
- **The end of a batch** is as for age, and a forwarded request is never
  served from one.
- **Open:** whether `--files N` becomes a count of uses, files and signatures
  together.

## forwarded requests

`forwarded = "touch" | "refuse" | "allow"` under the key's fingerprint,
default `"touch"`, for sk keys (above) and derived keys:

- **A `touch` key** always derives with a touch; `"allow"` changes nothing.
- **An unlocked key that is held:** the touch is a plain assertion with
  `up=true` and the cached PIN on the `skagent:ssh` credential, over a random
  challenge, checked with the credential's public key. It proves the touch on
  the right key and puts no new answer on the bus. Then it signs with the held
  seed. `"allow"` signs without the touch.
- **An unlocked key that isn't held:** a derivation with a touch, which
  doesn't unlock it. A forwarded request never unlocks a key, as it never
  opens a batch.
- **An `unlocked-detached` key away from its security key** waits for it to
  be plugged in, like any request, unless `"allow"` lets the held seed sign.
- **The prompt warns:** the hosts the request comes through, named as now,
  and for an unlocked key that it is held in memory and a remote host is
  using it. The popup's words are for [`pinentry.md`](pinentry.md).

## the agent

- **A third kind of identity** next to `SkIdentity` and the age identities:
  credential, policy, index, algorithm, per host or not, public key, comment.
- **State:** `$XDG_STATE_HOME/skagent/ssh.toml` (private, atomic): per key the
  credential's id and public key, the policy, index, algorithm, per host or
  not, and the public key. Nothing secret.
- **Listed** by `REQUEST_IDENTITIES` with the others; held keys, and keys
  whose security key is plugged in, first.
- **Signing** through `Signer::run` with a job of its own: routing, bindings,
  pairing, PIN cache, retry guard, tickets, cancellation, `SHOWN` before the
  touch. The rules hold because the code is shared, as for decryptions.
- **Commands:** `skagent ssh new [--policy touch|unlocked|unlocked-detached]
  [--type ed25519|mldsa44-ed25519] [--host] [--comment …]` prints the public
  key; `skagent ssh list`; `skagent ssh unlock`; `skagent list` shows them
  under their security key.
- **A fresh machine:** `skagent load` finds `skagent:ssh` with the PIN and
  no touch, but which keys exist isn't on the security key; the salts are
  skagent's. The configuration names them (policy, index, algorithm, under
  the fingerprint they should have), and the first derivation is checked
  against it. Per-host keys are new on a new machine anyway.
- **`ssh-mldsa44-ed25519` on the wire:** `ssh-key` 0.6.7 only takes unknown
  algorithms as `name@domain` (`algorithm/name.rs`), so ssh-agent-lib can
  neither list such a key nor decode a sign request for it. Either `ssh-key`
  learns the type, or skagent answers these messages itself before
  ssh-agent-lib, as it decodes `session-bind` itself. The signature's format
  comes from OpenSSH's `PROTOCOL` files; tested against `sshd` and
  `ssh-keygen -Y verify`.
- **ML-DSA** from `libcrux-ml-dsa`, next to `libcrux-ml-kem`. To check, as for
  ML-KEM: key generation from ξ, wiping of its key types, its MSRV. Signing is
  hedged, with randomness from `getrandom`.

## threat model

| link | holds because | breaks when |
| --- | --- | --- |
| root secret | on the security key, per credential, not exportable | the key's hardware is attacked |
| getting `out` | the security key, the PIN (credProtect 3), a touch | the PIN is stolen and one touch hijacked: the key for good, until the servers revoke it |
| a `touch` key's touch | the agent derives for each signature and keeps nothing | the agent is compromised (root, the kernel); the server can't tell |
| an unlocked key | ended like cached PINs; local requests only by default | malware running as the user signs silently while it is unlocked |
| the policy | in the salt: another policy is another key | nothing known |
| USB, recorded | the key agreed per request (P-256) | P-256 falls (accepted) |
| USB, a relay | noticed afterwards by the derivation's signature | it reads `out` and the PIN (accepted, except per-host keys) |
| per-host keys | `s` and `m` only from that machine's TPM; `m` never on USB | that TPM is broken, and the security key derives `s` with the PIN and a touch |
| forwarded | a touch and a warning by default | the configuration allows it |

### what it doesn't give

- **A key on the hardware.** Every derivation puts the private key into the
  agent's memory; an unlocked key keeps it there.
- **A touch the server can see.** A derived key's signature says nothing
  about a touch or a PIN.
- **Revocation on the security key.** An old index can be derived forever;
  servers revoke the key.
- **A backup.** The credential can't be copied. A second security key's
  keys go into `authorized_keys` next to the first's.
- **Post-quantum transport** between the machine and the security key.

## steps

Each step ends with `nix flake check` green. For every safety property:
break it, watch the test fail, restore.

1. **sk keys without a touch.** The flags, `touch` and `forwarded` in the
   configuration, `accept`. `vm-signing`: a local signature without a touch
   (the touch count stays), sshd accepting it with `no-touch-required` and
   refusing it without, a forwarded request touched for, refused, allowed;
   a resident key with `touch = "local"`.
2. **The derivation's signature.** Random client data hash, the signature
   checked with the credential's public key, which `age.toml` remembers too.
   The virtual key gets a switch that changes the encrypted answer after
   signing, as a relay would; `vm-age` refuses it.
3. **`skagent:ssh` and `ssh-ed25519`.** The credential, the derivation, the
   three policies, `ssh.toml`, `skagent ssh new|list|unlock`, `skagent load`,
   ends of an unlock. A VM test with sshd: touches counted per policy, an
   unlock ended by lock, sleep, forget, its lifetime and an unplug, and not by
   an unplug for `unlocked-detached`.
4. **Batches for SSH,** derived `touch` keys and sk keys with
   `touch = "batch"`.
5. **Forwarded requests,** with the three settings and the touch by plain
   assertion.
6. **`ssh-mldsa44-ed25519`.** The wire, ML-DSA, the composite signature.
   If OpenSSH's private key format holds the seeds, a test writes one for a
   derived seed and lets `ssh-keygen -y` compute its public key, the way
   age's tests use stock age; tests only, the product exports nothing.
7. **Per-host keys.** The TPM's HMAC key, `s` and `m`, a VM test with swtpm:
   two machines with one virtual key get different keys, a cleared TPM a new
   one.
8. **home-manager and docs.** The module's options, README, `design.md`,
   `AGENTS.md`.

## open questions

- The labels, `unlocked-detached` in particular, until the first key on real
  hardware fixes them.
- What `ssh-add -d` and `-D` do to a derived key besides dropping its seed.
- Destination constraints for derived keys: `ssh-add -h` can't reach a key
  that wasn't added with `ssh-add`; the configuration could carry them.
- A standing notification for an unlocked key.
- Counting a batch's uses (`--files`).
- How the agent reaches the TPM, and PCR 7 as an option.
- `ssh-key` and `ssh-mldsa44-ed25519`.
