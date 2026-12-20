# derived SSH keys: plan

Built: steps 1 to 10; what is open is under open questions. SSH keys derived from a security key's hmac-secret, the way age
identities are ([`age.md`](age.md)): `ssh-ed25519`, and OpenSSH's
post-quantum `ssh-mldsa44-ed25519`. Depending on the key, the agent holds one
for a single signature, for a batch, or while it is unlocked; a key can also
be derived with one machine's TPM. Before any of that, skagent honours
`sk-ssh-ed25519` keys made with `no-touch-required`. Written down before any
code, and revised after a review against `design.md`, the code, OpenSSH 10.6p1
and libfido2 1.17.0.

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
  security key gives every machine another key. Host A may do things without
  a touch that host B has to touch for, with one security key and one
  credential.
- **Servers that don't take sk keys,** with a plain `ssh-ed25519`.

## decisions

Agreed in the design discussion and its review.

- **Nothing goes without a touch unless the user saw what they agree to**
  (consent): batches, unlocking, native sk keys without a touch, age's
  batches included.
- **A failed session bind never makes a connection local.** Connections are
  local, forwarded or unverified, and stay what they became.
- **`no-touch-required` on sk keys is honoured for logins the agent
  recognized as such, from local connections, on `verify-required` keys,**
  once granted. Forwarded requests
  ask for the touch unless the key's configuration offers otherwise. Signed
  data (SSHSIG: git commits and tags) asks for the touch by default: nothing
  that verifies it looks at the flag.
- **One credential for every derived SSH key,** relying party `skagent:ssh`,
  not the age credential. Keys differ by salt, and each has a random
  derivation id.
- **A credential and a key are two things to the agent.** Routing, the PIN
  and the device belong to the credential; seeds, grants, lifetimes and
  removal to the key.
- **The agent makes these keys and never takes or gives one.** No security
  key does ML-DSA or ML-KEM, so keys derived in the agent are the one
  exception to "non-sk keys are refused" in [`design.md`](design.md).
  `ssh-add` of a key file stays refused, and a derived key is never written
  to a file or exported.
- **A key's policy is part of the key.** The salt names it: another policy
  is another public key, which the servers don't know.
- **A touch for every signature stays the native sk key's job.** Only there
  does the server see the touch. Derived keys that take a touch exist for
  post-quantum keys and for servers without sk keys.
- **Per-host keys chain the TPM into the salt and mix it into the key.** The
  key is derived from the machine, not bound to it.
- **A per-host key is bound to the machine's Secure Boot state (PCR 7) by
  default** (`--host`, the mode `host`). One that any boot of the machine
  derives is an explicit choice, named so that nobody makes one by mistake
  (`--host-any-boot`, the mode `host-any-boot`), and says what it
  gives up every time it is made ([per-host keys](#per-host-keys), PCR 7).
- **Accepted:** a recording of the USB traffic broken later by a quantum
  computer, and a relay on the USB path, for keys that aren't per host.
- **age keeps one kind of identity** ([`age.md`](age.md), decisions), which
  holds once a batch's consent is always shown.
- **The TPM comes last.**

## which kind for what

| | private key | who enforces the touch | the agent's memory read at the wrong moment gives |
| --- | --- | --- | --- |
| `sk-ssh-ed25519` | on the security key | the security key; sshd checks the flag | the PIN |
| `sk-ssh-ed25519`, `no-touch-required` | on the security key | the agent, until a grant | the PIN |
| derived, `touch` | in the agent, for one signature | the agent | the key |
| derived, `unlocked` | in the agent, while unlocked | the agent, until the unlock | the key |

So: a touch for every signature, an sk key. Unlocked while the security key
is plugged in, without post-quantum: an sk key with `no-touch-required`, whose
key never leaves the hardware. Post-quantum, unlocked past an unplug, per
host, or a server without sk keys: a derived key. A derived key can be
replaced and the old one revoked on the servers; an age seed can't, which is
why there are no unlocked age identities.

## consent

Every way of signing or decrypting without a touch the user would otherwise
give is a **grant**: keeping a seed for a batch, unlocking a key, a native sk
key signing without a touch, and each of these extended to forwarded
requests or to signed data where the configuration offers that.

- **A grant needs a confirmation the user saw,** naming what it grants, for
  whom, and until when: the popup's state for it, after the popup said
  `SHOWN`, answered with the PIN or the touch; or pinentry or askpass,
  answered with the PIN, or with a cached PIN, a confirmation dialog
  (pinentry's `CONFIRM`, askpass's `confirm` prompt) and then the touch. A
  notification doesn't count: it may never show (`--no-touch-notification`,
  no notification service, do not disturb).
- **Declined is not unavailable.** A confirmation declined or timed out, or a
  popup that never says `SHOWN`, ends the request; it isn't tried again
  without the grant. Only where the agent has no way to confirm by design
  (no prompt program, PINs not cached) is nothing granted and the request an
  ordinary one, with its touch.
- **The prompt programs are trusted to show it.** pinentry's `CONFIRM` and
  askpass with `SSH_ASKPASS_PROMPT=confirm` ask a program the user
  configured; the hint says what to show, nothing proves that it was shown.
  A helper that ignores the hint still gets the text, and its answer is taken
  as OpenSSH takes it (`ask_permission`): yes is an exit status of 0 with an
  empty answer or `yes`, so one answered like a PIN prompt says no. Tested
  with such a helper (`tests/prompt.rs`, `vm-batch`).
- **What confirms:**
  - a batch's grant: the touch of its first request for the key, always,
    whatever was typed;
  - an unlock: the derivation's touch;
  - a native sk key without a touch: a PIN typed into a prompt that named
    the grant; with a cached PIN, the request's own signature, asked with
    `up=true` on a prompt that names the grant.

  A grant is installed only once the request's result verified.
- **A confirming touch** stands in for a touch where a held seed answers: a
  plain assertion with `up=true` over a random challenge, its signature
  checked with the credential's public key. Forwarded requests and signed
  data that their settings don't let through use it.
- **Only what is recognized qualifies.** A grant for logins covers what the
  agent parsed as an SSH user authentication request; SSHSIG data follows
  `touch-signatures`; anything else always takes a touch, whatever was
  granted.
- **A grant belongs to one key,** and to one batch where it is a batch's,
  recorded apart from membership: membership says who may ask, the grant that
  the user agreed for this key.
- **The salt, the flags and the configuration only offer.** The salt sets the
  most a derived key may ever do; a native key's flags and the configuration
  say what a prompt offers within that; the user's confirmation grants it.
  Programs running as the user can write the configuration, the stubs and
  `keys.toml`: they change what the next prompt says, not what was granted.
- **It ends** with what ends PINs (lock, sleep, losing logind, `skagent
  forget`, `ssh-add -D` and `-x`), with its own key's lifetime, with its
  batch, and with the key's removal.
- **age's batches fell short of this:** with a cached PIN and no popup,
  only the touch notification said that the touch keeps the seed, and with
  `--no-touch-notification` nothing did. Now the configured prompt asks
  first (`Signer::confirm_grant`; [`age.md`](age.md), step 7).

## local, forwarded, unverified

What a connection on the ssh-agent socket is, from its `session-bind`
messages (`destination.rs`):

| connection | when | gets |
| --- | --- | --- |
| local | no bind attempted, or every attempt succeeded and bound for authentication | the key's local rules |
| forwarded | a hop bound for forwarding | a touch by default; `forwarded` in the configuration |
| unverified | any attempt failed | a touch, or refused; never a batch, a grant or `"allow"` |

- **OpenSSH forwards the agent when its bind fails** (`clientloop.c`: a
  failed `ssh_agent_bind_hostkey` is a debug message, and the channel opens).
  A bind fails for every host key skagent can't decode, a certificate
  among them. So a failure can't fall back to local.
- **Unverified, then forwarded, then local.** A connection is the strongest
  of what any of its binds made it, in whatever order they came: a failed
  bind dominates successful ones before and after it, for the connection's
  lifetime, and a bind for authentication after a forwarding one changes
  nothing. The agent already marks every attempt, failed ones too.
  `"refuse"` holds wherever it applies.
- **Limit:** a client that never attempts a bind (OpenSSH before 8.9, other
  implementations) looks local. The age socket's rule, everything on the
  ssh-agent socket counts as forwarded, can't apply: local ssh uses that
  socket. A socket of its own for forwarding is open.

## sk keys without a touch

**Before this,** `SignJob::work` (`signer.rs`) always asked with `up=true`,
and `accept` refused a statement without the user-present flag.
`SK_USER_PRESENCE_REQUIRED` was never consulted, so a key made with
`ssh-keygen -O no-touch-required` blinked anyway. Now `work` asks with
`up=false` where a grant covers the request, and `check_statement_flags`
wants the flags of what was asked.

In FIDO, presence is asked for per assertion; a credential doesn't carry it.
YubiKeys answer a plain `getAssertion` with `up=false` and a PIN token, with
the verified flag set and the present flag clear; the pairing challenge
already asks with `up=false`. The virtual key lets `up=false` through for
plain assertions and refuses it only with hmac-secret.

- **`verify-required` keys only,** without an exception, at least at first:
  dropping the PIN has to end silent use, as it ends everything else.
- **Offered by the key's flags or the configuration,** under the key's
  fingerprint (`[keys."SHA256:…"]`). A key added from a stub with `ssh-add`
  carries its flags. A resident key found by `skagent load` always requires
  presence, as with OpenSSH's `ssh-keygen -K`, since the security key doesn't
  know.
  - `touch-logins = "always" | "batch" | "local"`: when a login may go without
    a touch: never; for members of a batch; for local connections. Default
    `"always"`, or `"local"` for a key whose flags don't require presence.
  - `touch-signatures = "always" | "batch" | "local"`: the same for signatures
    of data (SSHSIG: git, `ssh-keygen -Y sign`). Default `"always"`. The
    values say where the touch is waived, not where it is asked for.
  - `forwarded = "touch" | "refuse" | "allow"`: forwarded requests ask for the
    touch, are refused, or follow the local rules. Default `"touch"`.
    `"allow"` makes a forwarded request a local one's equal and never more:
    it doesn't loosen `touch-logins` or `touch-signatures`.
- **Granted** with a confirmation (consent): a PIN typed into a prompt that
  says "then logins without a touch until …"; with a cached PIN, the first
  signature asks with `up=true` on a prompt that says it, and the grant is
  installed once that signature verified. From then on the key signs what
  the grant names with `up=false`.
- `accept` requires the present flag where the request asked for it, and the
  verified flag where it sent a PIN (`check_statement_flags`).
- **Only a grant that can be kept is offered.** It lives on the cached PIN:
  where none is cached (a lifetime of zero, lock and sleep not watched), the
  prompt doesn't offer it, and the request is an ordinary one with a touch.
  Decided once, before the prompt, and kept to when the key is asked.
- **Who checks the flag afterwards:** sshd refuses a login signature without
  it unless `authorized_keys` says `no-touch-required`; other servers may not
  check. `ssh-keygen -Y verify` doesn't check it at all, and
  `allowed_signers` has no such option (`sshsig.c` knows `cert-authority`,
  `namespaces`, `valid-after` and `valid-before`): a git signature made
  without a touch verifies like one made with it. Hence `touch-signatures`'s
  default.
- **What shows:** with a grant and a cached PIN, nothing; every signature is
  logged as now. The popup doesn't open for it. A grant has a standing
  notification, like an unlock's: what it signed, and a Stop button that
  ends the grant and keeps the PIN. The popup's screens are design v7.2's
  ([`pinentry.md`](pinentry.md)): the PIN or the touch with a card that
  says what it grants, and the result with a card that says until when.

## the credential

One per security key:

- relying party `skagent:ssh`: no web origin, and not `ssh:`, so OpenSSH's
  tools leave it alone;
- discoverable, credProtect 3, hmac-secret;
- Ed25519. Its key signs the assertions that are checked (below) and the
  confirming touches;
- a random 16-byte user id, so creating one never replaces one.

`skagent ssh new` creates it when the security key has none, saying so in the
prompt (one more touch); nothing else creates one, and there is never a
second. No command deletes it (`ykman fido credentials delete` does).
Deleting it, resetting the FIDO application or blocking the PIN loses every
derived key; nothing is lost but access, and the servers get new keys. Its
public key is remembered from its creation.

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
id   = 16 random bytes, drawn when the key is made
salt = SHA-256("skagent/ssh/v1/<policy>/" ‖ hex(id))                     ssh-ed25519
salt = SHA-256("skagent/ssh/v1/<policy>/mldsa44-ed25519/" ‖ hex(id))     ssh-mldsa44-ed25519
out  = hmac-secret(salt)                              PIN and a touch, always
seed = HKDF-SHA-256(ikm = out, salt = "", info = "skagent/ssh/v1/<algorithm>")   32 or 64 bytes
```

- **`ssh-ed25519`:** `info = "skagent/ssh/v1/ed25519"`, the seed is the
  Ed25519 private key (RFC 8032).
- **`ssh-mldsa44-ed25519`:** reviewed
  ([`briefs/mldsa-derivation.md`](briefs/mldsa-derivation.md)): the
  algorithm in the authenticator's salt as well as in HKDF's `info`, so
  the two types never share `out`, also for an id a recovery supplies;
  HKDF expands to 64 bytes, ML-DSA-44's key generation seed and an Ed25519
  seed, which is OpenSSH's private key as it is (OpenSSH draws the two
  independently, `crypto_sign_mldsa44_ed25519_keygen`). The recovery
  descriptor names the algorithm for this type:
  `skagent:v1:<mode>:<policy>:mldsa44-ed25519:<id>`. The public key is 1344
  bytes, ML-DSA-44's 1312 and Ed25519's 32 (`string "ssh-mldsa44-ed25519"`
  and a `string` of 1344 bytes, as `ssh-keygen` writes it).
- **Policies** (below): `touch`, `unlocked`, `unlocked-detached`.
- **A random id, not a counter.** Making a key draws a new id, so it is never
  a key made before, whatever state was lost: a counter would make a key
  replaced after a compromise again on a machine that doesn't know the
  counter. Making and recovering are separate commands. The id is public, in
  `ssh.toml`, in the configuration where the key is named, and in the
  recovery descriptor. Losing every copy loses the key; a new one is made
  and enrolled.
- **The recovery descriptor** is the comment of the public key
  `skagent ssh new` prints, versioned:
  `skagent:v1:<mode>:<policy>:<id>`, the mode `portable`, `host` (bound to
  PCR 7, the default for a per-host key) or `host-any-boot` (a per-host key
  in any boot state), the id in 32 lowercase hex digits; the algorithm is the key line's. A comment of the user's follows it
  after a space and never replaces it. Recovering from a key line derives
  the key and compares it with the line's public key; a mismatch recovers
  nothing.
- **Every key's own `info`:** the Ed25519 half of a post-quantum key isn't
  the plain Ed25519 key, so servers can't link the two.
- **Two salts, one touch:** hmac-secret answers two salts in one request, so
  two keys can be made or recovered with one touch. A signature asks only for
  its own key's salt.
- As for age: never `up=false` with hmac-secret, and no answer is used
  without both flags. The answer and the seed are `SecretBuffer`s.
- **The labels are fixed with the first key made on a real security key,**
  and never change after that. Until then they may.

## a credential and a key

Today one credential is one key, and `CredentialKey` names both: the PIN
cache (`pin_cache.rs`), a batch's seeds (`batch.rs`), the tickets
`Signer::forget` revokes. With derived keys, one credential has many keys,
with their own policies, lifetimes and grants. So two scopes:

| the credential's | the key's |
| --- | --- |
| routing, bindings, pairing | held seeds |
| the PIN cache entry, the retry guard | grants: unlock, batch, without a touch |
| the device's lock, one operation at a time | lifetime and idle time of the above |
| | removal, and revoking its own tickets |

For native sk keys the two coincide. `--pin-policy` rules match keys: the PIN
cache entry takes the strictest lifetime and idle time of the rules that
match any key the agent offers on the credential, so a permissive sibling
can't stretch it. It is kept as a deadline that only ever moves earlier: a
stricter sibling added shortens a cached entry at once, or ends it if its
time is up already; a sibling removed never lengthens it. Built as
`PinCache::limit`: set as the agent starts and whenever a key joins or
leaves a credential, and applied to every PIN stored, so a request that
started before a stricter key joined stores its PIN under that key's rule
too. `KeyId` names a derived key by a digest of its whole descriptor. A seed or a grant takes the rule of its own key, and ends
with every event that clears PINs; a stricter sibling shortens the PIN, not
the unlock. Whether anything is kept at all follows the credential's PIN,
for an unlock as for a batch: where the strictest rule of its keys keeps no
PIN, no key on it is unlocked and no batch keeps anything for it, and no
prompt offers either. That holds when it changes, too: a key that keeps no
PIN joining the credential (made, recovered, added by a load) ends the
unlocks of its keys and takes what batches keep for them at once, in the
same step that sets the credential's new limit (`State::limit_credential`,
which every change of a limit goes through), and an unlocked key checks the
rule again before it signs.

## policies

Programs running as the user can write the configuration and the state
files. If a key's policy were a setting, malware could turn a `touch` key
into an unlocked one, and the next prompt would be all that stood between it
and silent signatures with a key the servers trust for taking a touch each
time. In the salt, another policy is another key, which the servers don't
know. The salt holds the most a key may do; what is offered within that, and
granted, follows consent.

- **`touch`:** every signature derives (PIN, touch), signs and wipes the
  seed. In a batch, members sign without a touch after the batch's grant.
  The default policy.
- **`unlocked`:** the first local use derives with the PIN and a touch, on a
  prompt that says it unlocks the key, for which requests and until when;
  `skagent ssh unlock` does the same ahead of time. Then local logins sign
  without a touch, signed data and forwarded requests where offered and
  granted, other data never, until the unlock ends: its key's lifetime and idle time, what
  clears PINs, removal, and unplugging its security key.
- **A setting the policy can't follow is refused:** `touch-logins = "always"`
  or `"batch"` and `touch-signatures = "batch"` for a key that unlocks,
  `"local"` for one of the policy `touch`. Where the configuration names the
  key by its line, it says the policy and the file is refused; otherwise the
  agent logs it when it starts, and the policy is all the key gets.
- **`unlocked-detached`:** the same, but unplugging the security key doesn't
  end it. The PIN is dropped as now; the seed stays. For a machine that goes
  on working when its user walks away with the security key. Never a
  default.
- **A standing notification** for every unlocked key, like a running batch's:
  the key, what it signed, a Stop button. A detached key above all: nothing
  plugged in reminds of it.
- **Nothing is kept while PINs can't be cached** (no logind): every use takes
  a touch, and says so.
- **A held seed** is kept like a batch's: in `memfd_secret` memory where the
  kernel has it (`strongest_backend`), read where it lies under the signer's
  state lock, never copied out, ended through `Signer::evict` under the same
  lock as the PINs.

## per-host keys

```
s    = HMAC_TPM("skagent/ssh/v1/<mode>/salt/<policy>/[<type>/]" ‖ hex(id))   32 bytes, to the security key
m    = HMAC_TPM("skagent/ssh/v1/<mode>/mix/<policy>/[<type>/]" ‖ hex(id))    32 bytes, never crosses USB
out  = hmac-secret(s)
seed = HKDF-SHA-256(ikm = out, salt = m, info = "skagent/ssh/v1/<type>")
```

The type is in both labels where a portable key's salt has it: for any type
but `ssh-ed25519`. `<mode>` is the descriptor's: `host`, under the TPM's
key bound to the Secure Boot state
(`skagent:v1:host:<policy>[:<type>]:<id>`, made by `skagent ssh new
--host`), or `host-any-boot`, under its key for any boot
(`skagent:v1:host-any-boot:…`, `--host-any-boot`). Each mode has
its labels and its TPM key: neither alone would let one key stand for the
other.

- **Chained (`s`):** the security key's answer differs on every machine. Were
  a common answer combined with the TPM's afterwards, every machine the key
  is used on would see that answer, and host A's key would rest on A's TPM
  alone.
- **Mixed (`m`):** what crosses USB is not enough. A recording, a relay or a
  later quantum computer gets `out`, not the key.
- **Derived from the machine, not bound to it.** The TPM computes `s` and `m`
  only on this machine, but they are values. Whatever asks the TPM for them
  once (a program of the user, if the user may ask it; any other user who
  may open the TPM, the whole `tss` group on NixOS, since the labels name
  no user; root; anyone who reads the agent's memory) can keep them, and
  then one derivation of `s` by the security key, with the PIN and a
  touch, gives the key anywhere. What the
  TPM gives is an identity derived from hardware, not a key that can't leave
  it. A service that alone may ask, with PCR 7, narrows who can ask and in
  which boot, not what they keep.
- **Policies combine:** host A puts its `unlocked` per-host key into
  `authorized_keys` with the rights it needs; host B its `touch` one.

The TPM:

- **The HMAC key** is a keyed-hash primary key under the storage hierarchy
  (`TPM2_CreatePrimary` with a fixed template). The TPM computes the same key
  from its seed and the template every time, so nothing is stored. Clearing
  the TPM (a firmware reset, some updates of firmware TPMs) changes it, and
  with it every per-host key: the new ones are enrolled. Never for age
  identities, which would lose files. The template
  (`skagent_tpm::hmac_template`, pinned byte for byte in its tests):
  `KEYEDHASH`, SHA-256 names, fixedTPM, fixedParent, sensitiveDataOrigin,
  noDA and sign, HMAC with SHA-256, and unique
  `SHA-256("skagent/ssh/v1/host/key")`, so that it is skagent's key and no
  other program's of the same template. For `host-any-boot` with
  userWithAuth and no policy; for `host` with the policy below and without
  userWithAuth. The owner hierarchy without a password; one that has one is
  refused.
- **Who may ask it:** the TPM names the machine; the security key
  authorizes. The agent asks the TPM itself, through the kernel's resource
  manager (`/dev/tpmrm0`), which the user has to be allowed to open (on
  NixOS `security.tpm2.enable` and the `tss` group). It opens the TPM for a
  request and closes it after, and asks it before anything is asked of the
  user or the security key: no TPM, no access to it, refuses with nothing
  asked. A service that alone may ask (like [`tpm.md`](tpm.md)'s
  `skagent-tpmd`) narrows who can ask, not what they keep: not built.
- **PCR 7, by default.** A key of the mode `host` takes a TPM key that
  carries a policy on PCR 7 of the SHA-256 bank (`TPM2_PolicyPCR`), the
  value it had when the key was made: the TPM computes `s` and `m` only
  while the machine is in that Secure Boot state, its keys (PK, KEK) and
  databases (`db`, `dbx`, and where shim boots, its SBAT level and MOK
  lists) included, and the authorities that verified what booted. Booted
  with Secure Boot off, with other keys enrolled, or into something those
  authorities didn't sign, the machine derives no such key. It tells apart
  who signed the boot, not which system booted ([`tpm.md`](tpm.md), what
  PCR 7 tells apart): a stick signed through the same chain as the
  installed system (that vendor's live image, or an older release of it
  that isn't revoked) boots in the same state and gets the same `s` and
  `m`; a system signed with the user's own keys (lanzaboote, `sbctl`) tells
  every vendor's stick apart. It doesn't help against what runs in the
  trusted boot as the user (the same `s` and `m`).
  - **The value is kept:** the PCR's value when the key was made (or
    recovered) is in `ssh.toml` with the key (`boot-state`, not secret; it
    ties the keys made in one boot state together there, as the
    credential's id ties the keys of one security key). The TPM key is
    made from it, not from what the PCR holds now: the agent reads the PCR
    first and refuses another value, and the TPM refuses its policy too, if
    the PCR changed after it was read, and the value is kept with the PCR
    it is of (`boot-pcr`). A load adds no per-host key the configuration
    names: on every other machine it is another key. `skagent ssh recover`
    brings this machine's back, derived in the state the machine is in and
    checked against the configured line or the one given; from a
    descriptor alone, with no line known, it takes the key the machine
    derives now.
  - **What changes it,** and ends every `host` key like a cleared TPM, for
    good, since nothing brings an older database back: an update of the
    Secure Boot databases (a new `dbx`; Microsoft's 2023 certificates,
    which replace the 2011 ones expiring in 2026, in `KEK` and `db` of
    every machine that kept Microsoft's keys, through fwupd, a firmware
    update or Windows), shim's SBAT level, a firmware update that resets
    Secure Boot's variables or ships new defaults, enrolling other keys
    (`sbctl`, lanzaboote), and where shim boots the system a kernel signed
    by another key than before (a distribution rotating its key). These
    change it only until the machine boots as before: Secure Boot turned
    off, and a device whose option ROM the firmware verifies at boot (a
    dock's network card, an eGPU) plugged in or not, which adds its
    authority: docked and undocked are two states, and the key works in the
    one it was made in. Kernel and initrd updates signed by the same key
    don't change it (lanzaboote signs every UKI with the user's key). After
    a change for good, new keys are made and handed out.
    Before anything is asked the agent says "this machine's Secure Boot
    state changed since the key was made", with no PIN and no touch spent,
    and the popup `boot-state-changed` ([`tpm.md`](tpm.md), boot state, has
    the same trade).
  - **Secure Boot is required:** without it PCR 7 holds the same value
    whatever boots, and the binding means nothing. A key of the mode `host`
    isn't made or recovered without Secure Boot (UEFI's `SecureBoot`
    variable, read by `skagent_tpm::secure_boot`), before the TPM is
    opened: `skagent ssh new` gets `no-secure-boot` and names the explicit
    choice below. VM tests have no Secure Boot: `skagent serve
    --tpm-boot-pcr-for-tests 16` (hidden, logged as a warning) binds to the
    resettable debug PCR 16 instead and asks for no Secure Boot; the test
    extends it to stand for another boot, as `tpm.md` plans.
  - **The template:** the policy digest goes into the HMAC key's template,
    so another PCR 7 value is also another key, and `userWithAuth` is off:
    the key works through a policy session alone, restarted before each
    HMAC. The tests pin the template with a policy, compute the policy as
    the TPM does (a trial session agrees), and show the key refused with
    an empty password.
  - **The explicit choice:** a per-host key that any boot of the machine
    derives: the mode `host-any-boot` in the descriptor (another key), the
    flag `--host-any-boot` (not a modifier of `--host`, which it
    conflicts with), and a warning on every creation, before anything is
    asked: whoever boots the machine otherwise, from a stick, with Secure
    Boot off or other keys enrolled, and has the security key and its PIN,
    derives the key too. `skagent new` offers it only as an item of its own
    after the default, "Only this one, however it boots", with that as its
    hint ("weaker: …"), and when it is chosen warns and asks: "Make it
    anyway" or "Go back" (design v7.3, `wizard::ANY_BOOT_CHOSEN`). Without
    Secure Boot it says so before the question and offers that item, not
    the default. The popup
    marks both kinds as this machine's; Details says "in any boot" for this
    one (`any_boot` in a key's kind).
- **A discrete TPM's bus** can be sniffed like USB: the HMAC goes through a
  session salted with a P-256 primary key, with parameter encryption both
  ways. A recording of it broken later, once P-256 falls, gives `m` as one
  of USB gives `out`: a per-host key then takes recordings of both, and the
  TPM's bus needs a probe on the board, not a hub or a cable. The salt key
  isn't checked against an endorsement: that keeps a listener on the bus
  out, not a device that answers in the TPM's place. A firmware TPM has no
  external bus.
- **`tss-esapi`** 7.7 (tpm2-tss underneath), in `skagent-tpm`, which needs
  no `unsafe` of its own; shared with `tpm.md`'s plan if that is built.
- **`TSS2_LOG`** makes tpm2-tss log what it sends and gets, decrypted: the
  TPM is asked nothing while it is set (`skagent_tpm::ensure_debug_off`),
  and per-host keys are refused, like libfido2's `FIDO_DEBUG`. Without it,
  tpm2-tss still writes its warnings and errors to stderr, the agent's
  journal, outside skagent's log filter (`WARNING:esys:…` for a policy the
  TPM refused, say): nothing secret at that level, and not to be silenced
  with `TSS2_LOG`, which would refuse every per-host key. tss-esapi's own
  notes on opening and closing the TPM go through skagent's log at `info`,
  which the default filter leaves out (`info,tss_esapi=warn`).
- **A key that gives another key than the one known** on a derivation says
  that the TPM was cleared or the key is another machine's: one touch is
  spent before that shows.
- **Not `tpm.md`'s keys:** there the key lives in the TPM and a security key
  may unlock it; here the security key's credential is the key and the TPM
  names the machine.

## USB

The PIN's hash, the salt and the answer cross USB encrypted with a key that
the agent and the security key agree on for the request (ECDH on P-256, PIN
protocol 1 or 2): a typed PIN goes as the first 16 bytes of its SHA-256,
exchanged for a token. libfido2 agrees one key per `fido_dev_get_assert`
and uses it for the PIN and the salt (`src/assert.c`). A post-quantum key
derived this way has post-quantum SSH signatures, not end-to-end
post-quantum protection ([`briefs/mldsa-derivation.md`](briefs/mldsa-derivation.md)).

- **Recorded traffic** is safe until P-256 falls. Accepted: a security key
  with a post-quantum PIN protocol is what would change it. Per-host keys
  depend on it less: `m` never crosses USB. On a discrete TPM it crosses
  the TPM's bus in a session salted with P-256 as well, so a recording of
  both buses has the key once P-256 falls; a firmware TPM has no bus.
- **A fake security key** gets no PIN and so no salt: the salt only goes
  where the PIN goes, a cached PIN only to the plug-in it was verified on, a
  typed one only to a key that proved its pairing. Not on a key's first use,
  with `--no-pairing`, or on a fresh machine before the pairing is found;
  all accepted.
- **A relay** between the machine and the real key (a hub, a cable) passes
  the pairing challenge on, so pairing doesn't stop it. Accepted for keys
  that aren't per host.

### checking a derivation against what is trusted

An integrity check of the security key's answer against what the agent
already trusts, not a way to notice relays in general.

- **What it checks.** The encrypted answer is part of the authenticator
  data, which the credential signs. A relay that passes bytes on reads
  nothing. One that reads has agreed a key with each end, and the answer
  comes encrypted for it: passed on as it is, the agent decrypts garbage and
  derives a public key that doesn't match; encrypted again for the agent,
  the signature doesn't verify. So the agent sends a random client data
  hash, checks the signature with the credential's public key, and compares
  the derived public key with the one it knows.
- **What it needs:** both public keys from before, from making the key on a
  machine that trusted the security key then, remembered or named in the
  configuration. On first use there is nothing to check against; one listed
  through a relay may be the relay's. Age identities known from before the
  public keys were remembered get theirs from the next `skagent load`; until
  then their recipient is checked alone. The standalone plugin has the
  recipient from the identity line and nothing else.
- **What it doesn't say:** anything about the PIN. A typed PIN is first
  checked through credential management, under a key agreed separately,
  where nothing is signed: a relay can read the PIN there and let the
  derivation pass untouched.
- **Before anything is noted.** The signature and the public key are checked
  before the PIN is cached, a binding made, a recipient or public key
  written (`DeriveJob::accept`, `age::check_answer`). A known one that
  doesn't match fails the request and stays as it was.

## batches

- `skagent batch -- command` covers SSH requests too. A member is a local
  connection on the ssh-agent socket whose peer descends from the batch's
  tool (`ancestry.rs`; the peer is pinned by its pidfd already). Forwarded
  and unverified connections are never members.
- **One grant per key per batch,** recorded apart from membership: the first
  request of a member for a key is an ordinary one on a prompt that names the
  batch (consent), and only its touch lets the batch keep that key's seed, or
  let a native sk key with `touch-logins = "batch"` sign with `up=false`.
  Opening a batch takes no interaction, so membership alone grants nothing.
- **Counting:** `--files N` stays age's; `--signatures N` counts signatures.
  Each kind is counted apart, the first of each key included. A batch
  without numbers serves both; one with numbers only what it has a number
  for, so `--files` alone leaves signatures ordinary requests, as before
  batches served them. Past its number a member's request of that kind is
  refused; once every number is reached the batch is over.
- **Which keys:** a derived key of the policy `touch` (its logins unless
  `touch-logins = "always"`, its signed data where `touch-signatures` says
  `"batch"` or `"local"`), and a `verify-required` sk key with
  `touch-logins = "batch"` or `touch-signatures = "batch"`. Keys that unlock
  keep to their unlock. A key a batch can't serve is an ordinary request of its members,
  neither counted nor refused.
- **What is kept:** a derived key's seed, like an unlock's (only by the
  agent that keeps `ssh.toml`), which signs under the signer's state lock;
  for an sk key, a grant to sign with `up=false`, counted before the
  security key is asked. A signature made with a grant is thrown away if
  meanwhile the batch ended, its time is up or its tool is gone, also when
  the batch did all it was started for. Members that ask while the first
  request for a key is at the security key wait for it.
- **Kept where a PIN would be:** only while PINs can be cached and the
  key's credential keeps its PIN under its policy in effect: with
  `--pin-lifetime 0` nobody is a batch's member, and no prompt offers one,
  for signatures and decryptions alike.
- **Removing a key** lets go of what batches keep for it, of its unlock and
  of its requests before the removal is written down; if writing fails,
  the key stays, holding nothing.
- **In the popup** since design v7.2 ([`pinentry.md`](pinentry.md)): the
  first login is what is asked, the batch the card on its PIN and touch,
  the last screen says the batch runs, and the further logins show
  nothing. Who asked has `skagent batch --` in front of the command.
- **The end of a batch** is as for age. Removing a key lets go of what every
  batch keeps for it; the batches go on.

## forwarded requests

`forwarded = "touch" | "refuse" | "allow"` under the key's fingerprint,
default `"touch"`, for sk keys (above) and derived keys. Unverified
connections take `"allow"` for `"touch"`. `"allow"` makes a forwarded request
a local one's equal and never more: signed data keeps `touch-signatures`, and
other data its touch.

- **A `touch` key** always derives with a touch.
- **An unlocked key that is held:** a confirming touch, then the held seed
  signs. With `"allow"`, offered in the unlock's prompt and granted with it,
  no touch.
- **An unlocked key that isn't held:** a derivation with a touch, which
  doesn't unlock it. A forwarded request never unlocks a key and never opens
  a batch.
- **An `unlocked-detached` key away from its security key** waits for it to
  be plugged in, like any request, unless `"allow"` was granted.
- **The prompt warns:** the hosts the request comes through, named as now,
  and for an unlocked key that it is held in memory and a remote host is
  using it. A PIN typed into a prompt that says it counts as seen; with a
  cached PIN the configured prompt asks to confirm, and a no ends the
  request before the key is asked. The popup's words are for
  [`pinentry.md`](pinentry.md).
- **The same confirming touch** answers signed data that `touch-signatures`
  doesn't let through, from this machine, without the warning.

## the agent

- **A third kind of identity** next to `SkIdentity` and the age identities:
  credential, id, policy, algorithm, per host or not, public key, comment.
- **State:** `$XDG_STATE_HOME/skagent/ssh.toml` (private, atomic): per key the
  credential's id and public key, the derivation id, the policy, algorithm,
  per host or not, the public key, whether it was removed, and for a key
  bound to the Secure Boot state the PCR's value it was made in. Nothing
  secret.
- **Listed** by `REQUEST_IDENTITIES` with the others; held keys first where
  their unlock would sign a login for the connection (from this machine, or
  through a forwarded agent their unlock covers), keys whose security key is
  plugged in next. ssh reads a listing up to 256 KiB, and over it takes no
  key at all, which 181 `ssh-mldsa44-ed25519` keys reach: the agent leaves
  the last ones out and logs it (`frames::fitting`), and makes, recovers or
  adds no derived key beyond 224 KiB of them (`MAX_LISTED_BYTES`, the rest
  for sk keys), reckoning a key yet to be made at the largest one takes. A
  file of more, from before, is read whole.
- **Signing** through `Signer::run` with a job of its own: routing, bindings,
  pairing, PIN cache, retry guard, tickets, cancellation, `SHOWN` before the
  touch. The rules hold because the code is shared, as for decryptions.
- **Commands:** `skagent ssh new [--policy touch|unlocked|unlocked-detached]
  [--type ed25519|mldsa44-ed25519] [--host | --host-any-boot]
  [--create-credential] [--comment …]` makes a key and prints its public key. It derives from the credential
  the security key holds; only with `--create-credential` does it create one
  on a security key that holds none, which changes the security key, takes
  one of its few slots for discoverable credentials and decides where every
  later key comes from. Without it, such a security key makes nothing, after
  the PIN and before a touch, skagent's pairing included (it goes on a key
  only where something of ours will), and the command line says which
  security key it was (a reply of its own, `NoCredential`). The request that allows
  creating has a form of its own, which agents from before refuse; they
  created the credential unasked, as they did. `skagent new` asks the same
  questions one at a time and creates the credential without asking only
  for the first SSH key this machine knows; elsewhere it names the
  security key and asks. The answer holds for that security key alone: the
  refusal hands out a permit for the plug-in it named (`permits.rs`, ten
  minutes, used once), the wizard's request brings it back, and another
  security key chosen meanwhile is refused before its PIN is asked. `skagent ssh recover` takes an id (or a public key
  line with one) and checks the key against the fingerprint where one is
  known; `skagent ssh list`; `skagent ssh unlock`. `skagent list` shows them
  under their security key.
- **A fresh machine:** `skagent load` finds `skagent:ssh` with the PIN and no
  touch, but which keys exist isn't on the security key. The configuration
  names them by their public key line (id, policy, algorithm and public
  key), under the fingerprint they should have, and optionally the
  security key that holds them. A load adds those `ssh.toml` doesn't hold
  (and never one the user removed), unverified, and the first derivation
  is checked against the line: a credential that derives another key lets
  go of it. Per-host keys are new on a new machine anyway.
- **Removal** (`ssh-add -d`, `-D`): the key leaves the list, its seed and
  grants are wiped and its tickets revoked. `ssh.toml` keeps its id and
  public key as recovery data, so `skagent ssh recover` brings it back.
- **Destinations** for derived keys come from the configuration, since
  `ssh-add -h` can't reach a key that wasn't added with `ssh-add`. They come
  with unlocked keys, before unattended signing is recommended. They are
  written as `ssh-add -h` takes them, and their host keys come from the
  `known_hosts` files when the agent starts, as `ssh-add -h` reads them
  when it adds a key. A destination whose host has no key there stays, and
  allows nothing.
- **`ssh-mldsa44-ed25519` on the wire:** `ssh-key` 0.6.7 only took unknown
  algorithms as `name@domain` (`algorithm/name.rs`), so ssh-agent-lib could
  neither list such a key nor decode a sign request for it. `ssh-key` 0.7.0
  knows the type (its `mldsa` feature: the key, the composite signature,
  OpenSSH's fixtures in its tests), and ssh-agent-lib's `main` moved to it
  after its last release; skagent pins that revision until there is one.
  With the feature on, a session bind to a host key of the type is verified
  like any other, where it failed before: both halves of the signature
  have to hold, and a key constrained to such a host signs its logins
  (`tests/destination.rs`).
- **The signature** is OpenSSH's composite,
  `draft-miller-sshm-mldsa44-ed25519-composite-sigs-00` on
  `draft-ietf-lamps-pq-composite-sigs-18` (`ssh-mldsa-eddsa.c`), made by
  `ssh-key` 0.7's implementation (RustCrypto's `ml-dsa`), hedged like
  OpenSSH's, whose tests use OpenSSH's fixtures; the review verified its
  signatures with stock OpenSSH. Not `libcrux-ml-dsa` (OpenSSH's own
  ML-DSA): it would mean writing the composite construction ourselves.

## threat model

| link | holds because | breaks when |
| --- | --- | --- |
| root secret | on the security key, per credential, not exportable | the key's hardware is attacked |
| getting `out` | the security key, the PIN (credProtect 3), a touch | the PIN is stolen and one touch hijacked: the key for good, until the servers revoke it |
| a `touch` key's touch | the agent derives for each signature and keeps nothing | the agent is compromised (root, the kernel); the server can't tell |
| a grant | a confirmation the user saw, per key; ended like cached PINs | the user confirms a prompt they didn't read; malware running as the user signs silently while it lasts |
| the policy | in the salt: another policy is another key | nothing known |
| local, forwarded | session binds; failures are sticky and never local | a client forwards without ever binding |
| signed data | a touch by default for every kind | a grant for it; verifiers don't check the flag |
| USB, recorded | the key agreed per request (P-256) | P-256 falls (accepted) |
| USB, a relay | an answer is checked against trusted public keys | it reads `out` and the PIN (accepted, except per-host keys) |
| per-host keys | `s` and `m` computed only by that machine's TPM, for `host` only in its Secure Boot state; `m` never on USB | whoever asked that TPM once kept `s` and `m`, and gets one derivation of `s` with the PIN and a touch |
| forwarded | a touch and a warning by default | the configuration offers otherwise and the user grants it |

### what it doesn't give

- **A key on the hardware.** Every derivation puts the private key into the
  agent's memory; an unlocked key keeps it there.
- **A touch the server can see.** A derived key's signature says nothing
  about a touch or a PIN.
- **A machine-bound key.** A per-host key is derived from the machine's TPM;
  its inputs can be copied by whoever could ask that TPM.
- **Revocation on the security key.** A key can be derived as long as its id
  is known; servers revoke it.
- **A backup.** The credential can't be copied. A second security key's
  keys go into `authorized_keys` next to the first's.
- **Post-quantum transport** between the machine and the security key.

## steps

Each step ends with `nix flake check` green, and updates the docs and the
home-manager module for what it adds. For every safety property: break it,
watch the test fail, restore.

1. ~~**Consent and connections.**~~ Done. age's batches keep a seed only
   after a confirmation the user saw ([`age.md`](age.md), step 7): declined,
   timed out or never `SHOWN` ends the request; an askpass helper that
   ignores the hint says yes with an empty answer only. Connections local,
   forwarded or unverified, by precedence (`SessionBindings::reach`), tested
   with a failed bind before and after a successful one and with forwarding
   followed by a bind for authentication; a request through a hop that
   failed to bind is named as coming from an unverified host. Nothing
   decides by `reach` yet: step 2 is its first user.
2. ~~**sk keys without a touch.**~~ Done for pinentry and askpass
   (`touchless.rs`, the grant on the cached PIN, `touch-logins`,
   `touch-signatures` and `forwarded` in the configuration and the
   home-manager module). With the popup since design v7.2 (`pinentry.md`, step
   3 there): the grant on the PIN's or the touch's card, its notification;
   `touch-logins = "batch"` comes with step 6. The Rust tests cover the rules
   (`decide` for every kind and connection, `"allow"` never loosening
   `touch-signatures`, unverified connections) and grants on the PIN cache.
   `vm-signing`: a login without a touch after the PIN prompt named it, the
   next ones asking nothing, signed data and a login through a forwarded agent
   touched for, a cached PIN confirmed first and a no ending the request, the
   grant gone with the PIN, `forwarded = "refuse"`. The virtual key sets the
   present flag without a touch (`research/test-key.md`), so sshd refusing a
   signature without it is for a real key to show.
3. ~~**Checking a derivation,**~~ Done for age ([`age.md`](age.md), step
   8): the credential's public key remembered, a random client data hash,
   the signature and the recipient checked before anything is noted, a known
   one never replaced, and the virtual key's `--tamper-file` changing the
   encrypted answer after signing, as a relay would. Derived SSH keys take
   the same check with them in step 5.
4. ~~**A credential and a key.**~~ Done as far as it goes without derived
   keys. `KeyId` names a key apart from its credential (`CredentialKey`):
   tickets and a batch's seeds go by key, so removing one key revokes its
   requests only; the PIN, bindings, routing and the device's lock stay the
   credential's. Every key today is its credential's own, so nothing behaves
   differently; step 5 adds the derivation's id to `KeyId`. The PIN's
   deadline only ever moves earlier (`CachePolicy::stricter`,
   `PinCache::tighten`): a stricter policy shortens a cached PIN at once, or
   ends it with what was granted on it, and nothing lengthens it. What calls
   it comes with step 5: a key added to a credential that holds others
   tightens the PIN they share, and a key removed leaves it as it is; the
   PIN and the binding go with the credential's last key. Touchless grants
   stay on the PIN: they are a native key's, whose key is its credential.
5. **`skagent:ssh` and `ssh-ed25519`,** in three parts:
   - ~~**5a.**~~ Done. The credential (`skagent_fido::SshCredential`, the
     age credential's code made generic over its relying party), the
     derivation and the recovery descriptor (`derived.rs`, the salt and the
     HKDF step pinned in `tests/derived.rs` by values computed apart),
     `ssh.toml`, `skagent ssh new` (`ssh-new@skagent` on the socket for
     skagent's own programs, the popup's `create-ssh-key`), and signing with
     the `touch` policy (`signer/ssh.rs`): a derivation per signature,
     checked against the credential's public key and the key's own before it
     signs. Derived keys sign SSH logins and SSHSIG data only, like a FIDO
     key that isn't `ssh:`, and are listed after the sk keys.
     `forwarded = "refuse"` applies to them. `vm-ssh-derived`: a new key for
     the PIN and two touches, the second for one; logins and `ssh-keygen -Y
     verify`; no touch, no signature; the keys remembered across a restart;
     a changed answer refused, its PIN not cached; a forwarded login touched
     for and refused by the configuration; the popup's states.
   - **After a review of 5a,** before 5b: a connection whose bind failed
     names no verified host and hides constrained keys, and every prompt
     says where a request comes from; SSHSIG only as OpenSSH verifies it;
     a grant only where it can be kept; a PIN's idle time ends it for good;
     the shared PIN under the strictest policy (`PinCache::limit`); one
     public key per credential, in memory, in `ssh.toml` and when a key is
     made; `ssh.toml` as recovery data (a file that can't be read is kept
     and nothing is made; a key is written down before it is known);
     creating like loading (`signer/create.rs`: the PIN asked again in the
     popup, a rejected PIN dropping the key's cached PINs, a listing that
     can be cancelled, pairing); skagent's relying parties never SSH keys of
     the agent; a load checks age credentials before it caches anything; a
     batch keeps a seed only after it opened a file. After a second
     review: one agent at a time changes `ssh.toml` (an `flock` on
     `ssh.toml.lock` held while the agent lives; another one signs with
     the keys and changes nothing), and only over what it read; an agent
     with no place for the file makes no key; a load checks a listing
     whole (a credential twice with two keys, room for the new ones) and
     creating an age identity checks the room first; a comment has no
     whitespace at either end, and the line sent back is read back before
     anything is committed; a confirmation in pinentry names its Cancel
     button. From 5c: removal
     (`ssh-add -d`, `-D`; a removed key stays in `ssh.toml`, marked) and
     `skagent ssh recover` for a key that file holds. `vm-ssh-derived` has
     each, with sshd.
   - ~~**5b.**~~ Done, in four parts:
     - `crate::unlocked`, a state machine over explicit time: an unlock is
       one key's, holds its seed in `memfd_secret` memory where the kernel
       has it and signs where it lies, covers what its grant names, lasts
       the key's own lifetime from the unlock and its idle time from the
       last use, and ends for good with a reason (stopped, time, idle,
       unplugged unless detached, PINs evicted, removed). The signer keeps
       the unlocks next to the PINs, so `Signer::evict` ends them under the
       same lock. Revocation doesn't wait for `ssh.toml`: `ssh-add -D` ends
       every unlock before it tries to write the removal, and removing one
       key ends its unlock first.
     - Unlocking: `skagent ssh new --policy`; a key's first use from this
       machine offers the unlock in its prompt (decided before the prompt
       and kept to), confirmed with the PIN typed there or, with the PIN
       cached, a confirmation; `skagent ssh unlock` the same ahead of time.
       Decided with the review: only the agent that holds `ssh.toml.lock`
       holds seeds (`DerivedKeys::owns_file`); in the popup since design
       v7.2, the PIN's and the touch's card say what they unlock
       (`Job::popup_grant`), the last screen until when; forwarded requests
       never unlock and never sign with a held seed, `forwarded = "allow"`
       counting as `"touch"` until step 7. Signing with a held seed happens
       under the signer's state lock, so a signature and a revocation never
       interleave.
     - The watcher of each unlock: its time and idle time end it at that
       moment, a standing notification counts what it signed and has a Stop
       button (`signer::indicator`, now shared with batches), the end is
       logged with its reason. Held keys are listed first.
     - `vm-ssh-derived`: the unlock offered and confirmed, a no ending the
       request, `skagent ssh unlock`, signed data and forwarded logins
       touched for, a second agent and the popup unlocking nothing, the
       notification and Stop, and every end: the agent's lock, the
       session's lock, suspend, forget, an unplug (not of a detached key,
       which signs on without its security key), removal, `-D`, forget
       during the unlock's touch, the lifetime and the idle time.
     The popup's screens for an unlock came with design v7.2
     ([`pinentry.md`](pinentry.md)); forwarded requests of unlocked keys
     with step 7.
   - ~~**5c.**~~ Done, in four parts:
     - `skagent list` shows derived keys under their security key, with the
       descriptor, the cached PIN and the unlock, and removed keys apart;
       `skagent ssh list` prints the lines (`--removed`: the removed ones).
     - `skagent ssh recover` for a key this machine never knew: derived
       again from its security key like a new one (the one credential, never
       created here), and with a line, it has to be the line's key. The popup
       has `recover-ssh-key`.
     - A fresh machine: `derived` and `security-key` in a key's
       configuration, added by `skagent load` unverified and checked by
       their first use (never a per-host key, which is another key on every
       other machine: `skagent ssh recover` with its line); the load caches
       the credential's PIN, also for keys already known. A recovery by descriptor alone is checked against the
       configured line.
     - `destinations` in a derived key's configuration, as `ssh-add -h`
       takes them, with the host keys of the `known_hosts` files read at the
       agent's start (`KnownHosts::keys_for`). Derived keys follow OpenSSH's
       rules for constrained keys like sk keys: listed, signed with and
       removed only where they allow, logins only. A constraint whose
       destination has no usable key now allows nothing beyond its first
       hop either, for `ssh-add -h`'s constraints too.
     - Tested in `vm-ssh-derived`: the listings, a key recovered on a fresh
       machine by its line and by its descriptor in the popup, a line
       whose key isn't its descriptor's refused, the configured keys of one
       security key added and checked, a stranger's let go of, and a login
       kept to its destination.
6. ~~**Batches for SSH.**~~ Done, in four parts: the state machine (signatures
   counted apart from files, what is kept for a key, the wire's number of
   signatures, which an agent that knows only files refuses); sk keys with
   `touch-logins = "batch"`; derived `touch` keys; `vm-ssh-batch`. The popup's
   screens for a batch of signatures came with design v7.2.
7. ~~**Forwarded requests.**~~ Done: the confirming touch
   (`Device::confirm_ssh`, a plain assertion of `skagent:ssh` over a random
   challenge, checked with the credential's public key), which a held seed
   answers with for what its unlock doesn't cover; the warning before it,
   confirmed with a cached PIN, a no ending the request; `forwarded =
   "allow"` for keys that unlock, offered and granted with the unlock. sk
   keys had the three settings since step 2; `vm-signing` covers
   `"allow"` now. In the popup since design v7.2: the warning on the
   PIN and the touch (`Job::popup_warning`), the touch screen being the
   confirmation, Esc ending the request.
8. ~~**`ssh-mldsa44-ed25519`.**~~ Done, as reviewed
   ([`briefs/mldsa-derivation.md`](briefs/mldsa-derivation.md)): `skagent
   ssh new --type mldsa44-ed25519`, the type in the salt, HKDF's `info` and
   the descriptor (`skagent:v1:<mode>:<policy>:mldsa44-ed25519:<id>`; an
   `ssh-ed25519` key's names none, as before), the 64-byte seed held by
   unlocks and batches like the 32-byte one, hedged signatures. The wire and
   the composite signature are `ssh-key` 0.7's, whose tests use OpenSSH's
   vectors; the review's test vectors and fingerprints are pinned in
   `tests/derived.rs`. A request for an `ssh-ed25519` key is the one older
   agents know, another type's adds it, which they refuse; a recovery takes
   4096 bytes, for the type's longer line. `ed25519-dalek` wipes its keys
   now (its `zeroize` feature, off in the agent's own build before), and the
   crate doesn't build without it or `ml-dsa`'s. Sessions bound to an
   `ssh-mldsa44-ed25519` host key are verified, both halves of the
   signature. `vm-ssh-post-quantum`, against an sshd with only such a host
   key: listing, logins (forwarded ones too, named by the host keys each
   bind verified), `ssh-keygen -Y verify` of two signatures that differ, a
   key with a destination signing there, an unlocked key, recovery from
   `ssh.toml` and, on a fresh machine, from the descriptor alone, whose key
   without the type is another one. `ssh-keygen -y` can't check a
   derivation: it reads the public key stored in the file.
9. ~~**Per-host keys.**~~ Done: `skagent-tpm` (the HMAC key, the salted
   session, tested against swtpm in the nix builds: one TPM's answers every
   time, another's and a cleared one's others, the template pinned),
   `MachineKey` and `Descriptor::inputs`, `skagent ssh new --host`. The test
   key keeps its credentials in a file (`--state-file`), so that one key goes
   into two machines. `vm-ssh-per-host`: two machines with swtpm, logins, an
   unlocked post-quantum per-host key, the same keys after a restart,
   `TSS2_LOG` and a closed `/dev/tpmrm0` refusing with nothing asked, the
   second machine deriving the same portable key and another per-host one,
   a cleared TPM refusing the old key and making new ones.
10. ~~**PCR 7 for per-host keys, by default.**~~ Done: the policy in the
    HMAC key's template, its value kept in `ssh.toml`, Secure Boot required
    (`--tpm-boot-pcr-for-tests` for VM tests, on PCR 16), the mode
    `host-any-boot` with `--host-any-boot` and its warning,
    `skagent new`'s items, `boot-state-changed` before any PIN or touch.
    `vm-ssh-per-host`: a key made, PCR 16 extended, the key refused with
    nothing asked and saying why, in the log and the popup; a key of any
    boot and a portable one going on; the key back once PCR 16 is reset; no
    `--host` key without Secure Boot outside the override.

## open questions

- A socket of its own for forwarding (`ForwardAgent` pointing at it, all of
  it forwarded), for clients that never bind.
- A service that alone asks the TPM.
- Telling a cleared TPM before the touch: a value of the TPM's kept with
  each per-host key would say it, as the boot state kept with `host` keys
  says a changed Secure Boot state.
- The popup's words for `boot-state-changed` and the mark of a key of any
  boot, and its `any-key` for logins: the designer's brief is
  [`briefs/popup-after-v7.2.md`](briefs/popup-after-v7.2.md) (the one
  before, [`briefs/popup.md`](briefs/popup.md), is answered by design
  v7.2).
- Checked on a real security key, which the VM tests can't do: that sshd
  refuses a login signature without the touch flag unless
  `authorized_keys` says `no-touch-required` (read in its source so far),
  and everything else of steps 1 to 10 once: PCR 7 against a real event
  log, a `dbx` update, a dock.
- Whether PCR 7 stays the default for per-host keys, with what changes it
  in 2026 (Microsoft's certificates, docks): the alternative is to make
  `host-any-boot` the default, not to change either mode. Decided before
  the first per-host key on real hardware.
- Reviewed: the per-host labels, both TPM templates and the policy are
  sound and stay as they are
  ([`briefs/per-host-derivation.md`](briefs/per-host-derivation.md)).
