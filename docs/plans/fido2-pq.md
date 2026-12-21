# Milestone 14: post-quantum SSH, recovery and hardware assurance

**Implementation tracker, not release notes.** Starting point: `6eaff89`.
The original goals below are checked off only where supported by evidence.

## Implementation evidence (2026-12-21)

- **Pairing**: [decision and limits](../research/fido-pq.md#pin-attempts).
  Fresh silent proof per known PIN attempt, not per CTAP exchange. Rust
  binding tests and `vm-popup` cover conflicts, duplicate and transient
  proofs, cache hits, expiry, retry, cancellation, replug and restart with
  `--no-pairing`. `vm-ssh-derived` exercises refusal on the same attachment
  across derived signatures, confirmation, load, creation, recovery and age
  decryption. As a negative control, `6eaff89` failed the cached-PIN refusal
  scenario even without the proof-count assertion: it reached `touch` and
  timed out instead of stopping at `failed`. Real-device latency remains
  unmeasured.
- **Hardware PQ**: [profile matrix and recheck triggers](../research/fido-pq.md).
  No hardware PQ operation is enabled. No new physical run. Revisit with
  documented FIDO operations, stock verifier support and a test device.
- **Software PQ**: both client and host composites. `tests/destination.rs`,
  `tests/derived.rs`, `tests/unlocked_agent.rs`, `vm-ssh-post-quantum`
  (10.6p1), `vm-ssh-mldsa87` (upstream `2998435b`), `vm-wizard` and
  `vm-ssh-per-host`. The [87 derivation brief](../briefs/mldsa87-derivation.md)
  and nine independent vectors are available. **Independent review is still
  required before real enrollment**; do not infer it from interoperability.
- **Operation**: [README](../../README.md), [user guide](../../USAGE.md),
  [devices and recovery reference](../reference.md),
  `tests/inventory_tools.rs`. `vm-fido-check` runs the [conformance tool](../research/conformance.md)
  including manual scenarios and an injected discrepancy. Physical comparisons
  and additional firmware profiles remain open. No lockout test on hardware.
- **Virtual-only faults**: `vm-popup` distinguishes temporary and persistent
  PIN blocks. `vm-fido-check` refuses a low retry count before any prompt;
  its public report still says `lockout: not-run`.
- **Automation**: `vm-ssh-batch-mldsa87` repeats the batch scenarios with
  upstream OpenSSH. `vm-ssh-mldsa87` also checks Git-signed commits, a
  detached unlock and a configured key's transition from unchecked to
  verified. `home-manager-options` checks a full public line. Popup card
  tests and the light/dark `key-87` and `key-87-details` variants cover
  the badge and algorithm name.
- **Independent recovery**: `vm-ssh-mldsa87` and `vm-age-any-of` rehearse
  recovery from empty state with two independent virtual devices, only one
  connected at a time. A copy of one device's state is used for the duplicate
  pairing refusal only, not as evidence of a working backup.
- **Remaining validation**: real hardware, latency, non-YubiKey profiles,
  physical recovery and independent review. The automated checks don't
  constitute a cryptographic or hardware review.

A user should be able to choose a key for a particular service, tell what
stays on the security key, try the new login without falling back to an old
one, and recover after losing a machine. Someone with an older security key
shouldn't have to replace it just to use post-quantum SSH signatures.

**FIDO2 only, permanently.** No PIV, PC/SC, OpenPGP, PKCS#11, provisioning
for other applets or delegation to another signing agent. The existing
optional TPM contribution to a FIDO2 derivation stays. A device's model or
what a different applet on it can do is not evidence of a FIDO capability.

## Order of work

| Priority | Deliverable | Depends on |
| --- | --- | --- |
| High | 1. Accurate security claims and a decision on pairing freshness | Current code and pinned libfido2 |
| High | 2. First-class hardware PQ investigation and implementation where supported | Start immediately; gate shipping on actual FIDO and verifier support |
| High | 3. Prove ML-DSA-87/P-384 host-key support | Independent of making user keys |
| High | 4. Ship derived `ssh-mldsa87-p384` user keys | Reviewed derivation and a pinned interoperable OpenSSH build |
| High | 5. PQ-first wizard, migration guide and README rewrite | Can ship for ML-DSA-44 now; add 87 only when tested |
| High | 6. Differential checks against real authenticators | Start with existing hardware; share discovery with 7 |
| Medium | 7. Read-only device capability reporting | Same observations as 6, without the test operations |
| Medium | 8. Export and rehearse recovery | Show existing backup commands in 5 immediately |

Do not hold up the software keys for an unreleased hardware interface.
Conversely, shipping another derived algorithm does **not** finish the
hardware PQ work. Record any external blocker, the evidence and what change
would let us resume.

## 1. What a touch proves, and where the PIN goes

Use the following distinctions in the README, wizard, status and popup.

| Key today | What the authenticator does | What the host holds | What sshd can require |
| --- | --- | --- | --- |
| Native `sk-ssh-ed25519@openssh.com` | Signs the FIDO assertion for this request | Handle, optionally cached PIN, not the signing key | Signed presence (normally required) and verification (`verify-required`) flags |
| Derived `ssh-ed25519` or `ssh-mldsa44-ed25519` | Authorizes a derivation with verification and presence | Complete signing seed for one use, an approved batch or an unlock | The SSH signature, not a touch or PIN |
| Either per-host mode | Same, with additional TPM inputs | Complete signing seed as above | A distinct public identity, not proof of TPM use or boot state |

A PQ signature, a non-exportable signing key, a server-checked presence flag
and PQ protection of the USB exchange are four different properties. An
unlock or batch changes what a touch authorizes, not the SSH wire format.
SSHSIG verification (including Git) is not sshd's presence policy.

### Pairing at the starting revision (before the change)

- **Not a new challenge before each PIN use.** For a bound credential,
  `Bindings::needs_proof` and `resolve` reuse the known plug-in while its
  device node identity matches. After a replug or restart a paired binding
  needs proof: a fresh random challenge signed silently by `skagent:pairing`
  and checked against the remembered public key. `Router::prove` may do it
  during hotplug or listing. Definite results are cached per plug-in and
  pairing key; unknown results are retried. Forgetting PINs is not unpairing.
- The PIN cache separately checks the credential, plug-in, retry counter
  and deadlines. A successful pairing on a new plug-in does **not** move a
  cached PIN there. A serial is a hint, not cryptographic proof.
- `for_load` and `for_creating` select a device without a target credential
  (also for fresh recovery). A typed PIN can be used for enumeration before
  `Signer::pair` finds or creates a pairing. Don't extend a bound signing
  guarantee to arbitrary discovery, first use, a fresh machine, missing
  bindings or the standalone age plugin. `--no-pairing` disables new pairing;
  it doesn't discard existing bindings.
- **The PIN isn't sent in clear over USB.** For PIN verification, libfido2
  1.17's [pin.c](https://github.com/Yubico/libfido2/blob/1.17.0/src/pin.c)
  encrypts the first 16 bytes of SHA-256 of the PIN under the CTAP PIN/UV
  protocol's P-256-based agreement. This protects against passive observation
  today. The pairing assertion doesn't authenticate that key agreement.
  A fresh challenge alone doesn't solve active relaying or give PQ transport.
  Checking the signed derivation and expected public key protects integrity,
  not confidentiality of an earlier PIN exchange. See [USB](../ssh-derived.md#usb).

- [x] Trace typed and cached PIN use through signing, confirmation, load,
  enrollment, recovery, age and standalone use. Pin the above behavior in
  `tests/bindings.rs` and VM tests, including proof counts, restart, replug,
  cache expiry, unknown/duplicate devices and cancellation. Correct overly
  broad promises in the README and module docs first.
- [ ] Decide separately whether to require a **fresh proof on the same open
  device before a PIN-bearing operation** when a pairing is known. Compare
  with the present plug-in cache, measure latency, define the unit (request
  vs libfido2 operation), and specify how discovery distinguishes a new key
  from a known key it cannot verify. No implicit new trust on proof failure.
  Preserve device locks, retry guards and cancellation. Do not claim channel
  binding. Evaluate standardized authenticated transport or on-device user
  verification separately, including what the pinned library exposes.

## 2. Hardware PQ over FIDO2 — high priority

- [ ] Maintain a dated capability matrix in `docs/research/` with firmware,
  advertised CTAP versions, COSE algorithms, extension and libfido2 support,
  actual operations tested, and OpenSSH/age versions. Start with the
  [PQC beta](https://www.yubico.com/pqc-beta-program/) and other FIDO2 makes.
  Distinguish announcement, device report, successful operation and verified
  interoperability. Don't recommend beta devices for production.
- [x] **SSH:** check whether a non-exportable PQ credential can sign the
  exact data a stock SSH verifier requires. A FIDO assertion signs structured
  authenticator data and a client-data hash, not the ordinary SSH composite
  message. An ML-DSA passkey or PQ attestation alone is not enough. Track
  [OpenSSH's native SK formats](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f)
  and corresponding support in libfido2, `ssh-key` and `ssh-agent-lib`.
  Track native P-384 SK separately: it is classical, not `ssh-mldsa87-p384`.
- [x] **age:** can X25519 or ML-KEM-768 run on the authenticator? Not with
  skagent's current FIDO2 interface. `hmac-secret` returns bytes, not a
  non-exportable X25519 key agreement operation. The PIN protocol's ECDH is
  not an age credential. Today [`ExpandedKey::expand`](../../crates/skagent-age/src/xwing.rs)
  expands the same X-Wing seed into both components on the host. Moving just
  the calculation after exposing that seed would not protect the private key.
  Require documented device operations and stock `age1pq1…` interoperability
  before proposing a new identity kind. Never reinterpret an existing seed,
  salt, identity version, recipient hash or stanza. Test old files and the
  standalone plugin; a new recipient needs explicit migration and backups.
- [ ] For each feasible operation, specify the custody and consent model
  before implementation. Integrate through `skagent-fido` and the existing
  job, routing, verification and revocation path. Require a real device and
  independent stock verifier, negative tests and an accurate popup before
  advertising hardware signing or decapsulation. Never silently substitute
  a software-derived key, remove a required touch or add a custom SSH format.
  If blocked, publish the missing interface and a recheck trigger (firmware,
  CTAP, library or verifier release). Keep the implementation item open.

## 3. ML-DSA-87/P-384 **host** keys

- [x] Make support explicit in Cargo features rather than relying on feature
  unification. `ssh-key` 0.7.0 already implements both composites. With the
  current lockfile, `mldsa44-ed25519` enables `mldsa` and `ssh-agent-lib`'s
  `crypto` enables `p384`. A temporary adaptation of the destination test
  verified a synthetic 87 binding and constrained login. It wasn't a stock
  OpenSSH interoperability test and isn't committed coverage.
- [x] Parameterize `crates/skagent/tests/destination.rs` for both algorithms:
  valid binds, wrong session/key, each component required, malformed and
  trailing data, mixed hops, sticky failure, `known_hosts`, naming and
  destination constraints. Keep the existing ML-DSA-44 coverage.
- [x] Pin a build with [upstream support](https://github.com/openssh/openssh-portable/blob/master/ssh-mldsa-ecdsa.c)
  for the VM, checking `ssh`, `sshd`, `ssh-add` and `ssh-keygen` together.
  Keep a 10.6 compatibility run. Use an 87-only **server host key** with a
  different client key first. Verify direct and forwarded binds and refusals.
  Publish tested versions, not a predicted OpenSSH release number.

## 4. Derived ML-DSA-87/P-384 **user** keys

Experimental: `skagent ssh new --type mldsa87-p384`. This is a regular OpenSSH
composite key derived through the existing `skagent:ssh` credential, not a
new FIDO signing algorithm. Both halves sign in software. No new resident
slot per derived key and no change to earlier keys.

- [ ] **Before the first real enrollment**, write and independently review
  a derivation brief alongside the [44](../briefs/mldsa-derivation.md) and
  [per-host](../briefs/per-host-derivation.md) briefs. Specify new, distinct
  type labels, canonical descriptor, deterministic ML-DSA seed and valid
  P-384 private-key generation using reviewed library methods, error handling,
  hedged signing and wiping. This isn't the 44 keypair's 64-byte `from_seed`.
  Pin independent vectors for all modes and policies; keep every previous
  vector, TPM template, label and descriptor byte-for-byte unchanged.
- [x] Extend `KeyType` and `DerivedSeed` in `skagent-core`, the descriptor,
  TPM inputs, creation/recovery/control codecs and store in `skagent`.
  Reuse `ssh-key`'s composite implementation. Check the credential assertion,
  presence and verification flags, and expected public key before signing or
  caching. Preserve locked buffers, zeroization checks and RNG failure paths.
  No arbitrary private-key import or export. Old software must reject unknown
  types without modifying recovery data; document downgrade behavior.
- [ ] Audit size assumptions. The 87 public blob is **2,717 bytes**, not
  1,371. With the proposed spelling, longest mode/policy and 256-byte user
  comment the full line is **3,987 bytes** before newline. Prove the 4,096-byte
  recovery/unlock and Git limits with fixtures, not guesses. Update
  `MAX_IDENTITY_BYTES` and preflight accounting, test mixed listings at the
  224 KiB derived and 256 KiB agent boundaries, and keep the 256-record
  recovery limit including removals. Check status, files and control frames.
- [x] Cover CLI, wizard and printed command, configuration and Home Manager,
  `skagent load`, Git selection, `status --json`, popup kind and Details.
  Replace 44-only PQ checks with a property of the type. Exercise destinations,
  batches, unlocks, detached mode, forwarding and portable recovery. The
  explicit forwarding policy tests exercise the shared implementation;
  both TPM modes for 87 use stand-in TPM vectors, not physical hardware.
- [x] Exercise `ssh-add -l/-L`, actual login, `ssh-keygen -Y sign/verify`,
  forwarded login, wrong key, missing touch, removal, restart and fresh
  recovery in `vm-ssh-post-quantum` and the related VM suites. Vary user and
  host algorithms independently. Prove mixed inventories still let older
  clients use supported keys. Don't recommend the type until this passes.

## 5. Selecting, migrating and explaining keys

- [x] Rewrite `README.md` around what people can do, not a comparison with
  another agent. Lead with FIDO2 SSH and age, a screenshot, a short Linux
  quick start and a decision table. Show native resident keys without stubs,
  bounded PIN caching, pairing, multiple devices, verified destinations and
  forwarding, Git, scoped batches, native PQ age recipients and recovery.
  Link the detailed [reference](../reference.md), [design](../design.md),
  [SSH](../ssh-derived.md) and [age](../age.md) guides instead of burying the
  choices under configuration. Keep working links, build instructions,
  security limits, authorship and license information.
- [x] Give **one security key, different machine identities** a front-page
  example: laptop vs desktop, independent server permissions and revocation.
  Portable stays the default. Contrast `--host-secure-boot` (exact PCR 7,
  not an OS identity) with `--host-any-boot`; show `ssh check-host`, TPM
  loss, update risk and an independent tested recovery path before creation.
- [x] In `skagent new`, recommend `ssh-mldsa44-ed25519` first for supported
  clients and services (OpenSSH 10.6+); offer 87 with its tested requirements
  and size cost once shipped. Label plain Ed25519 **compatibility**, not
  “every server accepts it”. Explain when native `ed25519-sk` is preferable
  and how to load it; the wizard makes derived SSH keys. Don't infer remote
  support from the token or local `ssh -Q key`. No automatic fallback.
- [x] Keep the noninteractive `ssh new` default stable for existing scripts
  in this milestone; print explicit `--type` in wizard recipes and examples.
  Any CLI default change gets a separate compatibility notice. Keep choices
  vertical, PINs in the agent, plain key output on stdout, advice on stderr.
  Replace the unconditional GitHub trial with a service-appropriate test.
  Update CLI help, package descriptions, examples and `vm-wizard`.
- [x] Replace blanket “no security key does ML-DSA/ML-KEM” statements in
  `design.md`, `ssh-derived.md`, `age.md` and `research/hmac-secret.md` with
  statements scoped to the interface and versions tested. Date historical
  findings. Separate PQ user authentication from the host key, SSH key
  exchange and FIDO transport. Use the same language in the popup and CLI.

### Migration checklist to publish and test

1. Inventory the keys and login methods the account **accepts**, not just
   what the agent offers. A weaker independently accepted route still works.
   Agent listing order and local destination constraints are not server policy.
2. Keep a working session and an independent recovery route. Create the new
   key, save its **complete** public line off-host, and enroll only that line.
   Don't install all of `ssh-add -L` or use bare `ssh-copy-id`: it can upload
   every offered identity. Select a single `.pub` with `ssh-copy-id -i` where
   appropriate. Don't rely on a service retaining the recovery comment.
3. Test a fresh, non-multiplexed login with the intended public file,
   `IdentitiesOnly=yes`, public-key authentication only and the exact
   `PubkeyAcceptedAlgorithms`. Confirm the accepted fingerprint, not just a
   successful shell. Verify Git signing and service-specific paths separately.
4. Test a second credential of equivalent required strength and restrictions,
   independent of the first token and, for per-host keys, the first TPM.
   Don't add a portable exception where only authorized machines may log in.
5. Retire superseded authorizations **on the service** only after both tests.
   Confirm the old path is retired and the new one still works. `ssh-add -d`
   and `skagent forget` aren't remote revocation. Test this sequence in a VM.

## 6. Real vs virtual FIDO2 conformance

- [x] Extend the [hardware checks](../research/hmac-secret.md#hardware-check)
  and `nix run .#age-check` approach. One scenario definition, two runs:
  `skagent-testkey` via uhid in a VM, and a guided, explicitly opted-in run
  on a designated test authenticator. Compare normalized observations, not
  raw traffic or identical random outputs. Run the same libfido2/agent paths
  as production. Document differences in [test-key.md](../research/test-key.md).
- [ ] Require explicit device selection and confirmation for physical tests,
  isolated instance/state, no competing agent, safe retry headroom and fresh
  device checks after replug. No unattended real hardware in CI or builds.
  Never reset a device, change a PIN, deliberately exhaust retries, replace
  an existing credential or touch unrelated data. Use a unique test RP and
  user ID where possible; use dedicated empty hardware for actual agent
  enrollment. Track only what this run created, clean up only confirmed test
  credentials and report interrupted cleanup. No secrets, handles, personal
  inventories, stable device identifiers or raw CTAP dumps in reports.

| Compare | Required evidence |
| --- | --- |
| UP and UV | Verify signed flags as well as requested touches. Check sshd's presence and `verify-required` decisions, including the known soft-fido2 `up=false` discrepancy for plain assertions. |
| Protection and discovery | Resident EdDSA, `credProtect` levels, credential management, visibility with and without verification, correct device selection. |
| `hmac-secret` | Advertised vs usable, stable results for the same input, different inputs, required flags and verification before caching. Never request touchless derivation in the agent. |
| Cancellation and timeouts | Missed touch, client hangup, explicit forget and lock; record outcome and timing range, no late result, successful next request. |
| Replug and recognition | Same device, absent key, replacement and multiple keys; pairing proof vs serial, selection and fresh PIN. Simulate ambiguous cases in VMs. |
| PIN retry state | Read counts before and after, no automatic retry. Exercise wrong-PIN, temporary block, persistent block and recovery transitions on the virtual key; report untested real transitions as such. |
| Firmware | Record reported version or unknown, CTAP versions, algorithms, extensions, PIN protocols and relevant options. Cover pre-5.7, recent, non-YubiKey and PQ-capable devices as available. |

- [x] Compare structured pass/fail/unsupported/not-run outcomes, normalized
  errors, counts and flags. Explain expected differences per profile. CI must
  catch an injected mismatch; a skipped physical test is never a pass. Extend
  `vm-testkey`, `vm-signing`, `vm-loading`, `vm-popup` and `vm-plugging` where
  they already own scenarios. Keep soft-fido2 outside all shipped crates.

## 7. What can this device do?

- [x] `skagent devices [--json]`: local CLI only, read-only, no PIN,
  touch, enrollment or enumeration of credentials. Reuse 6's bounded public
  observations under device locks. Report missing, unknown, busy and unsupported
  separately. Show prerequisites for native keys, derived SSH, age and pairing.
  Distinguish device-reported support from tested profiles and host software
  support. A model name or capability bit never grants permission.
- [ ] Use the per-instance control socket, not an SSH extension. Check peer,
  executable, bounded frames, timeouts, redaction and stable JSON fixtures.
  Cover absent fields, older firmware, multiple devices, hotplug and an
  uncooperative device. Keep `status` cheap; don't probe on every listing.

## 8. Recovery as a normal operation

- [ ] Show `skagent ssh list`, `skagent ssh list --removed`, `skagent ssh
  recover`, `skagent age identity` and the [recovery checklist](../reference.md#recovery-checklist)
  at creation and in the quick start. Preserve `ssh.toml`, `age.toml` and
  configuration separately. A restored listing isn't a successful derivation.
- [x] `skagent ssh export FILE`: versioned, public-only recovery inventory
  from one local snapshot. Include complete lines, fingerprints, modes and
  active/removed status, not PINs, handles, seeds, grants or live process data.
  Mark it as recovery metadata, **not** an `authorized_keys` bundle. Treat
  labels and machine associations as private. Preserve trustworthy copies
  off-host; never overwrite an existing backup silently. No bulk reactivation.
- [x] Test recovery on an empty instance and after removal, corrupted or
  unreadable state, wrong token, changed PCR, cleared TPM and missing public
  reference. Check the original fingerprint and a real signature. Restore
  destination policy before use. Verify a backup age recipient separately
  on a real file; metadata cannot replace lost hardware or re-encrypt files.

## Release checks

Each step gets its own scoped commits and regression tests. Add properties
for new decoders, show each new safety test fails without its guard, run the
relevant Rust suites and pedantic Clippy in the devshell, then `nix fmt` and
`nix flake check -L` including VM tests. Review the rendered popup sheets after
wording changes. Record the tested hardware/software matrix, outstanding gaps
and the next hardware PQ decision in this plan. No support claim based on a
synthetic-only test, and no loss of existing keys to an upgrade or downgrade.
