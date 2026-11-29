# TPM and fingerprint: plan

Not built. An SSH key that lives in this machine's TPM, can be used only
while the machine booted into a state it trusts, is unlocked once with a
security key, and then signs after a fingerprint. Written down to be ready for
machines with Secure Boot, a TPM 2.0 and a fingerprint reader, before any code.

## what it is for

- **A key bound to one machine and its boot.** Copying the disk, or booting
  something else on the same hardware, gives nobody a key that works. A
  YubiKey moves with its owner; this key stays with the machine.
- **Unlocked by a security key once.** The first signature after a boot, a
  lock or `skagent forget` takes the PIN and a touch of any of the user's
  YubiKeys, like an age decryption. Until the cache would drop a PIN, the key
  stays unlocked.
- **Every signature after a fingerprint**, instead of a touch. Or after
  nothing more, if the user says so for a key.
- **Next to the FIDO keys, not instead of them.** It is one more kind of key
  in the agent, listed, constrained and prompted for like the others.

## decisions

Agreed in the design discussion.

- **The key is made and kept inside the TPM.** A P-256 key, created by the
  TPM and never exported: `ecdsa-sha2-nistp256`, a plain SSH key (not
  `sk-…`). TPM 2.0 knows ECDSA on P-256 everywhere; EdDSA came late to the
  TPM 2.0 library specification and, as far as this plan knows, to no
  firmware anyone has, so Ed25519 isn't on offer. A key sealed by the TPM and
  unsealed into the agent's memory (which could be Ed25519) is the other
  design; it may come later, next to this one.
- **Bound to the boot by a PCR policy, Secure Boot required.** By default
  PCR 7: Secure Boot's state and the keys that verified the boot chain. With
  Secure Boot off, PCR 7 holds the same value whatever boots, so creating a
  key is refused then (a flag overrides it, for tests). More PCRs, or a
  signed policy, are options (below).
- **The secret that unlocks it is wrapped for the user's age identities.**
  The key's authorization value is 32 random bytes, stored as an age file
  encrypted to the user's skagent identities: any of the user's YubiKeys
  opens it with one touch, a backup key too. The agent decrypts it through
  its own unwrap path and caches it like a PIN.
- **Per use: a fingerprint through fprintd, or nothing.** Per key. The
  fingerprint is checked by software, not by hardware: see the threat model.
- **The TPM through `tss-esapi`** (tpm2-tss underneath, found with
  `system-deps`), with encrypted sessions, so the authorization value never
  crosses the bus to a discrete TPM in the clear.

## the key

### creation

`skagent tpm new [--comment …] [--pcrs 7] [--per-use fingerprint|none]`,
inside the agent:

1. Refuse without Secure Boot (`SecureBoot` EFI variable), unless told.
2. Read the selected PCRs (SHA-256 bank).
3. Draw 32 random bytes: the authorization value.
4. Compute the policy digest in software: `PolicyPCR(selection, digest of
   the values read)` then `PolicyAuthValue`.
5. Under the storage root key (the TCG's standard ECC P-256 template, created
   with `CreatePrimary`, or the persistent handle `0x81000001` if one is
   there), `TPM2_Create` an ECC P-256 signing key: `fixedTPM`, `fixedParent`,
   `sensitiveDataOrigin`, `sign`, `noDA`, `userWithAuth` clear (so only a
   policy session can use it), `authPolicy` the digest, `authValue` the
   random value.
6. Encrypt the authorization value to the user's age recipients (the
   identities `skagent age list` knows; refuse if there are none), wipe it.
7. Store, in `$XDG_STATE_HOME/skagent/tpm/<id>/`: the public and private
   blobs the TPM returned (the private one is wrapped by the storage root
   key and useless anywhere else), the age file, the PCR selection, the
   comment and the per-use setting. Nothing in there is secret by itself.
8. Print the public key.

`noDA`: the authorization value has 256 bits, so dictionary-attack lockout
protects nothing here, and failures of this key must not lock out the TPM's
other users (`systemd-cryptenroll`'s PIN, say).

### signing

1. Routing is trivial: one TPM. The request takes the key's lock like a
   credential's.
2. Unlocked? The cached authorization value, else unlock (below).
3. Per use: ask for the fingerprint (below), unless the key says none.
4. Load the key under the storage root key, start a policy session salted
   with the storage root key and with parameter encryption, `PolicyPCR`,
   `PolicyAuthValue`, `TPM2_Sign` over SHA-256 of the data, flush the
   handles.
5. Turn `(r, s)` into an `ecdsa-sha2-nistp256` signature.

A PCR value that changed fails `PolicyPCR`: the request fails and says that
the machine's boot state isn't the one the key was made in.

### unlocking

Like an age decryption: the age file goes through the agent's own unwrap
path (`Signer::run` with the age job), so the PIN cache, tickets, retry
guards and the popup apply unchanged. The prompt says what for ("Unlock
work-tpm with your security key"). The authorization value goes into a
`SecretBuffer` and is cached under the PIN cache's rules: lifetime, idle
timeout, dropped on lock, sleep, `skagent forget` and with logind
unavailable. Evictions go through `Signer::evict`.

### fingerprint

fprintd on the system bus (`net.reactivated.Fprint`): `Manager.GetDefaultDevice`,
`Device.Claim(user)`, `VerifyStart("any")`, the `VerifyStatus` signal until
`done`, `Release`. polkit allows `net.reactivated.fprint.device.verify` for
an active local session by default.

- **Fails closed.** No match, no reader, a reader claimed by someone else (a
  lock screen, `sudo`'s PAM), fprintd gone, a timeout: the signature is
  refused. Never a silent fallback to no check.
- Signals are taken from fprintd's unique bus name only.
- The popup gets a state for it ("Touch the fingerprint reader"), shown and
  waited for (`SHOWN`) before `VerifyStart`, like a touch.

## threat model

| | holds because | breaks when |
|---|---|---|
| the private key | made in the TPM, `fixedTPM` | the TPM is broken (fTPM side channels, a dTPM's chip) |
| another boot | the PCR policy | Secure Boot's keys or the boot chain they trust are compromised |
| a copy of the state files | the private blob is wrapped by this TPM | nothing known |
| another process of the user | it doesn't have the authorization value; only the agent does, for a while | it controls the agent (see below) |
| the TPM bus | salted session with parameter encryption | the bus is sniffed while the session key's salt is also known |
| a signature without the user | the per-use fingerprint | **anything that controls the agent or root**: it skips fprintd's answer, or makes one up |

The last row is the difference to a YubiKey. A YubiKey's touch is checked
by the key itself: malware that owns the machine still can't sign without
it. fprintd tells the host "match" over D-Bus, and nothing ties that answer
to the TPM key (sensors that match on the chip report a result to the host
too; this plan doesn't count on a secure channel to the sensor). So with a
fingerprint, "a signature per use" holds as long as skagent's process and the
system services hold. `docs/design.md`'s threat model has to say so once
this is built.

**A fingerprint the hardware checks:** a YubiKey Bio does the fingerprint on
the key, as user verification instead of a PIN. That is a smaller change to
skagent (built-in user verification: no PIN to ask for or cache, `uv=true`
assertions) and keeps the FIDO threat model. It is the better choice for
"fingerprint per signature" where a YubiKey Bio is at hand; the TPM key is
for "only on this machine, only in this boot state".

## boot state

- **PCR 7** survives kernel and initrd updates: it measures Secure Boot's
  state and keys, not what they verified. It changes when the Secure Boot
  databases do, among them the revocation list (`dbx`) that fwupd updates.
  Then the key can't sign any more, and the agent says why. A new key is
  `skagent tpm new` and handing out its public key.
- **More PCRs** (4, 9, 11: the boot loader, the kernel and initrd, the
  unified kernel image) pin the boot further, and change with every NixOS
  generation. Only usable with a policy that can follow them: `PolicyAuthorize`
  with a key that signs the expected values of each new generation, as
  `systemd-measure` does for unified kernel images. Whether lanzaboote's
  images carry such signatures, and how NixOS would predict PCR values
  (`systemd-pcrlock`), is open; until then PCR 7 is the default and the only
  recommendation.
- **On NixOS** Secure Boot means lanzaboote and enrolled keys; elsewhere
  shim or `sbctl`. The TPM needs `security.tpm2.enable`, and the user the
  `tss` group for `/dev/tpmrm0`.

## the agent

- A new kind of identity next to `SkIdentity`, remembered in
  `$XDG_STATE_HOME/skagent/tpm/`, listed by `REQUEST_IDENTITIES` as
  `ecdsa-sha2-nistp256`, signing through `Signer::run` with a job of its own.
  `ssh-add` can't add one; `skagent tpm new` creates it, `skagent tpm list`
  and `skagent tpm remove` exist.
- Destination constraints, `session-bind` and the popup work as for FIDO keys.
  The popup gets the unlock and the fingerprint states; the touch states
  aren't used.
- Through a forwarded agent: signing yes, like any key; `tpm new` no.

## tests

- **VM:** swtpm through `virtualisation.tpm.enable`, no Secure Boot in the
  test VMs: keys made with the override, bound to the resettable debug PCR
  16, which the test extends to stand for another boot. libfprint's virtual
  device (`FP_VIRTUAL_DEVICE`) for matches and misses, and fprintd for real.
  Real `ssh` against `sshd`.
- **Cases:** create, sign, unlock with each of two YubiKeys, a changed PCR
  refused, a fingerprint miss refused, a claimed reader refused, fprintd
  missing refused, eviction on lock, forwarding, no authorization value in
  the journal or on disk outside the age file.

## open questions

- Ed25519 in a TPM: worth checking current firmware before the first line
  of code.
- Signed PCR policies on NixOS (above).
- The sealed-key design next to this one, for Ed25519 and for TPMs that are
  slow to sign.
- A second machine: each machine has its own key; nothing here is meant to
  move between TPMs.
