# TPM and fingerprint: plan

Not built. Keys that live in this machine's TPM, can be used only while the
machine booted into a state it trusts, and are confirmed with a fingerprint
instead of a touch, optionally after being unlocked with a security key. SSH
keys and age identities. Written down before any code, for machines with
Secure Boot, a TPM 2.0 and a fingerprint reader.

## what it is for

- **A key bound to one machine and its boot.** Copying the disk, or booting
  something else on the same hardware, gives nobody a key that works. A
  YubiKey moves with its owner; this key stays with the machine.
- **A fingerprint instead of a touch,** for every use or for a while.
- **Unlocked by a security key, if the user wants:** once after a boot, a
  lock or a suspend, with the PIN and a touch of any of the user's YubiKeys.
- **SSH keys and age identities,** like the YubiKey's.
- **Next to the FIDO keys, not instead of them.** One more kind of key in
  the agent, listed, constrained and prompted for like the others.

## decisions

Agreed in the design discussion.

- **Secure Boot is required.** Without it, PCR 7 holds the same value
  whatever boots, and "bound to this boot" means nothing. No key is created
  and the service doesn't start without it (an override exists for the
  tests' VMs only).
- **Bound to PCR 7, and to PCR 15 where the machine measures its disk.**
  For a key the TPM alone holds, the boot state is what keeps a stick from
  using it: a live system signed like this one gives the same PCR 7.
  PCR 15 holds the key of the encrypted disk where systemd measures it, so
  only a boot that unlocked this disk reaches its value ([boot
  state](#boot-state)). Without it, PCR 7 alone, and `skagent tpm new`
  says what that leaves open.
- **Two kinds of key, both supported:**
  - **In the TPM:** a P-256 key the TPM creates and never exports,
    `ecdsa-sha2-nistp256`, SSH only. TPM 2.0 knows ECDSA on P-256
    everywhere; EdDSA came late to the specification and, as far as this
    plan knows, to no firmware anyone has.
  - **Sealed:** 32 random bytes sealed by the TPM under the same policy,
    unsealed only inside the service (below). It derives an Ed25519 SSH key,
    or an age identity, from them the way the agent derives one from a
    security key's hmac-secret answer (`skagent-age`'s seed), with labels
    of its own so that no sealed key equals a YubiKey's. This is the only
    way to an age identity: the TPM can't do post-quantum keys, and age
    won't mix a classic recipient with `age1pq1…` ones. The seed exists in
    the service's memory while it is used.
- **Two switches per key, which make the four modes:**
  - **Unlock:** a YubiKey after every boot, lock and suspend; or none.
  - **Confirmation:** a fingerprint for every use; or one that lasts, for
    the terminal session it came from, for some minutes, for some uses.

  | | fingerprint per use | fingerprint that lasts |
  | --- | --- | --- |
  | **YubiKey unlock** | mode 1 | mode 2 |
  | **no unlock** | mode 3 | mode 4 |

- **A lasting confirmation is the batch's mechanism, not a second one.** A
  batch already is a permission that lasts: for a process and what it starts,
  for a time, for a number of uses, with a notification and a Stop button,
  ended by a lock or a suspend. Batches become one kind of lasting
  permission; the TPM keys' confirmations another. "The terminal session" is
  the shell of the terminal the request came from and everything it starts,
  proven as batch members are (`ancestry.rs`).
- **A system service enforces it: `skagent-tpmd`.** It owns skagent's TPM
  keys; the user's agent asks it. No process of the user can use a key, or
  skip its fingerprint, without it.
- **The TPM through `tss-esapi`** (tpm2-tss underneath, found with
  `system-deps`), with encrypted sessions, so no authorization value crosses
  the bus to a discrete TPM in the clear.

## the service

The TPM can't tell processes apart: it sees whoever opened `/dev/tpmrm0`
and knows the right secret. So the boundary is who can open the device and
who knows the secret, and both are the service alone.

- **Who reaches the TPM:** `/dev/tpmrm0` is the group `tss`'s (`0660`, as
  NixOS's `security.tpm2.enable` sets it). Users aren't in it; the service
  runs as a system user of its own that is.
- **What only the service knows:** a service secret of 32 bytes, kept as a
  systemd credential encrypted by the TPM and bound to PCR 7, and 15 like
  the keys (`systemd-creds encrypt --with-key=tpm2 --tpm2-pcrs=7+15`, then
  `LoadCredentialEncrypted=`). The service gets it in this boot state;
  nobody else gets it, root of another boot neither.
- **A key's authorization value** is derived (HKDF) from the service
  secret, the uid the key was made for, the key's id, and in the modes with
  an unlock the user's secret. So a key needs this TPM, this boot (the key's
  PCR policy), the service, its user and, in modes 1 and 2, one of the
  user's YubiKeys. A user who copies another's key gets a different value,
  and the TPM refuses.
- **The user's secret** (modes 1 and 2): 32 random bytes in an age file
  encrypted to the user's skagent identities. Any of the user's YubiKeys
  opens it with a touch, a backup key too. The agent decrypts it through its
  own unwrap path (`Signer::run` with the age job: PIN cache, tickets, retry
  guard, popup), hands it to the service once per unlock, and wipes it.
- **Who asks:** a unix socket. The service takes the uid from the
  connection (`SO_PEERCRED`) and answers only for that uid's keys.
- **The fingerprint:** the service asks fprintd itself, on the system bus,
  for the asking uid's user (`Claim(username)`, `VerifyStart("any")`, the
  `VerifyStatus` signal from fprintd's unique name, `Release`). Only fprintd
  may own `net.reactivated.Fprint` on the system bus, so a process of the
  user can't answer in its place. A polkit rule shipped with the service
  allows it `net.reactivated.fprint.device.setusername` and `…verify`.
- **Fails closed.** No match, no reader, a reader claimed by someone else (a
  lock screen, `sudo`'s PAM), fprintd gone, a timeout: refused. Never a
  silent fallback to no check.
- **Unlocks and lasting confirmations live in the service,** per uid and key.
  It watches logind on the system bus itself and drops them when that user's
  session locks or the machine sleeps, at their limits, and on a request
  from the user to forget (which can only narrow). The agent's word is never
  needed for them to end.
- **The agent's part:** the prompts (the popup's unlock and "touch the
  fingerprint reader" states, shown and waited for with `SHOWN` before the
  service starts verifying), the user's secret on its way to the service,
  the terminal-session scope, and listing the keys like the others. It holds
  no TPM secret.

## the key

### creation

`skagent tpm new [--sealed] [--for ssh|age] [--unlock yubikey|none]
[--confirm each|lasting] [--comment …]`. The agent asks the service, which:

1. Refuses without Secure Boot.
2. Reads PCR 7, and PCR 15 where the disk's key is measured into it
   (SHA-256 bank).
3. For an unlock: takes the user's secret from the agent, which draws it
   and encrypts it to the user's age recipients (refused if there are
   none).
4. Derives the authorization value, and computes the policy digest:
   `PolicyPCR(7[+15], values read)` then `PolicyAuthValue`.
5. Under the storage root key (the TCG's standard ECC P-256 template, or the
   persistent `0x81000001`), `TPM2_Create`: for a key in the TPM, an ECC
   P-256 signing key; for a sealed one, a keyed-hash object holding 32
   random bytes the TPM draws. `fixedTPM`, `fixedParent`,
   `sensitiveDataOrigin`, `noDA`, `userWithAuth` clear (only a policy
   session uses it), `authPolicy` the digest, `authValue` the derived value.
6. Stores, in `/var/lib/skagent-tpmd/<uid>/<id>/`: the public and private
   blobs (the private one is wrapped by the storage root key and useless
   anywhere else), the settings, the comment. The age file goes to the
   user's `$XDG_STATE_HOME/skagent/tpm/<id>.age`. Nothing is secret by
   itself.
7. Returns the public key, or the age recipient.

`noDA`: the authorization value has 256 bits, so dictionary-attack lockout
protects nothing here, and failures of these keys must not lock out the
TPM's other users (`systemd-cryptenroll`'s PIN, say).

### use

1. The agent takes the key's lock like a credential's, and shows the popup.
2. Unlocked? In modes 1 and 2, the service has the user's secret, else the
   agent unlocks (above) first.
3. Confirmed? A lasting confirmation that covers the request (the agent
   checks the terminal session, the service the time and the count), else
   the fingerprint.
4. The service loads the key, starts a policy session salted with the
   storage root key and with parameter encryption, `PolicyPCR`,
   `PolicyAuthValue`, and then `TPM2_Sign` over SHA-256 of the data (in the
   TPM), or `TPM2_Unseal` and the derivation (sealed). A sealed key signs
   with Ed25519, or unwraps the age stanza, in the service; only the
   signature or the file key leaves it. The handles are flushed and the seed
   wiped.

A PCR value that changed fails `PolicyPCR`: the request fails and says that
the machine's boot state isn't the one the key was made in.

## threat model

| | holds because | breaks when |
| --- | --- | --- |
| the private key, the seed | made in the TPM, `fixedTPM`; the seed is unsealed only in the service | the TPM is broken (fTPM side channels, a dTPM's chip) |
| another boot | the PCR policy, on the key and on the service's credential | Secure Boot's keys or the boot chain they trust are compromised |
| a stick signed like this system | the disk: the blobs and the service's credential are on it; PCR 15 where it is measured | the root unlocks with the TPM alone on PCR 7, and PCR 15 isn't measured (`tpm new` warns) |
| a copy of the state files | wrapped by this TPM, and the authorization needs the service's secret | nothing known |
| another user | the uid in the authorization value, `SO_PEERCRED` | root |
| a process of the same user, per-use mode | it reaches neither the TPM nor the service's secret; it can only ask the service, which asks for the fingerprint itself | root; or the user puts a finger on the reader for a request they didn't make (below) |
| a process of the same user, lasting mode | the time and count limits, in the service | **while a confirmation lasts, it can ask too** (below) |
| the TPM bus | salted session with parameter encryption | the bus is sniffed while the session key's salt is also known |
| the fingerprint | fprintd and the reader, asked by the service | root, fprintd or libfprint compromised, the sensor fooled |

- **A lasting confirmation is a convenience, not a wall.** The service
  sees the agent, not the program that asks the agent. It enforces "a
  fingerprint for this key and user in the last minutes, or uses". The
  terminal-session scope is the agent's and holds against programs that go
  through the agent; a program of the same user can ask the service
  directly while the window is open. The popup says this where it offers
  one. Per use is the mode that holds.
- **A finger for someone else's request.** A program of the user can ask
  the service just before the user puts a finger on the reader for
  something else. fprintd gives the reader to one client at a time, so one
  of the two is refused; if the program came first, the finger confirms it.
  Through the agent, the popup says what is being confirmed; a direct
  request shows nothing. Whether the service answers only skagent's agent
  (by its executable, like the socket for age requests), or shows a
  notification of its own, is open.
- **A YubiKey checks its touch itself;** fprintd tells the host "match", and
  the TPM can't tie that answer to the key. With the service, "a fingerprint
  per use" holds as long as root and the system services hold, not just
  the user's processes. `docs/design.md`'s threat model has to say so once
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
  Then the keys can't be used any more, and the service's credential can't
  be read either; the agent says why. New keys are `skagent tpm new` and
  handing out their public keys; the service makes itself a new secret.
  The per-host derived SSH keys bind to PCR 7 like this already
  ([`ssh-derived.md`](ssh-derived.md), PCR 7): `skagent_tpm::Binding`,
  `boot_policy`, the Secure Boot check and the test override on PCR 16 are
  there to share.
- **What PCR 7 tells apart.** It holds the certificates that verified the
  boot, not only whether Secure Boot is on: the one that verified the boot
  loader, and with shim the one shim used for what it loads (to check
  against a real event log, below).
  - A system signed with the user's own keys (lanzaboote and `sbctl`, or a
    MOK of the user's signing the kernel) gives another PCR 7 than any
    vendor-signed stick, also with Microsoft's keys enrolled.
  - A system booted through a vendor's own chain (Fedora's shim, GRUB and
    kernel) gives the same PCR 7 as that vendor's live stick.
  - PCR 14 doesn't tell them apart: shim measures the MOK list into it, and
    the list is kept in the firmware, so a stick booted on this machine
    measures the same.
  - Nothing in PCR 7 tells this system's generation from an older one
    signed by the same key.
- **The disk comes first.** A key needs its blobs and the service's
  secret, files on the root file system. With the root encrypted and
  unlocked by a passphrase, a FIDO2 key or the TPM with a PIN, a stick reads
  neither, and PCR 7 is enough. With the root unlocked by the TPM alone on
  PCR 7, a stick of the same chain gets the disk and the keys: `skagent tpm
  new` says so, plainly, when PCR 15 isn't measured either.
- **PCR 15, where the disk's key is measured.** systemd measures the LUKS
  volume key into PCR 15 (`tpm2-measure-pcr=yes` in crypttab; a measured
  UKI boot adds the machine id and the file systems). Only a boot that
  unlocked this disk reaches that value, and kernel updates leave it
  alone. Keys and the service's credential bind to PCR 7 and 15 where it is
  measured. It changes when the volume is re-encrypted or the machine id
  changes: new keys then, as after a `dbx` update. Whatever extends PCR 15
  after boot breaks the keys until the next boot: a denial of service,
  nothing gained. It is as strong as the disk's unlock.
- **Signing the boot with one's own keys** is the recommendation: then PCR
  7 alone already tells every vendor's stick apart.
- **Per-host derived keys** stay on PCR 7 alone: they need the security
  key, its PIN and a touch besides, which a stick doesn't have.
- **More PCRs** (4, 9, 11: the boot loader, the kernel and initrd, the
  unified kernel image) pin the boot further, and change with every NixOS
  generation. Only usable with a policy that can follow them: `PolicyAuthorize`
  with a key that signs the expected values of each new generation, as
  `systemd-measure` does for unified kernel images. Whether lanzaboote's
  images carry such signatures, and how NixOS would predict PCR values
  (`systemd-pcrlock`), is open; until then PCR 7 is the default and the only
  recommendation.
- **On NixOS** Secure Boot means lanzaboote and enrolled keys; elsewhere
  shim or `sbctl`. The TPM needs `security.tpm2.enable`; the service, a NixOS
  module of its own (the home-manager module can't install a system
  service).

## the agent

- A new kind of identity next to `SkIdentity` and the age identities, listed
  by `REQUEST_IDENTITIES` (`ecdsa-sha2-nistp256` or `ssh-ed25519`), signing
  and unwrapping through `Signer::run` with jobs of their own that end at
  the service. `ssh-add` can't add one; `skagent tpm new`, `skagent tpm
  list` and `skagent tpm remove` exist.
- Destination constraints, `session-bind` and the popup work as for FIDO keys.
  The popup gets the unlock and the fingerprint states, and "this laptop"
  where it names a YubiKey; the touch states aren't used. The designer drew
  a direction for them with design v7.3 (board TpmKeys, kept with the
  handoff): the machine is the picture where a security key would be, and
  the footer's label; the unlock is a grant card ("Then **this laptop's
  keys** work with your fingerprint", until a lock, suspend or shutdown);
  the fingerprint is a touch in the same slot, "Touch the fingerprint
  reader", the ring counting down around the machine; "for a while" is a
  grant card ("Then no fingerprint for **logins from this terminal**", for
  15 min); a miss is the amber "Not recognized. Try again." in the same
  slot; failures for a reader that is busy ("Another program is using the
  fingerprint reader", a card saying the lock screen may hold it), no
  reader skagent can use, and a changed boot state as for per-host keys.
- Through a forwarded agent: signing yes, like any key, per use only (a
  forwarded request never counts as the terminal session); `tpm new` no.

## tests

- **VM:** swtpm through `virtualisation.tpm.enable`, the service as a system
  unit, no Secure Boot in the test VMs: keys made with the override, bound to
  the resettable debug PCR 16, which the test extends to stand for another
  boot. libfprint's virtual device (`FP_VIRTUAL_DEVICE`) for matches and
  misses, and fprintd for real. Real `ssh` against `sshd`, real `age`.
- **Cases:** each kind and each of the four modes; unlock with each of two
  YubiKeys; a changed PCR refused; a fingerprint miss, a claimed reader and
  fprintd missing refused; a lasting confirmation used inside its terminal
  session and refused outside it, ended by its time, its count, a lock and a
  suspend; a second user can't use the first one's key, with the blobs
  copied too; the user can't open `/dev/tpmrm0`; a request straight to the
  service still takes a fingerprint; forwarding; no secret in the journal or
  on disk outside the age file.

## open questions

- Ed25519 in a TPM: worth checking current firmware before the first line
  of code. The sealed kind covers it either way.
- Signed PCR policies on NixOS (above).
- PCR 15 on NixOS with lanzaboote: whether the volume key is measured
  there (systemd's measuring units look for a measured UKI boot, and
  lanzaboote's stub isn't systemd's), and how the service tells that it is.
- What shim measures into PCR 7, checked on a real machine: PCR 7 and the
  event log after booting a Fedora live stick and after booting the
  installed system, on the same machine, with vendor keys and with own
  keys.
- How `skagent tpm new` tells that the root unlocks with the TPM alone on
  PCR 7, for its warning (crypttab, the LUKS header's tokens).
- Whom the service answers: any process of the user, or skagent's agent
  only, and whether it shows a notification of its own (threat model).
- The lid closed: the reader is out of reach. A YubiKey touch could count as
  the confirmation then.
- A second machine: each machine has its own keys; nothing here is meant to
  move between TPMs.
