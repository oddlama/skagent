# What can run on a FIDO2 authenticator?

Assessment: 2026-12-21. Scope: CTAP over HID, libfido2 1.17, `ssh-key`
0.7.0, OpenSSH 10.6p1 and the [pinned development build](../../nix/tests/openssh-pq.nix),
age 1.3.2 and rage 0.12.1. No new physical device was tested for this
assessment. [How to collect a report](conformance.md).

| Profile | Reported or advertised | Operation evidence | Not established |
| --- | --- | --- | --- |
| YubiKey, exact firmware unknown, pre-5.7 feature set | FIDO 2.0 and 2.1 PRE, PIN protocol 1, resident keys, credential management preview | [November 2026 observations](hmac-secret.md#hardware-check): credProtect 3, repeatable `hmac-secret` with PIN and touch | Full COSE list not recorded; no hardware PQ test |
| YubiKey 5.8 (`0x50800`) | Also FIDO 2.1 and 2.3, PIN protocols 2 and 1, `hmac-secret-mc` | Same derivation checks; [age 1.3.2 with skagent](hmac-secret.md#the-whole-of-it-on-a-yubikey-58) | No non-exportable PQ signing or KEM tested |
| [Yubico PQC beta](https://www.yubico.com/pqc-beta-program/) | ML-DSA passkeys, PQ attestation work; ML-KEM described for PKI | Vendor announcement only; beta docs restricted to participants | Firmware, CTAP report, COSE IDs, libfido2 support, signatures usable by sshd and decapsulation usable by age all unverified |
| Other physical FIDO2 makes | Unknown until a device report is collected | Not run | No inference from make, model, or another applet |
| [Virtual key](test-key.md) | soft-fido2 0.17 plus adapter: FIDO 2.0, PIN protocol 2, COSE −8 and −7, resident keys, `credProtect`, `hmac-secret`; no firmware version | `vm-fido-check`: signed UP and UV, two verified derivations, retries unchanged, cancel, timeout, replug | VM only; no lockout performed, no evidence of hardware custody |

Never enroll a beta device as a production recovery path. `skagent devices`
reports what a device says today. It doesn't select an algorithm or upgrade
trust. A COSE number, even with working attestation, isn't interoperability.

## SSH

OpenSSH's [native SK protocol](https://github.com/openssh/openssh-portable/blob/2998435b4271ef9941e63ebb1d8b258af2939ef2/PROTOCOL.u2f)
verifies a FIDO assertion: authenticator data (including flags and counter)
and a client-data hash. skagent uses the Ed25519 variant. A passkey capable
of ML-DSA would still sign an assertion, not the two required signatures
of the [SSH composite](https://github.com/openssh/openssh-portable/blob/2998435b4271ef9941e63ebb1d8b258af2939ef2/ssh-mldsa-ecdsa.c).
A P-384 SK alone would also be a different, classical key. The current
composites use a FIDO-authorized seed and **both operations on the host**.

Revisit when a published FIDO operation and a stock OpenSSH verifier agree
on the exact signed message, flags, encoding and public-key type. Require
support in the device firmware, libfido2, `ssh-key` and agent protocol;
verify a real signature, user verification and presence requirements and
failure handling through normal routing, cancellation and consent. Use a
distinct key kind with explicit recovery and no software fallback.

## age

`hmac-secret` produces bytes, not a non-exportable X25519 agreement or
ML-KEM-768 decapsulation. The PIN protocol's ECDH is not an age identity.
[`ExpandedKey::expand`](../../crates/skagent-age/src/xwing.rs) derives both
components from **one host-visible seed**. Moving just the computation onto
a device wouldn't change who can reconstruct those components.

Revisit when an authenticator exposes a documented, consent-controlled
credential operation for these inputs and a compatible public key. Prove a
native `age1pq1…` recipient and stock `mlkem768x25519` file work with both
plugins. New custody needs a new, explicit enrollment and migration plan;
never change the existing salt, identity version, recipient or stanza.

## PIN attempts

[libfido2 1.17 `pin.c`](https://github.com/Yubico/libfido2/blob/1.17.0/src/pin.c)
uses CTAP PIN/UV agreement based on P-256. For PIN verification the first
16 bytes of SHA-256 of the PIN travel encrypted, not the cleartext PIN.
This doesn't authenticate the device to the host. A fresh pairing proof
doesn't bind the CTAP encryption channel. Neither polling nor proving more
often gives post-quantum transport or stops an active relay. A future
authenticated channel would need support at **both** ends. Built-in user
verification would require a distinct flow and cache semantics; it isn't
selected automatically from `getInfo`.

- Routing can cache placement per attachment. A serial can require proof,
  never substitute for it. `Signer::before_pin` independently requires a
  new silent challenge **per PIN attempt**, under the device lock on the
  handle that will use the PIN. This costs one additional assertion when a
  pairing is known, not an extra touch. Physical latency is unmeasured.
- Signing, confirming an unlock and age requests reaching the device go
  through the common job path. A cache hit for a PIN doesn't skip proof;
  using an already approved seed without the device doesn't use a PIN.
  A typed PIN attempt can include checking the PIN, enumeration, creation
  and derivation. It isn't a challenge before every CTAP message. A new
  attempt after a wrong PIN or replug checks again. Revocation and retry
  checks are independent of success of this proof.
- Loads and creation (including fresh recovery) may lack a target binding.
  Known plug-in, serial and placement associations still require proof;
  conflicting expectations refuse the request. A truly unknown attachment
  with no association is a first use. A failed proof isn't first use.
  `--no-pairing` doesn't remove existing bindings. The standalone age plugin
  has no agent pairing database and relies on the operator's device choice.
