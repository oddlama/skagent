# brief: deriving `ssh-mldsa44-ed25519` keys from a security key

For a cryptographer to review before the first key is made: from then on
the labels and the construction below decide every key's public key, and
can't change without leaving users' keys behind. What we ask is at the end
([questions](#questions)).

## context

skagent is an ssh-agent. Besides keys that live on a FIDO2 security key
(`sk-ssh-ed25519`), it makes plain SSH keys whose private key it derives
from a security key's `hmac-secret` answer, for every signature or for a
limited time ([`../ssh-derived.md`](../ssh-derived.md)). An `ssh-ed25519`
key of this kind exists today. This brief proposes the derivation of the
post-quantum `ssh-mldsa44-ed25519` key, OpenSSH 10's composite of ML-DSA-44
and Ed25519.

### the derivation that exists

One credential per security key, relying party `skagent:ssh`: discoverable,
credProtect 3 (unusable without the PIN), `hmac-secret`, an Ed25519 key
pair of its own. Each derived key has a random id and a policy.

```text
id   = 16 random bytes, drawn when the key is made
salt = SHA-256("skagent/ssh/v1/<policy>/" ‖ lowercase hex(id))   32 bytes
out  = hmac-secret(salt)                                           32 bytes
seed = HKDF-SHA-256(ikm = out, salt = "" (32 zero bytes), info = "skagent/ssh/v1/ed25519", L = 32)
```

- `seed` is the Ed25519 private key (RFC 8032's 32-byte seed).
- `<policy>` is `touch`, `unlocked` or `unlocked-detached`. It is in the
  salt so that a key's policy can't be changed by editing a file: another
  policy gives another key, which the servers don't know.
- `out` is the authenticator's `HMAC-SHA-256(CredRandom, salt)` (CTAP 2.1
  `hmac-secret`). skagent always sends the PIN and asks for a touch, and
  uses an answer only if its flags say the PIN was verified and the user
  touched (a CTAP 2.1 key keeps a second `CredRandom` for requests without
  verification).
- The answer is checked before use. The request's client data hash is 32
  random bytes. The credential's signature over the authenticator data
  (which carries the encrypted answer) and that hash is verified with the
  credential's public key, known from when the key was made. The derived
  public key is compared with the key's known public key. Nothing is used
  or cached if either fails.
- The id is public (in the state file and in the key's comment); the key's
  secret rests on `CredRandom`, which never leaves the security key.

Pinned test vectors of this derivation, computed outside the code:

| input | value |
| --- | --- |
| `salt` for policy `touch` and an id of 16 zero bytes | `a8a8a20a8dd4e0e6c4a37f380d15bcc6f834bc1db05cc1665dd3e763e6cef6f0` |
| `seed` for `out` = 32 bytes of `0x01` | `7996836dce6fa0679ff14d65330e0bff556fe6772beaec9086025b690bcc91aa` |
| `seed` for `out` = the bytes `0x00` to `0x1f` | `4801c543f7cb283325f776c587f87ca42fa43603b24bd7420e7dd2d4ab523808` |

## the new key type

`ssh-mldsa44-ed25519` as OpenSSH 10.6 implements it (`ssh-mldsa-eddsa.c`,
`draft-miller-sshm-mldsa44-ed25519-composite-sigs-00` on
`draft-ietf-lamps-pq-composite-sigs`):

- **Private key, 64 bytes:** ML-DSA-44's key generation seed `ξ` (32 bytes,
  FIPS 204 `ML-DSA.KeyGen_internal(ξ)`) followed by an Ed25519 seed (32
  bytes, RFC 8032). OpenSSH draws the two from its RNG independently
  (`crypto_sign_mldsa44_ed25519_keygen()`, two `arc4random_buf` calls) and
  stores them as they are.
- **Public key, 1344 bytes:** ML-DSA-44's (1312) followed by Ed25519's (32).
- **Signature, 2484 bytes:** both components sign the same
  `M' = "CompositeAlgorithmSignatures2025" ‖ "COMPSIG-MLDSA44-Ed25519-SHA512"
  ‖ u8(0) ‖ SHA-512(message)` (an empty context). ML-DSA-44 signs `M'` with
  the label as its FIPS 204 context and 32 fresh random bytes (hedged);
  Ed25519 signs `M'`. The ML-DSA signature comes first. `ssh-key` 0.7.0
  cites `draft-ietf-sshm-composite-sigs-01` for the same construction;
  prefix and label are byte for byte OpenSSH's.

## proposal

```text
id, salt, out           as above: one salt, one touch, unchanged
okm  = HKDF-SHA-256(ikm = out, salt = "" (32 zero bytes),
                    info = "skagent/ssh/v1/mldsa44-ed25519", L = 64)
ξ    = okm[0..32]       ML-DSA-44 key generation seed
seed = okm[32..64]      Ed25519 seed
private key = okm       OpenSSH's 64-byte private key, exactly
```

- **One HKDF expansion to 64 bytes.** The key is OpenSSH's private key, so
  the derivation has to give 64 bytes that stand in for OpenSSH's two
  independent random draws. HKDF-Expand gives up to 8160 bytes from one
  pseudorandom key; 64 are two blocks, `T(1) ‖ T(2)`, one for each
  component.
- **The `info` names the algorithm.** The Ed25519 half of this key isn't
  the `ssh-ed25519` key of the same `out`, so servers can't link the two.
  Each key has its own random id anyway, so two keys sharing `out` would
  only come from a reused id; the `info` keeps them apart even then.
- **The salt doesn't name the algorithm.** It stays
  `SHA-256("skagent/ssh/v1/<policy>/" ‖ hex(id))`, the policy's domain
  separation on the security key. The recovery descriptor (the key's
  comment, `skagent:v1:<mode>:<policy>:<id>`) gets the algorithm for any
  type but `ssh-ed25519`: `skagent:v1:portable:touch:mldsa44-ed25519:<id>`.
- **Signing:** `ssh-key` 0.7.0 (RustCrypto), `MlDsa44Ed25519Keypair::from_seed(&okm)`
  and its hedged signing (`RandomizedSigner`, the OS RNG), like OpenSSH.
  ML-DSA from RustCrypto's `ml-dsa` 0.1.3 (RUSTSEC-2025-0144, a timing
  side-channel in signing, fixed in 0.1.0-rc.3). `ssh-key`'s composite
  construction is the one above, and its tests use OpenSSH's own key and
  certificate fixtures.
- **Key material in memory:** `out` and the 64 derived bytes are kept in
  locked, guarded, zeroized buffers. HKDF's own output, the expanded ML-DSA
  signing key and the Ed25519 key pass through ordinary memory for the
  derivation and one signature, and are wiped on drop (`Zeroizing`, the
  `zeroize` feature of `ml-dsa`, `ed25519-dalek`), as for `ssh-ed25519`
  keys today. A key of the policy `touch` is
  derived for each signature; an unlocked key keeps `okm` for a bounded
  time, in `memfd_secret(2)` memory where the kernel has it.

Test vectors of the proposal (HKDF only; the public keys follow from
`KeyGen_internal` and RFC 8032 and are pinned with the implementation):

| `out` | `ξ` (`okm[0..32]`) | Ed25519 seed (`okm[32..64]`) |
| --- | --- | --- |
| 32 bytes of `0x01` | `00e081c4bcd119d9a5a0efbed045f03b7b0937c0be0c02702fc78a555205f33c` | `b0f92e71ea90899a2250679287939a7850d8a4614f3cdde357dd343c8d8f9950` |
| the bytes `0x00` to `0x1f` | `d0bd5e2be812ad1310006af9ca37f25ac1fd594be9dc2bf58761bd2beafe8695` | `f57de0279b8ea85aed6e3eeac68a773013f3b7b0dd70d5d941e977a28f7d686b` |

## alternatives considered

- **HKDF to 32 bytes, then `SHAKE256(seed, 64)`** (the plan until now). It
  claimed this is how OpenSSH makes its keys; it isn't, OpenSSH draws two
  seeds. A second primitive for the same job as HKDF-Expand, with nothing
  gained.
- **Two HKDF expansions with their own `info`** (one per component). The
  same separation as one expansion of two blocks, with two more labels to
  keep fixed.
- **The algorithm in the `hmac-secret` salt** (`…/<policy>/<algorithm>/…`).
  Separation on the security key rather than after it. Not needed while
  every key has its own random id, and it would make the salt depend on
  something the descriptor of an `ssh-ed25519` key doesn't say.
- **The ML-DSA half from the Ed25519 key's seed** (one derivation for both
  types). Rejected: the two keys of one id would be linked by
  construction, and a compromise of one would be a compromise of the
  other.

## what this does and doesn't protect against

- **Classically**, the key is as strong as Ed25519 and as `CredRandom`
  staying on the security key, with HMAC-SHA-256 and HKDF-SHA-256 as PRFs.
- **Against a quantum adversary**, the composite signature is meant to hold
  while ML-DSA-44 holds; HMAC-SHA-256 and HKDF-SHA-256 keep 128-bit
  security. **But `out` crosses USB encrypted under a key agreed with ECDH
  on P-256** (CTAP's PIN/UV auth protocol, which also encrypts the salt and
  the PIN). A recording of that traffic, broken later with a quantum
  computer, gives `out` and with it the private key. skagent accepts this
  for keys not bound to a machine ([`../ssh-derived.md`](../ssh-derived.md),
  USB); planned per-host keys mix a value from the machine's TPM into the
  HKDF salt that never crosses USB. A post-quantum key derived this way is
  post-quantum against an adversary who didn't record the USB traffic.
- **A relay on USB** that reads the answer has to change it to pass it on,
  and the signature check above refuses it. One that only reads the PIN
  isn't noticed.
- **Whoever reads the agent's memory** while a key is derived or unlocked
  has the key, as with any software key.

## questions

1. Is one HKDF-SHA-256 expansion to 64 bytes, split into `ξ` and the
   Ed25519 seed, sound here, or should each component have its own
   expansion (or its own extraction)?
2. HKDF's extraction runs with an empty salt over `out`, which is already an
   HMAC-SHA-256 output under a secret key. Any reason to prefer a fixed,
   non-zero salt, or to skip extraction and use `out` as the PRK?
3. FIPS 204 expects `ξ` from an approved RBG. Is a KDF output (ultimately
   from `CredRandom` and a per-key public salt) an acceptable `ξ` for
   ML-DSA-44, outside FIPS compliance, which isn't a goal?
4. Is it right to leave the algorithm out of the `hmac-secret` salt and
   separate the two key types only by HKDF's `info`, given every key has
   its own random 128-bit id?
5. Hedged ML-DSA signing (fresh randomness for every signature, as OpenSSH
   does) or deterministic: is there a reason to prefer deterministic in an
   agent whose RNG is the kernel's `getrandom`?
6. The labels: `skagent/ssh/v1/mldsa44-ed25519`. Anything in their form
   (ASCII, no length prefix, versioned prefix) that a future label could
   collide with?
7. Anything else in the construction, the checks of the answer, or the
   handling of key material you would change before keys exist.

## references

- RFC 5869 (HKDF), RFC 8032 (Ed25519), FIPS 204 (ML-DSA).
- CTAP 2.1, the `hmac-secret` extension and PIN/UV auth protocols.
- `draft-ietf-lamps-pq-composite-sigs`,
  `draft-miller-sshm-mldsa44-ed25519-composite-sigs-00`.
- OpenSSH 10.6p1: `ssh-mldsa-eddsa.c`, `libcrux-mlkem-mldsa.c`.
- `ssh-key` 0.7.0: `src/composite.rs`, `src/composite/mldsa44_ed25519.rs`,
  `tests/mldsa44_ed25519.rs`.
- skagent: [`../ssh-derived.md`](../ssh-derived.md) (derivation, USB,
  checking a derivation), `crates/skagent/src/derived.rs`.
