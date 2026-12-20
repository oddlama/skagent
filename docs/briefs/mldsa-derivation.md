# brief: deriving `ssh-mldsa44-ed25519` keys from a security key

For a cryptographer to review before the first key is made: from then on
the labels and the construction below decide every key's public key, and
can't change without leaving users' keys behind. Reviewed once
([review](#review)); the construction below is the one that came out of
it.

## context

skagent is an ssh-agent. Besides keys that live on a FIDO2 security key
(`sk-ssh-ed25519`), it makes plain SSH keys whose private key it derives
from a security key's `hmac-secret` answer, for every signature or for a
limited time ([`../ssh-derived.md`](../ssh-derived.md)). An `ssh-ed25519`
key of this kind exists today. This brief is about the derivation of the
post-quantum `ssh-mldsa44-ed25519` key, OpenSSH 10's composite of ML-DSA-44
and Ed25519.

### the derivation that exists

One credential per security key, relying party `skagent:ssh`: discoverable,
credProtect 3 (unusable without user verification), `hmac-secret`, an
Ed25519 key pair of its own. Each derived key has a random id and a policy.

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
  `hmac-secret`). skagent always verifies the user with the PIN and asks
  for a touch, and uses an answer only if its flags say the user was
  verified and present (a CTAP 2.1 key keeps a second `CredRandom` for
  requests without verification). The flags say that verification
  happened, not how.
- The answer is checked before use. The request's client data hash is 32
  random bytes. The credential's signature over the authenticator data
  (which carries the encrypted answer) and that hash is verified with the
  credential's public key, and the derived public key is compared with the
  key's, where both are known from before. Nothing is used or cached if
  either fails. This is an integrity check, see
  [what it does and doesn't protect against](#what-this-does-and-doesnt-protect-against).
- The id is public (in the state file and in the key's comment); the key's
  secret rests on `CredRandom`, which never leaves the security key.

Pinned test vectors of this derivation, computed outside the code:

| input | value |
| --- | --- |
| `salt` for policy `touch` and an id of 16 zero bytes | `a8a8a20a8dd4e0e6c4a37f380d15bcc6f834bc1db05cc1665dd3e763e6cef6f0` |
| `salt` for policy `touch` and the id `0x00` to `0x0f` | `e57700d3495917e45e191c891b2c6c95aae4c7dd419127d1a87d1b49b94e8017` |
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

## the construction

```text
id    = 16 random bytes, drawn when the key is made
salt  = SHA-256("skagent/ssh/v1/<policy>/mldsa44-ed25519/" ‖ lowercase hex(id))
out   = hmac-secret(salt)                                   one salt, one touch
okm   = HKDF-SHA-256(ikm = out, salt = "" (32 zero bytes),
                     info = "skagent/ssh/v1/mldsa44-ed25519", L = 64)
ξ     = okm[0..32]          ML-DSA-44 key generation seed
seed  = okm[32..64]         Ed25519 seed
private key = okm           OpenSSH's 64-byte private key, exactly
```

- **The algorithm in the authenticator's salt,** after the review. The
  `ssh-ed25519` salt stays as it is, so existing keys are unchanged. With
  it, the two key types of one credential, policy and id never share
  `out`: they are separated before anything leaves the security key, not
  only after. Ids are random when a key is made, but a recovery takes an
  id the user supplies.
- **The algorithm in HKDF's `info` as well.** The Ed25519 half of this key
  isn't the `ssh-ed25519` key of the same `out`, should the two ever
  share one.
- **One HKDF expansion to 64 bytes,** `T(1) ‖ T(2)`, split in that order.
  The key is OpenSSH's private key, so the derivation has to give 64 bytes
  that stand in for OpenSSH's two independent random draws. The label's
  exact bytes, the output length and the split are fixed for good; no
  `info` label is ever used for another purpose or another length.
- **The recovery descriptor names the algorithm** (the key's comment,
  `skagent:v1:<mode>:<policy>:<id>` today): `skagent:v1:portable:touch:mldsa44-ed25519:<id>`
  for this type. A descriptor without it is an `ssh-ed25519` key's, as
  before. The salt depends on the algorithm now, so a descriptor has to
  name it to recover the key.
- **Signing:** `ssh-key` 0.7.0 (RustCrypto),
  `MlDsa44Ed25519Keypair::from_seed(&okm)` and its hedged signing
  (`RandomizedSigner::try_sign_with_rng` with the OS RNG, whose failure
  fails the signature), like OpenSSH. ML-DSA from RustCrypto's `ml-dsa`
  0.1.3 (RUSTSEC-2025-0144, a timing side-channel in signing, fixed in
  0.1.0-rc.3). `ssh-key`'s composite construction is the one above, and
  its tests use OpenSSH's own key and certificate fixtures.
- **Key material in memory.** Wiped for certain, because the buffer is
  skagent's or the type wipes itself: `out` and the 64 derived bytes
  (locked, guarded, zeroized buffers), HKDF's output buffer (`Zeroizing`),
  `ssh-key`'s private key (its ML-DSA seed in `Zeroizing`, its Ed25519 half
  wiping itself), `ml-dsa`'s keys (its `zeroize` feature, which `ssh-key`
  turns on) and `ed25519-dalek`'s signing key (its `zeroize` feature,
  which `ssh-key` doesn't turn on and skagent does; skagent doesn't build
  without it). Best effort only: what `hkdf` keeps inside while it
  derives (its pseudorandom key and expansion blocks) and what the hash
  functions leave on the stack. A key of the policy `touch` is derived for
  each signature, unless a batch keeps it for its members
  (`skagent batch`); an unlocked key keeps `okm` for a bounded time. Kept
  seeds are in `memfd_secret(2)` memory where the kernel has it.

Test vectors (the review reproduced the HKDF outputs and computed the
public keys with RustCrypto and with OpenSSL independently; OpenSSH 10.6p1
verified hedged signatures of both keys):

| input | value |
| --- | --- |
| `salt` for policy `touch` and an id of 16 zero bytes | `be0b384cecb4ade9a64f5eb7317a9c6492738f7b1664f13443affc82ccb3973c` |
| `salt` for policy `touch` and the id `0x00` to `0x0f` | `9e29b7ae4c1daa5b06304738f3a584baf3b03b85ae619cfc49a243d0484ed0c2` |
| `ξ` for `out` = 32 bytes of `0x01` | `00e081c4bcd119d9a5a0efbed045f03b7b0937c0be0c02702fc78a555205f33c` |
| Ed25519 seed for `out` = 32 bytes of `0x01` | `b0f92e71ea90899a2250679287939a7850d8a4614f3cdde357dd343c8d8f9950` |
| fingerprint for `out` = 32 bytes of `0x01` | `SHA256:L+bWioH06wmueLIPUKKEEwxMe/mwUfUtZSqzIhZj/o0` |
| `ξ` for `out` = the bytes `0x00` to `0x1f` | `d0bd5e2be812ad1310006af9ca37f25ac1fd594be9dc2bf58761bd2beafe8695` |
| Ed25519 seed for `out` = the bytes `0x00` to `0x1f` | `f57de0279b8ea85aed6e3eeac68a773013f3b7b0dd70d5d941e977a28f7d686b` |
| fingerprint for `out` = the bytes `0x00` to `0x1f` | `SHA256:b5N1ivv9p0/BbwJPbGXshEoSMzkeRolMdBhEr/cZCBY` |

## alternatives considered

- **HKDF to 32 bytes, then `SHAKE256(seed, 64)`** (the plan before this
  brief). It claimed this is how OpenSSH makes its keys; it isn't, OpenSSH
  draws two seeds. A second primitive for the same job as HKDF-Expand,
  with nothing gained.
- **Two HKDF expansions with their own `info`** (one per component). The
  same separation as one expansion of two blocks, whose blocks are jointly
  pseudorandom under HKDF's usual assumptions, with two more labels to keep
  fixed.
- **The algorithm only in HKDF's `info`** (this brief's first proposal).
  Sufficient cryptographically, but a recovery's id can be chosen, and then
  both key types of one id share `out`: exposing it exposes both, though
  their seeds are independent. Adopted as well as, not instead of, the
  algorithm in the salt.
- **The ML-DSA half from the Ed25519 key's seed** (one derivation for both
  types). Rejected: the two keys of one id would be linked by
  construction, and a compromise of one would be a compromise of the
  other.

## what this does and doesn't protect against

- **Classically**, the key is as strong as its weaker requirement of:
  Ed25519 (or ML-DSA-44) against forgery, `CredRandom` staying on the
  security key, HMAC-SHA-256 and HKDF-SHA-256 as PRFs.
- **Against a quantum adversary**, the composite signature resists forgery
  as long as ML-DSA-44 holds, both component signatures are required, and
  the derivation of the shared seed stays secure. That is post-quantum
  security of the SSH signature, not end-to-end post-quantum protection:
  - **`out` crosses USB** encrypted under a key agreed with ECDH on P-256
    (CTAP's PIN/UV auth protocol, which also encrypts the salt, and for a
    typed PIN the first 16 bytes of its SHA-256, exchanged for a token). A
    recording of that traffic, broken later with a quantum computer, gives
    `out` and with it the private key, and the PIN hash, from which a short
    PIN follows. skagent accepts this for keys not bound to a machine
    ([`../ssh-derived.md`](../ssh-derived.md), USB); per-host keys mix a
    value from the machine's TPM into the HKDF salt that never crosses USB
    (on a discrete TPM it crosses the TPM's bus, in a session salted with
    P-256 too: a recording of both buses then has the key).
  - **The checks of the answer are classical:** the credential's own
    assertions are Ed25519.
- **A relay on USB that reads `out` has the key.** The checks above may
  then refuse the answer, which keeps the agent from using or caching it,
  but they can't undo the disclosure. They also need public keys known from
  before: when a key is made, or recovered from a descriptor alone, there
  is nothing to compare with, and a relay present then goes unnoticed. A
  relay that only reads the PIN isn't noticed either.
- **Whoever reads the agent's memory** while a key is derived or held has
  the key, as with any software key.

## review

The construction was reviewed once. The reviewer reproduced the test
vectors, inspected OpenSSH 10.6p1 and the pinned Rust dependencies, and
verified signatures made with the construction with stock OpenSSH.

- **Verdict:** sound. Keep the single expansion, the order of the seeds and
  hedged signing.
- **Changed:** the algorithm in the authenticator's salt as well as in
  HKDF's `info` (above).
- **Fixed in the code:** `ed25519-dalek`'s `zeroize` feature, off in the
  agent's build, which affected `ssh-ed25519` keys too.
- **Corrected here:** what is wiped for certain and what isn't, that
  detecting a relay isn't confidentiality, the post-quantum claim, and
  what of the PIN crosses USB.
- **Answers:** one expansion is fine (its blocks are jointly pseudorandom);
  keep the empty extraction salt (RFC 5869 3.3 allows skipping extraction,
  with little gain); a KDF-derived `ξ` is acceptable outside FIPS
  compliance, given a strong authenticator secret; hedged signing with RNG
  failures propagated; the labels are good, fixed for good.
- **For the implementation:** a key line is 1848 bytes before its comment,
  more than the 1024 bytes `skagent ssh recover` takes today.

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
