# Review brief: derived ssh-mldsa87-p384 keys

**Experimental. Independent cryptographic review is outstanding.** Keep
real enrollment and production authorization on hold pending review. The
separate OpenSSL vectors are a correctness check, not a review. The stock
10.6p1 client does not support this type. `vm-ssh-mldsa87` pins upstream
[2998435b4271ef9941e63ebb1d8b258af2939ef2](../../nix/tests/openssh-pq.nix)
for ssh, sshd, ssh-add and ssh-keygen, without changing the shipped client.
Check `ssh -Q key` for `ssh-mldsa87-p384` and verify server policy separately.

## Definition to review

`skagent ssh new --type mldsa87-p384` uses the existing `skagent:ssh`
credential. Its public line includes this recovery descriptor:

```
skagent:v1:<mode>:<policy>:mldsa87-p384:<id>
```

`id` is the lower-case hex of a random 16-byte identifier. The suffix
`<policy>/mldsa87-p384/<id>` is ASCII without a terminator. Policy is
`touch`, `unlocked` or `unlocked-detached`.

- `portable`: SHA-256 of `skagent/ssh/v1/` followed by the suffix is the
  authenticator salt. No TPM mix.
- `host` and `host-any-boot`: use [the existing templates and boot policy](per-host-derivation.md).
  The two TPM HMAC inputs are `skagent/ssh/v1/<mode>/salt/` and
  `skagent/ssh/v1/<mode>/mix/`, each followed by the suffix. The first
  result is the authenticator salt, the second is the HKDF salt.
- Request a verified, user-present `hmac-secret` answer, check the
  credential's signature and derive with HKDF-SHA-256: IKM is the 32-byte
  answer, salt is absent or the 32-byte TPM mix, info is exactly
  `skagent/ssh/v1/mldsa87-p384`, output length 80. As with the [44 key](mldsa-derivation.md),
  expansion doesn't add entropy. No change to other labels or descriptors.
- Bytes 0–31 seed ML-DSA-87. Bytes 32–79 are one fixed-width big-endian
  P-384 scalar, validated by `p384::SecretKey::from_slice`. If invalid,
  fail this descriptor: no modular reduction, padding, random replacement
  or fallback. A failed creation records no key; an existing credential
  can still be used with a new descriptor. Recovery never changes the ID.
- `ssh-key` 0.7.0 constructs the composite and signs with
  `try_sign_with_rng` and `getrandom::SysRng` (hedged ML-DSA); propagate
  failures. Verify both components. The 80 bytes are an internal seed,
  **not** an OpenSSH private-key encoding. Both private components exist
  on the host, never sent to sshd. No claim of on-device PQ signing or
  server-verifiable presence. [Transport limits](../research/fido-pq.md).

The seed stays in `SecretBuffer` for the request, an approved batch or an
unlock. HKDF scratch is `Zeroizing`; `ssh-key` wraps its ML-DSA seed in
`Zeroizing`, and compile-time checks cover ML-DSA keys and P-384 secret
and signing keys. Short-lived library temporaries and compiler copies are
not guaranteed locked or wiped. Check the trusted public key before signing
or keeping a seed. No private import/export.

## Evidence and open review

[`tests/derived.rs`](../../crates/skagent/tests/derived.rs) pins nine SSH
fingerprints computed using Python HMAC and OpenSSL 3.5.9, with test-only
inputs (zero id, 32 bytes of `0x01` for CredRandom, the test TPM stand-in).
The test derives and verifies fresh signatures for each mode and policy.
Review domain separation, the fixed-width validation/failure rule,
zeroization and interoperability independently before first real enrollment.

The SSH public blob is 2,717 bytes; a longest line with a 256-byte user
comment is 3,987 bytes before newline. Recovery and unlock allow 4,096.
The 224 KiB derived listing, 256 KiB agent reply and 256 historical records
are different limits. A server may drop comments: keep the complete line.
An older agent that can't read this type must leave `ssh.toml` alone.
Back up before upgrading; don't run an older agent on mixed state. Use an
independent instance for older software, not a hand-edited downgrade.
