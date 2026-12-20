# brief: per-host SSH keys, as reviewed

What decides a per-host key's public key, as a review checked it in
December 2026 before the first per-host key existed on real hardware. From
the first key on, nothing here may change: another label, template or
policy is another key, and the user's servers don't know it. The design is
in [`../ssh-derived.md`](../ssh-derived.md) (per-host keys, PCR 7); this
records the values and what the review found.

## the construction

```text
K    = the TPM's HMAC key: a keyed-hash primary key of the owner hierarchy
s    = HMAC_K("skagent/ssh/v1/<mode>/salt/<policy>/[<type>/]" ‖ hex(id))
m    = HMAC_K("skagent/ssh/v1/<mode>/mix/<policy>/[<type>/]" ‖ hex(id))
out  = hmac-secret(s)                       the security key's answer
seed = HKDF-SHA-256(ikm = out, salt = m, info = "skagent/ssh/v1/<type>")
```

- `<mode>` is `host` (bound to the Secure Boot state) or `host-any-boot`
  (`derived::HOST_PREFIXES`, `HOST_ANY_BOOT_PREFIXES`). `<policy>`, `<type>`
  and the 16-byte random id are those of every derived key
  ([`mldsa-derivation.md`](mldsa-derivation.md)); `<type>/` is left out for
  `ssh-ed25519`.
- `s` crosses USB; `m` doesn't. Either alone keeps the key: with `m`
  unknown, HKDF-Extract is a PRF keyed by `m`, and a recording or a relay
  that has `out` has nothing; with `m` known (someone asked the TPM) it is
  HKDF over a secret 256-bit `out`, which takes the security key, its PIN
  and a touch. No dual-PRF assumption is needed.
- The labels are unambiguous: modes, policies and types are closed sets
  without `/`, no type is 32 hex digits, and the id is fixed-length
  lowercase hex. Portable keys' salts are `SHA-256(label)`, per-host ones
  `HMAC_K(label)`: different functions, so equal strings couldn't collide.
- The HKDF `info` is the portable keys' own: the non-empty salt separates
  them, and the purpose and length are the same.
- No user and no credential in the labels: another user who may open the
  TPM could compute any label anyway, and `out` differs per credential.

## the TPM key

`skagent_tpm::hmac_template`, pinned byte for byte in
`crates/skagent-tpm/tests/swtpm.rs`:

| | any boot (`HMAC_TEMPLATE`) | bound to the boot state (`BOOT_TEMPLATE`) |
| --- | --- | --- |
| type, nameAlg | `KEYEDHASH`, SHA-256 | the same |
| attributes | `00040472`: fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, noDA, sign | `00040432`: the same without userWithAuth |
| authPolicy | empty | `TPM2_PolicyPCR` on the PCR's value when the key was made |
| scheme | HMAC, SHA-256 | the same |
| unique | `SHA-256("skagent/ssh/v1/host/key")` = `892e3154…9a02ed041` | the same |

- `sensitiveDataOrigin` makes the key a function of the owner seed and the
  template, so it is the same in every boot and another after
  `TPM2_Clear`.
- `noDA`: with userWithAuth and an empty authValue, a program trying a
  wrong password would otherwise count toward the TPM's lockout.
- Without userWithAuth the key is used through a policy session alone,
  restarted and satisfied before each HMAC; a password session is
  refused.
- adminWithPolicy stays off: the ADMIN role reveals nothing of the key.
- `unique` is the same for both modes; `authPolicy` and userWithAuth make
  them two keys, and the mode in the labels makes them two again.

## the policy

```text
policy = SHA-256(0³² ‖ TPM_CC_PolicyPCR (0000017f)
                 ‖ TPML_PCR_SELECTION (00000001 000b 03 <bitmap>)
                 ‖ SHA-256(PCR value))
```

PCR 7 on the SHA-256 bank, a selection of three octets
(`SELECT` in `skagent-tpm`; PCR 7 is `800000`). For PCR 7 holding 32 zero bytes
it is `8b5682d8…40130a8b` (`BOOT_POLICY`), computed as the TPM does (a
trial session agrees). The tests bind to PCR 16 instead, which the
selection holds as `000001`. The value is part of the key's template,
which is unavoidable for a primary key and harmless: making the old
template needs no policy, using it does. The TPM refuses a key of another
state itself (`TPM_RC_VALUE`, `TPM_RC_POLICY_FAIL`), whatever the agent
checks first.

## the session

A salted HMAC session (a P-256 primary key, AES-128-CFB, parameter
encryption both ways) authorizes the owner for `CreatePrimary` and, for a
key of any boot, the HMAC; for a key bound to the boot state a second
salted policy session. A passive listener on the TPM's bus learns nothing
until P-256 falls. The salt key isn't checked against an endorsement key,
so a device answering in the TPM's place isn't kept out.

## test vectors

`crates/skagent/tests/derived.rs` pins `s` and `m` under the stand-in's
TPM key for a `touch` key and an `unlocked` post-quantum key with the id of
16 zero bytes (`HOST_TOUCH_ZERO`, `HOST_UNLOCKED_POST_QUANTUM_ZERO`), and the
seeds for an answer of 32 bytes of 1 (`HOST_SEED_FOR_ANSWER_ONE`,
`HOST_POST_QUANTUM_FOR_ANSWER_ONE`). The review reproduced them, both
templates and the policy with Python from the documented labels and
structures; the any-boot labels are pinned as strings
(`each_per_host_mode_asks_the_tpm_for_its_own`).

## the review

Sound: keep the labels, the construction, both templates and the policy.
Its findings were about what the words promise (PCR 7 tells apart who
signed the boot, not which system booted; what changes it; the TPM's bus
and P-256; other users of the TPM), hardening (the selection's size, a PCR
nothing was measured into), bookkeeping (which PCR a boot state is of,
configured per-host keys, a recovery's words, tss-esapi's log, the
descriptor's room) and a test of the TPM's own refusal, all since dealt
with. The names `host`, `host-any-boot` and `unlocked-detached` stay;
`--host-any-boot` is the flag's name.

Decided after review: both boot policies are named explicitly. The `host`
mode is now selected by `--host-secure-boot`, not `--host`. No labels,
templates, policies or descriptors change. See [the decision and evidence](../research/boot-policy.md).
