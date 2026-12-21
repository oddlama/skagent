# The virtual test key (`skagent-testkey`)

`crates/skagent-testkey` runs soft-fido2 0.17 as a uhid FIDO2 device inside the NixOS VM tests. Findings from making it behave like a YubiKey towards OpenSSH 10.6p1.

## license

- soft-fido2's README says GPL-3.0, but the `LICENSE` file shipped in the crates is the **AGPL-3.0** text, and `Cargo.toml` only points at that file. Treat it as AGPL-3.0.
- Consequence: only `skagent-testkey` depends on it. It's test-only, never a dependency of `skagent` or `skagent-secret`, and the agent binary doesn't link it.

## what works against stock OpenSSH (`checks.vm-testkey`)

- `fido2-token -L/-I` lists the device with `credProtect`, `rk`, `clientPin` and `eddsa`.
- `ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:example`: enrolls with credProtect 3 (`UV_REQUIRED`) after the PIN prompt, with exactly one touch.
- `ssh-keygen -Y sign` with the stub needs the PIN plus one touch, and `-Y verify` accepts the signature.
- A wrong PIN fails the signature and costs a retry (8 → 7, visible in `fido2-token -I`).
- Stock `ssh-agent` with that key asks askpass for the PIN on **every** signature (two signatures, two prompts). That's the behavior skagent exists to fix, reproduced as a baseline.

## deviations from a YubiKey, and what the test key does about them

### PIN token counts as touch

soft-fido2 sets "user present" whenever a PIN token is valid within its usage window (`get_user_present_flag_value` in `make_credential.rs`), and then never calls `request_up`. A YubiKey asks for a touch even after a PIN, and CTAP 2.1 only lets tokens from built-in verification imply presence.

The test key therefore decides about touch itself, in front of soft-fido2 (`src/ctap.rs`):

- `makeCredential`, and `getAssertion` unless its `up` option is `false`, need a touch.
- The touch is asked for **after** the request succeeded, since a YubiKey rejects invalid requests (missing PIN, unknown credential) without blinking. OpenSSH's enrollment first tries without a PIN and retries with it; a touch before running would have counted two touches for one enrollment.
- If the touch is refused or times out, the response is replaced by `CTAP2_ERR_OPERATION_DENIED`, and credentials the request created are removed again. One code for both, as CTAP has it and as a YubiKey 5.8 answers when nobody touches it (see [`hmac-secret.md`](hmac-secret.md)).
- soft-fido2's own `request_up` callback always accepts.
- **The flag stays set without a touch.** A `getAssertion` with `up=false` and a PIN token gets the user-present flag from soft-fido2 all the same (`get_assertion.rs`, step 7: the token counts as presence). A YubiKey answers it with the flag clear, which is what sshd refuses without `no-touch-required`. The flag is in the signed authenticator data, so the test key can't clear it. VM tests of keys that sign without a touch (`vm-signing`) count the touches the key was asked for instead; sshd refusing such a signature is checked with a real key only.

Every touch request is logged as `touch requested`, so tests count touches in the journal. `--touch auto|deny|file` selects the policy; `file` waits for a trigger file and consumes it, one file per touch. It gives up after `--touch-timeout` seconds (default 10) and answers `OPERATION_DENIED`, like a key that stops blinking; the multi-key VM test uses a 1 s key to check that selection survives a key giving up.

### touch selection and cancellation

libfido2 1.17's `src/touch.c` implements touch-begin/status with a dummy `makeCredential` carrying an empty `pinUvAuthParam` (not `authenticatorSelection`). CTAP requires touch before rejecting that empty parameter. The test key handles it before soft-fido2: request `select` touch, then return `PIN_AUTH_INVALID` without checking a PIN, changing retries or creating a credential. libfido2 recognizes that status as a successful selection.

While a request waits for a touch, the test key keeps reading its uhid device: `CTAPHID_CANCEL` ends the wait with `KEEPALIVE_CANCEL` (`outcome=Cancelled` in the journal), and anything else is answered with `CHANNEL_BUSY`, like a busy YubiKey. The key serves one request at a time, so a cancel on any channel counts. That lets the VM tests check that revocation, hangups and dropped selection probes reach the key promptly. Whether a real YubiKey reacts the same way still needs a hardware run.

### a replug is a power-up

A real key that refused three wrong PINs in a row (`PIN_AUTH_BLOCKED`) takes PINs again once it was unplugged and plugged back in: the count in a row lives in RAM, the tries left (`pinRetries`) persist. soft-fido2 0.17 keeps the count in a private field of its authenticator (`pin_consecutive_failures`) and offers no way to clear it alone; `set_pin` would also refill the tries. So the test key keeps its PIN state in memory (`PinStorageCallbacks`), and when `--unplugged-file` goes it builds a new authenticator on the same credentials that loads that state: the tries left as they were, the count in a row at zero. Until the first PIN attempt nothing is saved yet, and the new authenticator takes the PIN from the command line as the first did. A restart of the process still starts with all tries.

### Refusing a pairing proof

`--deny-pairing-file` makes the virtual key answer a silent assertion of `skagent:pairing` with `OPERATION_DENIED` while that file exists. It doesn't unplug, change credentials or touch the PIN state. This distinguishes a cached placement from authorization on the current handle. An error during placement is retryable; an error at the PIN boundary must end the attempt. `vm-popup` also puts two copies of one fixture on the bus to test ambiguity. The SSH and age recovery tests use independent fixtures, not copies.

### credential management listing workaround

soft-fido2 0.17's `enumerateCredentialsBegin/GetNextCredential` responses carry user and credential id, but not `publicKey` (0x08) or `credProtect` (0x0A), although both keys are defined in `credential_management.rs`. libfido2 then reports key type 0, and OpenSSH skips the credential:

```
read_rks: ... user "openssh" uidlen 32 slot 0: type 0 flags 0x00 prot 0x00
read_rks: unsupported key type 0
No keys to download
```

`src/catalog.rs` now captures the public COSE key from each successfully touched enrollment's authenticator data. After soft-fido2 authorizes enumeration, the wrapper supplements successful begin/next replies with that public key and the stored credProtect policy. Error replies are untouched, and no private key is accessed. Integer map keys must be sorted: appending publicKey (8) after totalCredentials (9) makes libfido2 reject the response as invalid CBOR.

`checks.vm-testkey` verifies stock `ssh-keygen -K`, public-key equality, signing with the recovered stub, and `ssh-add -K`. `checks.vm-loading` covers multiple credentials per RP, multiple RPs, skipped ECDSA keys, empty devices and separate PINs on two devices.

### hmac-secret

soft-fido2 computes the hmac-secret extension, but differs from a YubiKey in two ways ([`hmac-secret.md`](hmac-secret.md)), and the test key covers both in front of it (`src/ctap.rs`):

- **It doesn't list the extension.** `get_info.rs` only ever lists `credProtect`, whatever the configuration says. The test key adds `hmac-secret` to successful `authenticatorGetInfo` responses.
- **It answers without a touch.** A `getAssertion` with the extension and `up=false` gets `CTAP2_ERR_UP_REQUIRED` from the test key and never reaches soft-fido2. That is the status both YubiKeys we checked return.

It keeps one `cred_random` per credential, where CTAP 2.1 has one for requests with user verification and one for those without. Credentials with credProtect 3 can't be used without the PIN, so they never see the difference.

`checks.vm-testkey` runs the check that was run against the real keys, `hmac-secret-check.sh`, and compares its answers and the touches it took.

`checks.vm-fido-check` runs the [shared conformance scenarios](conformance.md) on a dedicated fixture, including verified UP/UV flags for an ordinary assertion, cancellation, timeout and replug. This doesn't test the `up=false` behavior above. Compare normalized observations, not raw signatures, paths or model names. The driver deliberately alters a derivation count and requires the comparison to fail.

### PIN

`Authenticator::set_pin_hash(sha256(pin))` presets the PIN for the next authenticator created, so the key starts with a known PIN (`--pin` / `SKAGENT_TESTKEY_PIN`). The default budget is eight. `--pin-retries` sets the virtual fixture's maximum (1–8), not the budget of a physical key. A restart resets the PIN state, even with `--state-file`; a replug does not. `vm-popup` uses a one-try fixture to observe `PIN_BLOCKED` after one simulated typo, then verifies that zero tries survive reinsertion. This differs from the temporary block above. `vm-fido-check` starts a fixture at three and requires the runner to refuse it without asking for the PIN or using a try.
