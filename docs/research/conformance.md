# Checking a FIDO2 profile against the virtual key

`nix run .#fido-check` runs the **same** checks on an explicitly selected
dedicated test device as `checks.vm-fido-check` runs on a virtual one. The
VM never takes a physical device. No physical run is implied by a green VM.
See [test-key.md](test-key.md) for known differences and
[fido-pq.md](fido-pq.md) for the evidence collected so far.

## Safety and preparation

Use a disposable test account or lab system and an otherwise empty test
key with a known PIN. Never use your daily key, production state or an
unattended machine. Stop other agents and socket units and keep other
security keys disconnected throughout. Don't set protocol debugging, shell
tracing, a PIN in the environment or an automatic prompt responder. Use a
separate terminal for the agent, with the same binaries and user as the
runner. A path is not a trusted device identity; watch the key in person.

The runner **doesn't provision**. Only if preparing a new, empty test
fixture, outside the test, in an isolated account:

```sh
# In both terminals (from the checkout):
nix shell . .#fido-check
export SKAGENT_INSTANCE=conformance
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/skagent/conformance/ssh.sock"
# First terminal, with pinentry available:
skagent serve
```

```sh
# Second terminal. Inspect the sole device and its retry headroom first.
skagent devices
# ONCE on an empty test key only. These commands create credentials!
ssh-keygen -t ed25519-sk -O resident -O verify-required \
  -O application=ssh:skagent-check -f ./check-sk
skagent load  # approve pairing
skagent ssh new --type mldsa44-ed25519 --create-credential > check.pub
skagent status
```

Keep this exact fixture for repeat tests: one resident SSH key, pairing and
one verified portable touch-policy derived SSH key. No other credentials,
policies, aliases or grants. Don't rerun enrollment on an existing fixture.
Stop the setup agent, restart with `skagent serve --no-pairing` to disable
new pairing creation (existing proof is still required). Use pinentry, not
the retry popup. Stop immediately on any PIN error; don't try another PIN.
`fido2-token -I` reads the retry counter before and after the exercise; the
runner requires at least four retries and never deliberately reduces them.

## Exercise and compare

```sh
skagent devices
# Substitute the device path shown. Confirm the full path when asked.
skagent-fido-check run --manual /dev/hidrawN > physical.json
# Run separately, from the checkout, without any hardware access:
nix build .#checks.x86_64-linux.vm-fido-check
skagent-fido-check compare result/report.json physical.json
```

The fixture's agent must be the same build the runner uses. Only enter the
PIN at the **agent** prompt, never into the test command. On `--manual`,
follow the instructions to cancel a blinking request, let one time out and
unplug/reinsert the same key. `skagent devices` in a third terminal can
show the new path. Omit `--manual` to skip these three scenarios. Run the
comparison only on complete reports; check both exit statuses. Failures
before the fixture is verified produce no profile. Later failures stop at
the first failed scenario, without replaying it.

- Firmware and capability differences are reported separately from common
  behavior. Missing versions or algorithms aren't proof of lack of support.
- Resident discovery requires PIN-authenticated enumeration of the same key.
  Stock `ssh-keygen` verifies the native SSHSIG **before** its signed UP/UV
  flags are checked. Two independent derivations must sign for the previously
  enrolled public key, and both signatures must verify. This isn't a claim
  that a derived SSHSIG has flags. See [the earlier extension checks](hmac-secret.md)
  for salt separation and `credProtect`, and `vm-signing` for sshd policy.
- A cancelled or timed-out request must give no signature, and the next
  request must work. Timing is an observation, not an exact comparison.
  Replug must preserve the pairing, not the cached PIN. The retry count may
  rise after a successful PIN, never fall. `vm-popup` and `vm-plugging` cover
  replacement, temporary and persistent PIN blocks and cancellation races
  separately. `vm-fido-check` also verifies that a fresh agent with
  `--no-pairing` recognizes the fixture and that the runner stops at three
  remaining tries without asking for a PIN.
- `pass`, `fail`, `unsupported` and `not-run` aren't interchangeable. A
  skipped observation isn't counted as a match. Deliberate lockout is never
  performed by this runner. `lockout: not-run` is the expected result even
  when the separate virtual-only block test passes. A missing prerequisite
  stops the test; don't
  enroll more keys in response. Reports omit serials, credential IDs, PINs,
  fingerprints, raw traffic and user data. Firmware profiles may still be
  identifying; review before sharing.

On completion or interruption run `skagent forget` in the test instance,
stop the test agent and secure the test account and files. The runner
creates no persistent device credentials to remove; the fixture remains,
including after an interrupted run. Don't delete credentials by RP name or
reset the key. If setup was interrupted, inventory it manually before doing
anything further.
