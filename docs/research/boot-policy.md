# Choosing a boot policy for derived SSH keys

**Decision:** portable unless the user chooses `--host-secure-boot` or
`--host-any-boot`. Retire `--host` with a diagnostic pointing to the former,
not an automatic spelling suggestion for the latter. Keep both [reviewed
constructions](../briefs/per-host-derivation.md) byte for byte.

Both host modes give the server a separate identity to authorize or revoke
for each machine. Both keep one derivation input off USB. Only the former
asks the TPM to enforce a particular measured state. That extra restriction
can be valuable, but it couples every key made in that state, including
ones on different authenticators, to the same updates. Neither mode survives
a TPM clear. Don't rely on either without testing an independent login.

## Why not infer a choice from the boot loader?

A single measurement can't answer either “what else could boot like this?”
or “how often will it change?”. The [Linux TPM PCR registry](https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/)
describes PCR 7 as Secure Boot policy, not the software image. [Shim's
measurement list](https://github.com/rhboot/shim/blob/0160cf530cbbf0b700698fb06ac3bb2549728f94/README.tpm)
distinguishes certificates used during verification, SBAT and MokSBState
in PCR 7 from the MOK lists in PCR 14. Even when a boot loader's authority
is recognizable, it doesn't establish who controls all signing keys, which
other images they sign, or what measurements follow it.

A self-signed install can distinguish a vendor image **and** still receive
Secure Boot updates. [Lanzaboote's installation guide](https://github.com/nix-community/lanzaboote/blob/0600f629bf7ab7443b78f9bef39060cc8de61ce5/docs/getting-started/enable-secure-boot.md#enroll-keys)
uses `sbctl enroll-keys --microsoft`. Don't remove trust anchors or postpone
revocations to keep an SSH key working. Conversely, enrollment of a vendor
certificate does not by itself predict the timing of any updates.

Disk unlock defaults aren't an argument for literal PCR 7. [systemd 258](https://github.com/systemd/systemd/blob/v258/NEWS#L65-L77)
stopped selecting the current PCR 7 by default precisely because the policy
changes. [BitLocker's UEFI profile](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/configure#configure-tpm-platform-validation-profile-for-native-uefi-firmware-configurations)
uses PCRs 7 and 11 when supported, with separate recovery arrangements.

## Checking real boots

Run `skagent ssh check-host` as the user of the agent. It reads local
`ssh.toml`, not a running agent's view. It checks access to `/dev/tpmrm0`,
reads UEFI's `SecureBoot` and `/sys/class/tpm/tpm0/pcr-sha256/7`, and checks
whether the firmware log can be opened. No TPM commands, PIN, touch, or
changes to state. Compare the public PCR hex across boots locally. The
output can identify a machine's configuration, key fingerprints and comments;
keep it and the firmware log private when sharing results.

- Compare two ordinary cold boots first. Note firmware version, boot chain,
  attached hardware, and enabled/disabled/unknown separately from PCR 7.
- On a test machine compare the normal docked and undocked arrangements,
  and an ordinary signed system update. A difference is an observation for
  that platform, not a rule for all docks or kernels.
- Where already authorized and supported, compare the installed system and
  a distribution's live environment on the same hardware, without changing
  enrollment. No authenticator or access to the installed disk is needed.
  Record whether the paths use shim or owner-signed images.
- Before and after a normally scheduled Secure Boot database or firmware
  update, compare again. Have working independent access first. Don't
  clear the TPM, remove certificates or roll back updates for this test.
- If available, use systemd's `systemd-pcrlock log` to compare PCR 7 events
  and the replayed state with the TPM reading. Record missing or incomplete
  evidence as unknown. Do not grant the agent elevated access to inspect it.

**Evidence so far:** on the development host UEFI reported disabled (also
`bootctl status`: setup mode), while the kernel exposed a nonzero SHA-256
PCR 7. TPM device access and the firmware event log were unavailable to
this user. This confirms why neither nonzero nor unreadable means enabled.
The VM tests control PCR 16 and test instrumented EFI inputs; they do not
answer the hardware comparisons above. A real Secure Boot deployment, live
image, dock and update comparison remain outstanding.

## Managed policies

**Investigate separately; no automatic migration or policy management by
the agent.** [Lanzaboote already integrates measured boot](https://github.com/nix-community/lanzaboote/blob/0600f629bf7ab7443b78f9bef39060cc8de61ce5/docs/how-to-guides/enable-measured-boot.md).
Its [install hook](https://github.com/nix-community/lanzaboote/blob/0600f629bf7ab7443b78f9bef39060cc8de61ce5/nix/modules/lanzaboote.nix#L40-L94)
can regenerate a system policy for NixOS generations. This is worth testing
before building a separate updater. It is not a guarantee of coordination
with every firmware or `dbx` update.

[systemd-pcrlock 262](https://github.com/systemd/systemd/blob/v262/man/systemd-pcrlock.xml)
is experimental. It predicts states from matched event records and component
variants, stores a policy in a TPM NV index and uses `PolicyAuthorizeNV`.
It requires TPM 2.0 1.38 or newer with that command. An unrecognized or
inconsistent measurement can omit a requested PCR from the policy; `--strict=yes`
(new in 262, off by default) makes missing requested coverage an error.
Strict prediction alone doesn't guarantee what a future policy will cover.

A future opt-in mode would trust the **system policy maintainer**, not just
one observed state. Before shipping it:

1. Specify the trusted authority, policy identity, required measurements,
   update permissions and recovery process. Identify what the TPM enforces
   independently of agent checks. Don't give a user agent write access to
   the system's policy or its recovery PIN.
2. Test a managed NixOS generation transition, interrupted update, changed
   firmware and revocation update separately. Verify continuity of the SSH
   public key across authorized transitions and refusal outside policy.
3. Test missing or reduced coverage, stale metadata, NV removal/replacement,
   unsupported hardware and TPM reset. Fail explicitly without falling back
   to either current mode. Preserve an independent administrative login.
4. Review a new descriptor mode, labels and TPM template independently.
   Changing authorization of a literal `host` key in place isn't an upgrade:
   its policy is already part of the key's identity.
