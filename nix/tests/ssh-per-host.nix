# Per-host derived SSH keys, end to end with swtpm: two machines, each with
# a TPM of its own, and one virtual security key, whose state is copied
# from the first to the second. `skagent ssh new --host-secure-boot` uses
# this machine's TPM: stock ssh logs in with them, an unlocked one holds
# its seed, and the TPM gives the same keys after a restart. On the other
# machine the same security key recovers the portable key but neither
# per-host key. Nothing is asked of the security key with TSS2_LOG set or
# without access to the TPM, and a cleared TPM gives other keys.
#
# The VMs have no Secure Boot: the agents bind `--host-secure-boot` keys to the
# resettable PCR 16 instead of PCR 7 (`--tpm-boot-pcr-for-tests`), which the
# test extends to stand for another boot. Then such a key is refused before
# anything is asked, and a key of `--host-any-boot` goes on. An
# agent without the override refuses when it can't verify Secure Boot.
#
# Per-host derived keys on two machines with swtpm
# (`virtualisation.tpm.enable`, alice in `tss`) and one virtual key, its
# `--state-file` copied through `/tmp/shared`: `skagent ssh new
# --host-secure-boot`, logins, an unlocked post-quantum per-host key, the same
# keys after a restart, `TSS2_LOG` and a closed `/dev/tpmrm0` refusing with
# nothing asked, the second machine recovering the portable key but neither
# per-host key, a cleared TPM (`tpm2_clear`) refusing the old key after its
# touch, saying why, and making new ones. Its agents bind `host` keys to PCR
# 16 (`--tpm-boot-pcr-for-tests 16`), which `tpm2_pcrextend` changes to stand
# for another boot: the key refused with no PIN or touch, in the log and the
# popup (`boot-state-changed`), a key of `--host-any-boot` (warned about) and
# a portable one going on, the key back after `tpm2_pcrreset`; an agent
# without the override makes no `host` key with missing EFI data, and `skagent
# new` (driven by `pty-keys`) warns and goes back for both modes (a synthetic
# EFI variable for the wizard only), explains denied access when the device
# exists, and names the hardware needed for recovery. `skagent ssh check-host` reads local
# observations and compares `ssh.toml` without the agent.
{
  pkgs,
  package,
  testkey,
}:
let
  common = import ./common.nix { inherit pkgs; };
  pin = "246810";
  socketDir = "/run/skagent-alice";
  socket = "${socketDir}/skagent/default/ssh.sock";
  controlSocket = "${socketDir}/skagent/default/control.sock";
  touchFile = "/run/testkey-touch";
  answerFile = "${socketDir}/pin";
  promptLog = "${socketDir}/prompts";
  # The virtual security key's credentials, which go from one machine to
  # the other.
  keyState = "/var/lib/testkey/key.cbor";
  # What alice's commands need to find the agent.
  environment = "XDG_RUNTIME_DIR=${socketDir} SSH_AUTH_SOCK=${socket}";
  machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      package
      testkey
      common.testAskpass
      common.fakePopup
      common.ptyKeys
      pkgs.libfido2
      pkgs.openssh
      pkgs.tpm2-tools
    ];
    virtualisation.tpm.enable = true;
    # /dev/tpmrm0 for the tss group.
    security.tpm2.enable = true;
    services.openssh.enable = true;
    security.polkit.enable = true;
    # A logind session for alice: PINs are only cached while lock and sleep
    # can be watched.
    services.getty.autologinUser = "alice";
    security.pam.services.login.rules.session.systemd.args = [ "type=wayland" ];
    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "tss" ];
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "skagent-ssh-per-host";

  nodes = {
    here = machine;
    there = machine;
  };

  testScript = ''
    import base64
    import json
    import re
    import shlex

    def alice(m: BaseMachine, command: str) -> tuple[int, str]:
        return m.execute(f"su - alice -c {shlex.quote('export ${environment}; ' + command)} 2>&1")

    def alice_ok(m: BaseMachine, command: str) -> str:
        status, out = alice(m, command)
        assert status == 0, f"{command!r} exited {status}: {out}"
        return out

    def journal(m: BaseMachine, unit: str) -> str:
        return m.succeed(f"journalctl -u {unit} --no-pager -o cat")

    def messages(m: BaseMachine, unit: str) -> str:
        # The journal without the time of day: its microseconds are six
        # digits, and now and then they spell a PIN.
        return re.sub(r"T\d\d:\d\d:\d\d\.\d+Z", "", journal(m, unit))

    def counts(m: BaseMachine) -> tuple[int, int]:
        prompted = m.succeed("cat ${promptLog} 2>/dev/null || true").count("Enter PIN")
        return (prompted, journal(m, "testkey").count("touch requested"))

    def touched(m: BaseMachine) -> None:
        """Touches the key once it asks, and waits until it took the touch."""
        m.succeed("touch ${touchFile}")
        m.wait_until_fails("test -e ${touchFile}", timeout=30)

    def touching(m: BaseMachine, command: str, count: int) -> tuple[int, str]:
        """Runs `command` as alice, touching the key `count` times, each once the key took the one before."""
        alice_ok(m, "rm -f ~/job.out ~/job.status")
        script = f"export ${environment}; {command} > ~/job.out 2>&1; echo $? > ~/job.status"
        m.succeed(f"su - alice -c {shlex.quote(script)} >/dev/null 2>&1 &")
        for _ in range(count):
            touched(m)
        m.wait_for_file("/home/alice/job.status")
        return int(m.succeed("cat /home/alice/job.status").strip()), m.succeed("cat /home/alice/job.out")

    def login_command(key: str) -> str:
        return (
            f"ssh -o IdentitiesOnly=yes -i ~/{key} -o StrictHostKeyChecking=accept-new"
            " -o BatchMode=yes localhost echo logged-in"
        )

    def logged_in(m: BaseMachine, key: str) -> None:
        """A login with the derived key in `key`, one touch offered."""
        m.succeed("touch ${touchFile}")
        status, out = alice(m, login_command(key))
        assert status == 0 and "logged-in" in out, out

    def quietly(m: BaseMachine, key: str) -> None:
        """A login with `key` that asks nothing: no PIN, no touch."""
        before = counts(m)
        status, out = alice(m, login_command(key))
        assert status == 0 and "logged-in" in out, out
        assert counts(m) == before, (before, counts(m))

    def start_key(m: BaseMachine) -> None:
        m.succeed(
            "systemd-run --unit testkey --setenv SKAGENT_TESTKEY_PIN=${pin}"
            " ${testkey}/bin/skagent-testkey --touch file --touch-file ${touchFile}"
            " --touch-timeout 3 --name 'test key one' --state-file ${keyState}"
        )
        m.wait_until_succeeds("fido2-token -L | grep -F 'test key one' >/dev/null")

    def start_agent(m: BaseMachine, unit: str, *setenv: str, popup: bool = False, test_pcr: bool = True) -> None:
        extra = "".join(f" --setenv {variable}" for variable in setenv)
        prompt = "--popup /run/current-system/sw/bin/fake-popup" if popup else "--askpass /run/current-system/sw/bin/test-askpass"
        # No Secure Boot in the VMs: PCR 16 stands for PCR 7.
        bound = " --tpm-boot-pcr-for-tests 16" if test_pcr else ""
        m.succeed(
            f"systemd-run --unit {unit} --uid alice{extra}"
            " --setenv SKAGENT_TEST_ANSWER_FILE=${answerFile}"
            " --setenv SKAGENT_TEST_ASKPASS_LOG=${promptLog}"
            " --setenv SKAGENT_TEST_POPUP_DIR=${socketDir}"
            f" --setenv XDG_RUNTIME_DIR=${socketDir} ${package}/bin/skagent serve --no-pairing --no-touch-notification {prompt}{bound}"
        )
        m.wait_for_file("${socket}")
        m.wait_for_file("${controlSocket}")
        retry(lambda _last_try: "machine sleeps (logind)" in journal(m, unit), timeout_seconds=10)

    def stop_agent(m: BaseMachine, unit: str) -> None:
        m.succeed(f"systemctl stop {unit}")
        m.wait_until_fails("test -e ${socket}")

    def made(m: BaseMachine, command: str, touches: int, pattern: str) -> str:
        status, out = touching(m, command, touches)
        assert status == 0, out
        # The line, among what the command said on stderr.
        lines = [printed for printed in out.splitlines() if re.fullmatch(pattern, printed)]
        assert len(lines) == 1, out
        return lines[0]

    def tpm(m: BaseMachine, command: str) -> str:
        return m.succeed(f"TPM2TOOLS_TCTI=device:/dev/tpmrm0 {command}")

    def measured(m: BaseMachine) -> None:
        """PCR 16 measures what PCR 7 does in a boot with Secure Boot: the state keys are made in."""
        tpm(m, "tpm2_pcrextend 16:sha256=" + "17" * 32)

    def another_boot(m: BaseMachine) -> None:
        """PCR 16 holds another value: what another Secure Boot state is to PCR 7."""
        tpm(m, "tpm2_pcrextend 16:sha256=" + "42" * 32)

    def boot_as_before(m: BaseMachine) -> None:
        tpm(m, "tpm2_pcrreset 16")
        measured(m)

    def key_bytes(line: str) -> bytes:
        return base64.b64decode(line.split()[1])

    host_touch = r"ssh-ed25519 AAAA\S+ skagent:v1:host:touch:[0-9a-f]{32}"
    any_boot_touch = r"ssh-ed25519 AAAA\S+ skagent:v1:host-any-boot:touch:[0-9a-f]{32}"
    units: dict[str, list[str]] = {"here": ["skagent"], "there": ["skagent"]}

    for m in [here, there]:
        m.wait_for_unit("multi-user.target")
        m.wait_until_succeeds("loginctl show-user alice -p Sessions --value | grep . >/dev/null")
        m.wait_for_file("/dev/tpmrm0")
        assert m.succeed("stat -c %G /dev/tpmrm0").strip() == "tss"
        m.succeed("install -d -m 0700 /var/lib/testkey")
        m.succeed("install -d -m 0700 -o alice -g users ${socketDir}")
        m.succeed("install -m 0600 -o alice -g users /dev/null ${answerFile}")
        m.succeed("echo ${pin} > ${answerFile}")
    here.wait_for_unit("sshd.service")
    start_key(here)
    start_agent(here, "skagent")

    with subtest("a boot PCR nothing was measured into binds no key, and nothing is asked"):
        # PCR 16 at its reset value, as PCR 7 where the firmware measures
        # nothing.
        before = counts(here)
        status, out = alice(here, "skagent ssh new --host-secure-boot --create-credential --comment unmeasured")
        assert status != 0 and "measured nothing into PCR 16" in out, out
        assert out.startswith("warning: This key needs this TPM") and "permanently" in out, out
        assert counts(here) == before, (before, counts(here))
        assert "measured nothing into PCR 16" in journal(here, "skagent")
        for m in [here, there]:
            measured(m)

    with subtest("a missing credential asks to add a flag, not to make a portable key"):
        before = counts(here)
        status, out = alice(here, "skagent ssh new --host-secure-boot --type mldsa44-ed25519")
        assert status != 0 and "repeat the same command with `--create-credential` added" in out, out
        assert "skagent ssh new --create-credential" not in out, out
        assert counts(here) == (before[0] + 1, before[1]), counts(here)

    with subtest("a per-host key takes the PIN and two touches, and its descriptor says so"):
        before = counts(here)
        status, out = touching(here, "skagent ssh new --host-secure-boot --create-credential --comment here", 2)
        assert status == 0 and out.startswith("warning: This key needs this TPM"), out
        assert "complete public key line" in out and "second authorized machine" in out, out
        assert "this TPM and the same Secure Boot state" in out and "recover elsewhere" not in out, out
        line = next(printed for printed in out.splitlines() if re.fullmatch(rf"{host_touch} here", printed))
        assert counts(here) == (before[0] + 1, before[1] + 2), (before, counts(here))
        alice_ok(here, f"echo {shlex.quote(line)} > ~/host.pub")
        portable = made(
            here, "skagent ssh new --comment portable", 1, r"ssh-ed25519 AAAA\S+ skagent:v1:portable:touch:[0-9a-f]{32} portable"
        )
        alice_ok(here, f"echo {shlex.quote(portable)} > ~/portable.pub")
        held = made(
            here,
            "skagent ssh new --host-secure-boot --type mldsa44-ed25519 --policy unlocked --comment held",
            1,
            r"ssh-mldsa44-ed25519 AAAA\S+ skagent:v1:host:unlocked:mldsa44-ed25519:[0-9a-f]{32} held",
        )
        alice_ok(here, f"echo {shlex.quote(held)} > ~/held.pub")
        alice_ok(here, "install -d -m 700 ~/.ssh && cat ~/host.pub ~/portable.pub ~/held.pub > ~/.ssh/authorized_keys")
        assert "skagent:v1:host:touch:" in alice_ok(here, "skagent ssh list")

    with subtest("a login with a per-host key takes a touch and the cached PIN"):
        before = counts(here)
        logged_in(here, "host.pub")
        assert counts(here) == (before[0], before[1] + 1), (before, counts(here))
        assert "signed with a derived key" in journal(here, "skagent")
        # tss-esapi's notes on the TPM's context aren't in the default log.
        assert "tss_esapi" not in journal(here, "skagent"), journal(here, "skagent")

    with subtest("an unlocked per-host key holds its seed, and signs logins without a touch"):
        alice_ok(here, "skagent forget")
        before = counts(here)
        logged_in(here, "held.pub")
        assert counts(here) == (before[0] + 1, before[1] + 1), (before, counts(here))
        assert "unlocked the key" in journal(here, "skagent")
        quietly(here, "held.pub")

    with subtest("after a restart the TPM gives the same keys"):
        stop_agent(here, "skagent")
        start_agent(here, "skagent-again")
        units["here"].append("skagent-again")
        before = counts(here)
        logged_in(here, "host.pub")
        assert counts(here) == (before[0] + 1, before[1] + 1), (before, counts(here))
        logged_in(here, "held.pub")

    with subtest("a key of any boot is asked for by name, and warned about every time"):
        before = counts(here)
        status, out = touching(here, "skagent ssh new --host-any-boot --comment anyboot", 1)
        assert status == 0, out
        assert out.startswith("warning: This key isn't bound to this machine's Secure Boot state"), out
        assert "separate portable backup if policy allows" in out, out
        any_boot = [printed for printed in out.splitlines() if re.fullmatch(rf"{any_boot_touch} anyboot", printed)]
        assert len(any_boot) == 1, out
        # Making a key asks for the PIN, cached or not.
        assert counts(here) == (before[0] + 1, before[1] + 1), (before, counts(here))
        alice_ok(here, f"echo {shlex.quote(any_boot[0])} > ~/anyboot.pub && cat ~/anyboot.pub >> ~/.ssh/authorized_keys")
        # Both PCR-bound keys are remembered with the boot state they were
        # made in, the one of any boot without.
        remembered = alice_ok(here, "cat ~/.local/state/skagent/default/ssh.toml")
        assert remembered.count("boot-state = ") == 2, remembered

    with subtest("in another boot state a key bound to it is refused before anything is asked"):
        alice_ok(here, "skagent forget")
        another_boot(here)
        before = counts(here)
        status, out = alice(here, login_command("host.pub"))
        assert status != 0 and "logged-in" not in out, out
        assert counts(here) == before, (before, counts(here))
        said = [line for line in journal(here, "skagent-again").splitlines() if "boot state changed since the key was made (PCR 16 holds another value)" in line]
        # The TPM answered: it isn't said to be one that couldn't be asked.
        assert said and not [line for line in said if "couldn't be asked" in line], said
        # The key of any boot, and a portable one, go on.
        logged_in(here, "anyboot.pub")
        logged_in(here, "portable.pub")
        # Booted as before: the same key again.
        boot_as_before(here)
        before = counts(here)
        logged_in(here, "host.pub")
        assert counts(here) == (before[0], before[1] + 1), (before, counts(here))
        stop_agent(here, "skagent-again")

    with subtest("check-host compares local records without the agent, a PIN or a touch"):
        before = counts(here)
        observed = alice_ok(here, "skagent ssh check-host")
        assert "TPM access: allowed" in observed and "Secure Boot: unknown" in observed, observed
        assert observed.count("test PCR (not compared)") == 2 and "any boot" in observed, observed
        assert "portable" not in observed and counts(here) == before, observed
        assert alice_ok(here, "cat ~/.local/state/skagent/default/ssh.toml") == remembered

    with subtest("missing EFI data prevents creation and fresh recovery, without recommending any boot"):
        state = "~/.local/state/skagent/default/ssh.toml"
        alice_ok(here, f"mv {state} ~/original.toml")
        start_agent(here, "skagent-no-override", test_pcr=False)
        units["here"].append("skagent-no-override")
        before = counts(here)
        for action in ["new --host-secure-boot --comment nothing", f"recover {shlex.quote(line)}"]:
            status, out = alice(here, f"skagent ssh {action}")
            assert status != 0 and "can't verify Secure Boot" in out, out
            assert "--host-any-boot" not in out and "Secure Boot is disabled" not in out, out
        assert "can't verify Secure Boot" in journal(here, "skagent-no-override")
        assert counts(here) == before, (before, counts(here))
        assert "ssh-ed25519" not in alice_ok(here, "skagent ssh list")
        stop_agent(here, "skagent-no-override")

    with subtest("the original machine checks a supplied or configured line, then remembers the identity"):
        fp = alice_ok(here, "ssh-keygen -lf ~/anyboot.pub").split()[1]
        config = f'[keys."{fp}"]\nderived = "{any_boot[0]}"\n'
        alice_ok(here, f"mkdir -p ~/.config/skagent; printf %s {shlex.quote(config)} > ~/.config/skagent/config.toml")
        start_agent(here, "skagent-recover")
        units["here"].append("skagent-recover")
        before = counts(here)
        different = " ".join(portable.split()[:2] + any_boot[0].split()[2:])
        status, out = alice(here, f"skagent ssh recover {shlex.quote(different)}")
        assert status != 0 and "public keys don't match" in out and counts(here) == before, out
        another_boot(here)
        status, out = touching(here, f"skagent ssh recover {shlex.quote(line)}", 1)
        assert status != 0 and "public keys don't match" in out, out
        assert line.split()[2] not in alice_ok(here, "skagent ssh list")
        boot_as_before(here)
        for original, argument in [(line, line), (any_boot[0], any_boot[0].split()[2])]:
            status, out = touching(here, f"skagent ssh recover {shlex.quote(argument)}", 1)
            assert status == 0 and original in out.splitlines(), out
        alice_ok(here, "ssh-add -d ~/host.pub")
        before = counts(here)
        assert alice_ok(here, f"skagent ssh recover {line.split()[2]} 2>/dev/null").strip() == line
        assert counts(here) == before, counts(here)
        stop_agent(here, "skagent-recover")
        alice_ok(here, f"rm ~/.config/skagent/config.toml; mv ~/original.toml {state}")

    with subtest("skagent new without Secure Boot offers a key of any boot, warns when it is chosen, and goes back"):
        start_agent(here, "skagent-wizard", test_pcr=False)
        units["here"].append("skagent-wizard")
        down = "\\x1b[B"
        answers = [
            ("What do you want to make?", "\\r"),
            ("When should it ask for a touch?", "\\r"),
            # Portable, or this one however it boots: no key bound to how
            # it boots without Secure Boot.
            ("Which machines can use it?", f"{down}\\r"),
            ("Make this key?", f"{down}\\r"),
            ("Which machines can use it?", f"{down}\\r"),
            ("Make this key?", "\\r"),
            ("Which kind of SSH key?", f"{down}{down}\\r"),
            ("A name for it, to recognize it in lists", "wizard-any-boot\\r"),
        ]
        keys = " ".join(shlex.quote(part) for answer in answers for part in answer)
        status, out = touching(here, f"pty-keys {keys} -- skagent new", 1)
        assert status == 0, out
        assert "can't verify Secure Boot" in out and "Only this machine: TPM in any boot state" in out, out
        assert "Only this machine: TPM and current Secure Boot state" not in out, out
        assert "Portable: any machine with this security key and the saved public key line" in out, out
        assert "Recovery needs this security key and this TPM, in any boot state" in out, out
        # Warned each time it was chosen, the first time gone back from.
        assert out.count("This key isn't bound to this machine's Secure Boot state") == 2, out
        assert "--host-any-boot" in out and "second authorized machine" in out, out
        listed = alice_ok(here, "skagent ssh list")
        assert re.search(r"skagent:v1:host-any-boot:touch:[0-9a-f]{32} wizard-any-boot", listed), listed
        stop_agent(here, "skagent-wizard")

    with subtest("the bound choice warns and offers to go back before making a host key"):
        # Only the wizard sees a synthetic UEFI variable in its own mount
        # namespace. The agent independently checks the measured PCR 16.
        start_agent(here, "skagent-wizard-bound")
        units["here"].append("skagent-wizard-bound")
        efi = "/run/firmware/efi/efivars"
        variable = f"{efi}/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        here.succeed(f"mkdir -p {efi}; printf '\\006\\000\\000\\000\\001' > {variable}")
        here.succeed("touch ${touchFile}")
        out = here.succeed(
            "systemd-run --quiet --pipe --wait --uid=alice -p BindReadOnlyPaths=/run/firmware:/sys/firmware"
            " --setenv XDG_RUNTIME_DIR=${socketDir}"
            f" /run/current-system/sw/bin/pty-keys {keys.replace('wizard-any-boot', 'wizard-bound')}"
            " -- /run/current-system/sw/bin/skagent new"
        )
        assert "Only this machine: TPM and current Secure Boot state" in out, out
        assert "this TPM and the same Secure Boot state" in out, out
        assert out.count("This key needs this TPM") == 2 and "permanently" in out, out
        assert "--host-secure-boot" in out and "second authorized machine" in out, out
        assert re.search(rf"{host_touch} wizard-bound", alice_ok(here, "skagent ssh list")), out
        stop_agent(here, "skagent-wizard-bound")

    with subtest("with TSS2_LOG set no per-host key is used, and the security key isn't asked"):
        start_agent(here, "skagent-logging", "TSS2_LOG=all+trace")
        units["here"].append("skagent-logging")
        before = counts(here)
        status, out = alice(here, login_command("host.pub"))
        assert status != 0 and "logged-in" not in out, out
        assert counts(here) == before, (before, counts(here))
        assert "TSS2_LOG is set" in journal(here, "skagent-logging")
        # Portable keys go on.
        logged_in(here, "portable.pub")
        stop_agent(here, "skagent-logging")
        start_agent(here, "skagent-third")
        units["here"].append("skagent-third")

    with subtest("without access to the TPM no per-host key is made, before the PIN is asked"):
        here.succeed("chmod 0600 /dev/tpmrm0")
        before = counts(here)
        cancel = [*answers[:2], ("Which kind of SSH key?", "\\x03")]
        keys = " ".join(shlex.quote(part) for answer in cancel for part in answer)
        status, out = alice(here, f"pty-keys {keys} -- skagent new")
        assert status != 0 and "Nothing was made" in out and "Which machines" not in out, out
        assert "read/write access to /dev/tpmrm0. Permission denied" in out, out
        assert "tss group" in out and "skagent ssh check-host" in out, out
        status, out = alice(here, "skagent ssh new --host-secure-boot")
        assert status != 0 and "refused; its log says why" in out, out
        assert counts(here) == before, (before, counts(here))
        assert "tss group" in journal(here, "skagent-third")
        here.succeed("chmod 0660 /dev/tpmrm0")

    with subtest("the same security key on another machine: the portable key is the same, the per-host one isn't"):
        # Through the directory every machine shares.
        here.succeed("cp ${keyState} /tmp/shared/key.cbor")
        there.succeed("install -m 0600 /tmp/shared/key.cbor ${keyState}")
        start_key(there)
        # The one credential SSH keys are derived from.
        assert "credentials=1" in journal(there, "testkey"), journal(there, "testkey")
        start_agent(there, "skagent")
        before = counts(there)
        status, out = touching(there, f"skagent ssh recover {shlex.quote(portable)}", 1)
        assert status == 0 and out.splitlines()[0] == portable, out
        assert counts(there) == (before[0] + 1, before[1] + 1), (before, counts(there))
        for original in [line, any_boot[0]]:
            # A bare descriptor is refused before a PIN or touch. Its
            # complete line is checked and refused after deriving once.
            before = counts(there)
            status, out = alice(there, f"skagent ssh recover {original.split()[2]}")
            assert status != 0 and "complete public key line" in out, out
            assert counts(there) == before, counts(there)
            status, out = touching(there, f"skagent ssh recover {shlex.quote(original)}", 1)
            assert status != 0 and "public keys don't match" in out, out
            assert original.split()[2] not in alice_ok(there, "skagent ssh list")
        assert "derives another key than the line's" in journal(there, "skagent")

    with subtest("a cleared TPM gives other per-host keys, and portable ones stay"):
        here.succeed("TPM2TOOLS_TCTI=device:/dev/tpmrm0 tpm2_clear")
        before = counts(here)
        status, out = touching(here, login_command("host.pub"), 1)
        assert status != 0 and "logged-in" not in out, out
        assert counts(here)[1] == before[1] + 1, (before, counts(here))
        assert "this machine's TPM was cleared since it was made" in journal(here, "skagent-third")
        logged_in(here, "portable.pub")
        renewed = made(here, "skagent ssh new --host-secure-boot --comment renewed", 1, rf"{host_touch} renewed")
        assert key_bytes(renewed) != key_bytes(line)
        alice_ok(here, f"echo {shlex.quote(renewed)} > ~/renewed.pub && cat ~/renewed.pub >> ~/.ssh/authorized_keys")
        logged_in(here, "renewed.pub")

    def popup_lines(m: BaseMachine) -> list[str]:
        # Whole lines: the fake popup may be writing the last one.
        return m.succeed("cat ${socketDir}/log 2>/dev/null || true").split("\n")[:-1]

    def popup_states(m: BaseMachine, since: int) -> list[dict]:
        """The states the fake popup was shown after its line `since`."""
        sent = [json.loads(line) for line in popup_lines(m)[since:] if line.startswith("{")]
        return [message["state"] for message in sent if message["type"] == "show"]

    with subtest("in the popup, a TPM that gives another key, that can't be opened, or another boot state, is said, and the failure stays"):
        stop_agent(here, "skagent-third")
        start_agent(here, "skagent-popup", popup=True)
        units["here"].append("skagent-popup")
        # The TPM was cleared above: the old per-host key's line derives
        # another key.
        mark = len(popup_lines(here))
        status, out = touching(here, login_command("host.pub"), 1)
        assert status != 0 and "logged-in" not in out, out
        failed = popup_states(here, mark)[-1]
        assert (failed["name"], failed["reason"]) == ("failed", "tpm-other-key"), popup_states(here, mark)
        # No access to the TPM: the popup opens to say so, before anything
        # is asked, and stays.
        here.succeed("chmod 0600 /dev/tpmrm0")
        mark = len(popup_lines(here))
        touches_before = counts(here)[1]
        status, out = alice(here, login_command("host.pub"))
        here.succeed("chmod 0660 /dev/tpmrm0")
        assert status != 0 and "logged-in" not in out, out
        assert counts(here)[1] == touches_before
        shown = popup_states(here, mark)
        assert [(popup_state["name"], popup_state.get("reason")) for popup_state in shown] == [("failed", "tpm-unavailable")], shown
        assert "renewed" not in json.dumps(shown), shown
        here.sleep(3)
        here.succeed("pgrep -u alice -f fake-popup >/dev/null")
        # Another boot state: the popup says so, before anything is asked.
        another_boot(here)
        mark = len(popup_lines(here))
        before = counts(here)
        status, out = alice(here, login_command("renewed.pub"))
        boot_as_before(here)
        assert status != 0 and "logged-in" not in out, out
        assert counts(here) == before, (before, counts(here))
        shown = popup_states(here, mark)
        assert [(popup_state["name"], popup_state.get("reason")) for popup_state in shown] == [("failed", "boot-state-changed")], shown
        stop_agent(here, "skagent-popup")

    with subtest("PINs never reach the journal"):
        for m, name in [(here, "here"), (there, "there")]:
            for unit in units[name]:
                assert "${pin}" not in messages(m, unit), (name, unit)
  '';
}
