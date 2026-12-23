# The guided check for real security keys (`nix run .#age-check`), run
# against the virtual one by a script that plays the person: so that the
# check itself keeps working, and still reads the agent's log right.
#
# The guided check for real keys (`nix/age-check.sh`) against the virtual key,
# run by `age-check-user.py`, which plays the person and does only what the
# check says: answers, touches as often as told, unplugs, plugs, presses Stop.
# An instruction that asks for one touch too few or too many makes it hang.
# Its `fido2-token` lists the key once more as `pcsc://slot0`, like on a
# machine with pcscd: the check, like skagent, only takes `/dev/hidraw*`. The
# key comes with a wrong PIN behind it (7 tries) and the check's first PIN is
# wrong too: it asks once more, and a counter that went up is no failure.
# Verify files for existing credentials after repeated checks. EOF and a
# SIGINT with a gated child must stop the check without deletion advice.
# Built without the popup, so it stays out of the popup's workflow.
{
  pkgs,
  ageCheck,
  package,
  testkey,
}:
let
  common = import ./common.nix { inherit pkgs; };
  pin = "246810";
  dir = "/run/skagent-alice";
  # In alice's directory: the script that plays her touches and unplugs.
  touchFile = "${dir}/touch";
  unpluggedFile = "${dir}/unplugged";
  notifications = common.notificationSetup dir;
  user = pkgs.writers.writePython3Bin "age-check-user" {
    libraries = [ pkgs.python3Packages.pexpect ];
  } (builtins.readFile ./age-check-user.py);
  # fido2-token as on a machine that runs pcscd: libfido2 lists a YubiKey
  # once more there, over PC/SC. skagent only uses the HID device, and the
  # check has to tell the two apart.
  fidoToolsWithPcsc = pkgs.writeShellScriptBin "fido2-token" ''
    if [ "$*" = "-L" ]; then
      echo "pcsc://slot0: vendor=0x1050, product=0x0407 (Yubico YubiKey OTP+FIDO+CCID 00 00)"
    fi
    exec ${pkgs.libfido2}/bin/fido2-token "$@"
  '';
  check = ageCheck { fidoTools = fidoToolsWithPcsc; };
in
pkgs.testers.runNixOSTest {
  name = "skagent-age-check";

  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      check
      package
      pkgs.age
      testkey
      user
      common.fakeNotifications
      common.testAskpass
      pkgs.libfido2
    ];
    security.polkit.enable = true;
    # A logind session for alice: without one nothing is kept, and the
    # check's batches would take a touch per file.
    services.getty.autologinUser = "alice";
    security.pam.services.login.rules.session.systemd.args = [ "type=wayland" ];
    users.users.alice.isNormalUser = true;
  };

  testScript = ''
    import re
    import shlex

    machine.wait_for_unit("multi-user.target")
    machine.wait_until_succeeds("loginctl show-user alice -p Sessions --value | grep . >/dev/null")
    machine.succeed("install -d -m 0700 -o alice -g users ${dir}")
    machine.succeed(
        "systemd-run --unit testkey --setenv SKAGENT_TESTKEY_PIN=${pin}"
        " ${testkey}/bin/skagent-testkey --touch file --touch-file ${touchFile}"
        " --touch-timeout 3 --name 'check key' --serial 12345678"
        " --unplugged-file ${unpluggedFile}"
    )
    machine.wait_until_succeeds("fido2-token -L | grep -F 'check key' >/dev/null")
    machine.succeed("${builtins.elemAt notifications.start 0}")
    machine.wait_for_file("${dir}/bus")
    machine.succeed("${builtins.elemAt notifications.start 1}")
    machine.wait_until_succeeds("${notifications.ready}")

    with subtest("a wrong PIN before the check: one try is gone"):
        # Like a check that was given a wrong PIN and gave up, which is how
        # the counter came to be at 7 on a real key. Without a terminal
        # fido2-token reads the PIN from its input.
        device = machine.succeed("${pkgs.libfido2}/bin/fido2-token -L | grep -F 'check key' | cut -d: -f1").strip()
        machine.fail(f"echo 000000 | setsid -w ${pkgs.libfido2}/bin/fido2-token -L -r {device}")
        assert "pin retries: 7" in machine.succeed(f"${pkgs.libfido2}/bin/fido2-token -I {device}")
        # And the first PIN the check is given is wrong, too.
        machine.succeed("install -m 0600 -o alice -g users /dev/null ${dir}/once && echo 000000 > ${dir}/once")

    with subtest("bad file counts and no terminal stop before asking for the key"):
        for count in ["1", "4", "0", "08", "abc", "1001"]:
            machine.fail(f"skagent-age-check --askpass false --files {count}")
        machine.fail("setsid -w skagent-age-check --askpass false --files 5 </dev/null")

    with subtest("the check passes against the virtual key, touched exactly as it says"):
        machine.succeed("printf '[age]\\nenable = false\\n[batch]\\nlifetime = \"0\"\\n' > ${dir}/disabled.toml")
        command = (
            "NO_COLOR=1 SKAGENT_CONFIG=${dir}/disabled.toml DBUS_SESSION_BUS_ADDRESS=${notifications.address} SKAGENT_TEST_ANSWER=${pin}"
            " SKAGENT_TEST_ANSWER_ONCE=${dir}/once"
            " age-check-user ${touchFile} ${unpluggedFile} ${dir}/notifications.press --"
            " skagent-age-check --askpass /run/current-system/sw/bin/test-askpass --files 8"
        )
        status, out = machine.execute(f"su - alice -c {shlex.quote(command)} 2>&1", timeout=600)
        assert "\x1b[" not in out, out
        # As a terminal got it: without the carriage returns and the colours.
        out = re.sub(r"\x1b\[[0-9;]*m", "", out.replace("\r", ""))
        print(out)
        assert status == 0, out
        report = out.split("Results (paste these)")[-1]
        assert "\n0 failed" in report, report
        assert "FAIL" not in report, report
        # No screen is locked here: the check goes on by forgetting the PINs.
        skipped = [line for line in report.splitlines() if line.startswith("skip")]
        assert len(skipped) == 1 and "locking the screen" in skipped[0], skipped
        # A mistyped PIN doesn't end the check: it asks once more.
        assert "That PIN was wrong." in out, out
        for line in [
            "key   PIN retries 7, free slots",
            "note  [2] a PIN was mistyped, and entered again",
            "ok    [3] a file is decrypted",
            "ok    [3] with the cached PIN",
            "ok    [3] a file for another recipient costs a touch and opens nothing",
            "ok    [4] without a touch nothing is decrypted (",
            "nobody answered in time",
            "ok    [4] and the agent takes the key's answer for a touch that never came",
            "time  [4] the key waits",
            "ok    [5] all 8 files are decrypted",
            "ok    [5] all but the first without the key",
            "seed  [5] kept in Secretmem memory",
            "ok    [6] by the key, not from a kept one",
            "ok    [6] a program outside the batch is asked for a touch",
            "ok    [6] and gets nothing from the batch",
            "ok    [6] the batch's own further files need no touch",
            "ok    [7] Stop ended the batch",
            "ok    [7] each by the key",
            "ok    [8] the agent noticed and ended the batch",
            "note  [8] after the replug the key was recognized without a touch of its own",
            "ok    [9] skagent forget ended the batch",
            "ok    [10] for an unverified host, as the log has it",
            "ok    [11] the identity's recipient is the one from the start",
            "note  [11] finding the identity among 1 took 1 touch(es)",
            # A right PIN set the counter back: that is no failure.
            "ok    [12] the PIN retry counter is no lower than it was (7 before, 8 now)",
            "note  [12] the counter went up: the last PIN the key was given before this check was a wrong one",
            "note  [12] the identity remains on the dedicated test key",
        ]:
            assert line in report, (line, report)

    def proof(operation: str, touches: int = 0) -> str:
        driver = (f"TOUCH_COUNT={touches} age-check-user ${touchFile} ${unpluggedFile} ${dir}/notifications.press -- "
                  if touches else "")
        test = f"export XDG_RUNTIME_DIR=${dir}; {driver}bash -ec {shlex.quote(operation)}"
        return machine.succeed(f"su - alice -c {shlex.quote(test)}", timeout=60)

    def interrupted_check(mode: str) -> str:
        status, output = machine.execute(f"su - alice -c {shlex.quote(mode + ' ' + command)} 2>&1", timeout=240)
        assert status != 0 and "fido2-token -D" not in output and "Delete the test" not in output, output
        return output

    with subtest("a second run must not treat the first identity as disposable"):
        machine.succeed(
            "systemd-run --unit proof-agent --uid alice --setenv XDG_RUNTIME_DIR=${dir}"
            " --setenv SKAGENT_TEST_ANSWER=${pin} ${package}/bin/skagent serve --no-pairing"
            " --no-touch-notification --askpass /run/current-system/sw/bin/test-askpass"
        )
        machine.wait_for_file("${dir}/skagent/default/control.sock")
        proof('skagent age new > one && skagent age identity "$(cat one)" > one.txt && echo first | age -r "$(cat one)" > one.age', 1)
        assert "fido2-token -D" not in out and "Delete the test" not in out
        assert "creation not confirmed" in interrupted_check("EXISTING_IDENTITY=1")
        assert "first" in proof("age -d -i one.txt one.age", 1)

    with subtest("several credentials survive a refused check and terminal EOF"):
        proof('skagent age new --another > two && skagent age identity "$(cat two)" > two.txt && echo second | age -r "$(cat two)" > two.age', 2)
        assert "no identity was created" in interrupted_check("EXISTING_IDENTITY=2")
        assert "cancelled" in interrupted_check("TERMINAL_EOF=1")
        assert "first" in proof("age -d -i one.txt one.age", 1)
        assert "second" in proof("age -d -i two.txt two.age", 1)
        machine.succeed("systemctl stop proof-agent")

    with subtest("interruption on a fresh virtual key reaps the gated batch and agent"):
        machine.succeed("systemctl restart testkey")
        machine.wait_until_succeeds("fido2-token -L | grep -F 'check key' >/dev/null")
        assert "Press Stop" in interrupted_check("INTERRUPT_GATE=1")
        machine.wait_until_fails("pgrep -u alice -x 'skagent|gated'", timeout=15)

    with subtest("no PIN is in what the check printed, or in the log it keeps"):
        assert "${pin}" not in out, "the PIN is in the check's output"
        logs = machine.succeed("cat /run/user/*/skagent-check.*/agent.log /tmp/skagent-check.*/agent.log 2>/dev/null || true")
        assert "decrypted in a batch" in logs, "the check's agent log wasn't found"
        # Without the time of day: its microseconds are six digits, and now
        # and then they spell a PIN.
        assert "${pin}" not in re.sub(r"T\d\d:\d\d:\d\d\.\d+Z", "", logs), "the PIN is in the check's agent log"
  '';
}
