# The opt-in conformance runner against a dedicated virtual device. Exercise
# its device and instance guards, UP/UV flags, discovery, two derivations,
# retry count, cancellation, timeout, replug and an injected discrepancy. The report in
# the check output is the baseline for physical runs. No hardware passthrough.
{
  pkgs,
  package,
  testkey,
  check,
}:
let
  common = import ./common.nix { inherit pkgs; };
  runtime = "/run/check-alice";
  pin = "246810";
in
pkgs.testers.runNixOSTest {
  name = "skagent-fido-check";
  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    users.users.alice.isNormalUser = true;
    environment.systemPackages = [
      package
      testkey
      check
      common.testAskpass
      pkgs.openssh
      pkgs.libfido2
      pkgs.jq
    ];
  };
  testScript = ''
    import json
    import shlex

    def alice(command: str, *, fail: bool = False) -> str:
        shell = shlex.quote("export XDG_RUNTIME_DIR=${runtime} SKAGENT_INSTANCE=conformance; " + command)
        status, out = machine.execute(f"su - alice -c {shell} 2>&1")
        assert (status != 0) == fail, (command, out)
        return out

    machine.wait_for_unit("multi-user.target")
    machine.succeed("install -d -m0700 -o alice -g users ${runtime}")
    machine.succeed(
        "systemd-run --unit testkey --setenv SKAGENT_TESTKEY_PIN=${pin} ${testkey}/bin/skagent-testkey"
        " --touch file --touch-file ${runtime}/touch --touch-timeout 9 --unplugged-file ${runtime}/absent"
    )
    machine.wait_until_succeeds("fido2-token -L | grep -F 'skagent test key' >/dev/null")
    device = machine.succeed("fido2-token -L").split(":")[0]
    machine.succeed(
        "systemd-run --unit skagent --uid alice --setenv XDG_RUNTIME_DIR=${runtime}"
        " --setenv SKAGENT_TEST_ANSWER=${pin} ${package}/bin/skagent --instance conformance serve"
        " --no-touch-notification --askpass /run/current-system/sw/bin/test-askpass"
    )
    machine.wait_for_file("${runtime}/skagent/conformance/control.sock")
    def blink_count() -> int:
        return machine.succeed("journalctl -u testkey -o cat").count("touch requested")

    def touch() -> None:
        machine.succeed("touch ${runtime}/touch")

    with subtest("pre-enroll the two test keys outside the runner"):
        touch()
        alice("SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=${pin}"
              " ssh-keygen -q -t ed25519-sk -O resident -O verify-required -O application=ssh:skagent-check -N ''' -f ~/test")
        touch()
        alice("skagent load")
        touch()
        alice("(while test -e ${runtime}/touch; do sleep 0.1; done; touch ${runtime}/touch) & skagent ssh new --create-credential --type mldsa44-ed25519")

    with subtest("no implicit device or consent"):
        alice("skagent-fido-check run /dev/hidraw999", fail=True)
        alice(f"echo no | skagent-fido-check run {device}", fail=True)

    def answer(value: str) -> None:
        alice(f"echo {shlex.quote(value)} > answers")

    def wait_for_blink(number: int) -> None:
        retry(lambda _last_try: blink_count() == before + number, timeout_seconds=15)

    with subtest("one native signature and two independent derived signatures"):
        before = blink_count()
        # Keep the FIFO open for all the operator's answers.
        alice("mkfifo answers; (skagent-fido-check run --manual " + device +
              " <> answers > report.json 2> instructions; echo $? > done) >/dev/null 2>&1 &")
        machine.wait_until_succeeds("grep -F 'Dedicated test key' /home/alice/instructions", timeout=15)
        answer(f"test {device}")
        for number in range(1, 4):
            wait_for_blink(number)
            touch()

    with subtest("forget and timeout each leave the next request usable"):
        wait_for_blink(4)
        busy = json.loads(alice("skagent devices --json"))
        assert busy[0]["observation"] == {"state": "busy"}, busy
        answer("")
        wait_for_blink(5)
        touch()
        wait_for_blink(6)
        machine.wait_until_succeeds("grep -F 'Did the key blink' /home/alice/instructions", timeout=20)
        answer("yes")
        wait_for_blink(7)
        touch()

    with subtest("the pairing survives a replug but the PIN doesn't"):
        machine.wait_until_succeeds("grep -F 'Unplug the test device' /home/alice/instructions", timeout=15)
        machine.succeed("touch ${runtime}/absent")
        machine.wait_until_fails(f"test -e {device}")
        assert json.loads(alice("skagent devices --json")) == []
        answer("unplugged")
        machine.wait_until_succeeds("grep -F 'Reinsert' /home/alice/instructions", timeout=15)
        machine.succeed("rm ${runtime}/absent")
        machine.wait_until_succeeds("fido2-token -L | grep -F 'skagent test key' >/dev/null")
        again = machine.succeed("fido2-token -L").split(":")[0]
        retry(lambda _last_try: json.loads(alice("skagent status --json"))["security_keys"][0]["plugged_in"], timeout_seconds=15)
        answer(again)
        wait_for_blink(8)
        touch()
        machine.wait_for_file("/home/alice/done", timeout=15)
        assert alice("cat done").strip() == "0", alice("cat instructions")
        raw = alice("cat report.json")
        assert device not in raw and "${pin}" not in raw and "SHA256:" not in raw and "pairing-" not in raw
        results = json.loads(raw)["results"]
        for name in ("verified-presence", "derivation", "discovery", "retries", "cancel", "timeout", "replug"):
            assert results[name] == "pass", results
        assert results["lockout"] == "not-run"
        machine.copy_from_machine("/home/alice/report.json")

    with subtest("an injected mismatch fails the comparison"):
        alice("skagent-fido-check compare report.json report.json")
        alice("jq '.observations.verified_derivations = 1' report.json > changed.json")
        assert "derivation" in alice("skagent-fido-check compare report.json changed.json", fail=True)
  '';
}
