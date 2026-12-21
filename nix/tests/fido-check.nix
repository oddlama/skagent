# The opt-in conformance runner against a dedicated virtual device. Exercise
# its device and instance guards, UP/UV flags, discovery, two derivations,
# retry count, cancellation, timeout, replug and an injected discrepancy.
# Restart without new pairing as in the physical procedure. A separate
# low-budget virtual fixture tests the guard without spending any retries.
# The report is the baseline for physical runs. No hardware passthrough.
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

    def start_fixture(retries: int) -> str:
        machine.succeed(
            "systemd-run --unit testkey --setenv SKAGENT_TESTKEY_PIN=${pin} ${testkey}/bin/skagent-testkey"
            " --touch file --touch-file ${runtime}/touch --touch-timeout 9 --unplugged-file ${runtime}/absent"
            f" --state-file /run/testkey.state --pin-retries {retries}"
        )
        machine.wait_until_succeeds("fido2-token -L | grep -F 'skagent test key' >/dev/null")
        return machine.succeed("fido2-token -L").split(":")[0]

    def start_agent(unit: str, options: str) -> None:
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice --setenv XDG_RUNTIME_DIR=${runtime}"
            " --setenv SKAGENT_TEST_ANSWER=${pin} --setenv SKAGENT_TEST_ASKPASS_LOG=${runtime}/prompts"
            f" ${package}/bin/skagent --instance conformance serve {options}"
            " --no-touch-notification --askpass /run/current-system/sw/bin/test-askpass"
        )
        machine.wait_for_file("${runtime}/skagent/conformance/control.sock")

    def wait_for_placement() -> None:
        retry(lambda _last_try: json.loads(alice("skagent status --json"))["security_keys"][0]["plugged_in"], timeout_seconds=15)

    def blink_count() -> int:
        return machine.succeed("journalctl -u testkey -o cat").count("touch requested")

    def touch() -> None:
        machine.succeed("touch ${runtime}/touch")

    with subtest("pre-enroll the two test keys outside the runner"):
        device = start_fixture(8)
        start_agent("setup-agent", "")
        touch()
        alice("SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=${pin}"
              " ssh-keygen -q -t ed25519-sk -O resident -O verify-required -O application=ssh:skagent-check -N ''' -f ~/test")
        touch()
        alice("skagent load")
        touch()
        alice("(while test -e ${runtime}/touch; do sleep 0.1; done; touch ${runtime}/touch) & skagent ssh new --create-credential --type mldsa44-ed25519")

        machine.succeed("systemctl stop setup-agent")
        machine.wait_until_fails("test -e ${runtime}/skagent/conformance/control.sock")
        start_agent("check-agent", "--no-pairing")
        wait_for_placement()

    with subtest("no implicit device or consent and no competing agent"):
        prompts = alice("cat ${runtime}/prompts")
        assert "connect only" in alice("skagent-fido-check run /dev/hidraw999", fail=True)
        assert "cancelled" in alice(f"echo no | skagent-fido-check run {device}", fail=True)
        alice("mkdir ${runtime}/skagent/other && touch ${runtime}/skagent/other/control.sock")
        assert "stop other instances" in alice(f"skagent-fido-check run {device}", fail=True)
        alice("rm ${runtime}/skagent/other/control.sock")
        assert alice("cat ${runtime}/prompts") == prompts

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
        wait_for_placement()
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

    with subtest("the retry floor stops even a confirmed run before enrollment, PIN or touch"):
        machine.succeed("systemctl stop testkey")
        machine.wait_until_fails(f"test -e {again}")
        low = start_fixture(3)
        wait_for_placement()
        prompts = alice("cat ${runtime}/prompts")
        before = blink_count()
        refusal = alice(f"echo 'test {low}' | skagent-fido-check run {low} > low.json", fail=True)
        assert "low PIN retry count" in refusal, refusal
        assert "pin retries: 3" in machine.succeed(f"fido2-token -I {low}")
        assert blink_count() == before and alice("cat ${runtime}/prompts") == prompts
        alice("test ! -s low.json")

    with subtest("an injected mismatch fails the comparison"):
        alice("skagent-fido-check compare report.json report.json")
        alice("jq '.observations.verified_derivations = 1' report.json > changed.json")
        assert "derivation" in alice("skagent-fido-check compare report.json changed.json", fail=True)
  '';
}
