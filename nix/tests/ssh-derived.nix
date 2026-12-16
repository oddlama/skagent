# SSH keys derived from a (virtual) security key, end to end: `skagent ssh
# new` makes them, stock ssh logs in with them against a real sshd, and
# stock ssh-keygen verifies what they signed. Every signature derives the
# key anew, with the PIN (cached) and a touch.
{
  pkgs,
  package,
  testkey,
}:
let
  common = import ./common.nix { inherit pkgs; };
  pin = "246810";
  socketDir = "/run/skagent-alice";
  socket = "${socketDir}/agent.sock";
  ageSocket = "${socketDir}/agent-age.sock";
  touchFile = "/run/testkey-touch";
  # While this exists, the test key changes a derivation's answer after
  # signing it, as a relay that read it would.
  tamperFile = "/run/testkey-tamper";
  answerFile = "${socketDir}/pin";
  promptLog = "${socketDir}/prompts";
  # What the fake popup was shown; it answers with the PIN in the answer file.
  popupLog = "${socketDir}/log";
  # What alice's commands need to find the agent.
  environment = "SKAGENT_AGE_SOCKET=${ageSocket} SSH_AUTH_SOCK=${socket}";
in
pkgs.testers.runNixOSTest {
  name = "skagent-ssh-derived";

  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      package
      testkey
      common.fakePopup
      common.testAskpass
      pkgs.libfido2
      pkgs.openssh
    ];
    services.openssh.enable = true;
    security.polkit.enable = true;
    # A logind session for alice: PINs are only cached while lock and sleep
    # can be watched.
    services.getty.autologinUser = "alice";
    security.pam.services.login.rules.session.systemd.args = [ "type=wayland" ];
    users.users.alice.isNormalUser = true;
  };

  testScript = ''
    import json
    import re
    import shlex

    def alice(command: str) -> tuple[int, str]:
        return machine.execute(f"su - alice -c {shlex.quote('export ${environment}; ' + command)} 2>&1")

    def alice_ok(command: str) -> str:
        status, out = alice(command)
        assert status == 0, f"{command!r} exited {status}: {out}"
        return out

    def journal(unit: str) -> str:
        return machine.succeed(f"journalctl -u {unit} --no-pager -o cat")

    def messages(unit: str) -> str:
        # The journal without the time of day: its microseconds are six
        # digits, and now and then they spell a PIN.
        return re.sub(r"T\d\d:\d\d:\d\d\.\d+Z", "", journal(unit))

    def touches() -> int:
        return journal("testkey").count("touch requested")

    def prompts() -> int:
        return machine.succeed("cat ${promptLog} 2>/dev/null || true").count("Enter PIN")

    def counts() -> tuple[int, int]:
        return (prompts(), touches())

    def touch() -> None:
        machine.succeed("touch ${touchFile}")

    def background(command: str) -> None:
        """Runs `command` as alice without waiting: its output goes to ~/out, its exit status to ~/status."""
        alice_ok("rm -f ~/out ~/status")
        script = f"export ${environment}; {command} > ~/out 2>&1; echo $? > ~/status"
        machine.succeed(f"su - alice -c {shlex.quote(script)} >/dev/null 2>&1 &")

    def finished() -> tuple[int, str]:
        machine.wait_for_file("/home/alice/status")
        status = int(machine.succeed("cat /home/alice/status").strip())
        return status, machine.succeed("cat /home/alice/out")

    def touching(command: str, count: int) -> tuple[int, str]:
        """Runs `command` and touches the key `count` times, each once the key took the one before."""
        background(command)
        for _ in range(count):
            touch()
            machine.wait_until_fails("test -e ${touchFile}", timeout=30)
        return finished()

    def login(key: str) -> tuple[int, str]:
        """A login with the derived key in `key`, one touch offered."""
        touch()
        return alice(
            f"ssh -o IdentitiesOnly=yes -i ~/{key} -o StrictHostKeyChecking=accept-new"
            " -o BatchMode=yes localhost echo logged-in"
        )

    def start_agent(unit: str, *args: str, popup: bool = False) -> None:
        prompt = "--popup /run/current-system/sw/bin/fake-popup" if popup else "--askpass /run/current-system/sw/bin/test-askpass"
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice"
            " --setenv SKAGENT_TEST_ANSWER_FILE=${answerFile}"
            " --setenv SKAGENT_TEST_ASKPASS_LOG=${promptLog}"
            " --setenv SKAGENT_TEST_POPUP_DIR=${socketDir}"
            " ${package}/bin/skagent serve --no-pairing --no-touch-notification"
            f" {prompt} --socket ${socket} {' '.join(args)}"
        )
        machine.wait_for_file("${socket}")
        machine.wait_for_file("${ageSocket}")
        retry(lambda _last_try: "machine sleeps (logind)" in journal(unit), timeout_seconds=10)

    def stop_agent(unit: str) -> None:
        machine.succeed(f"systemctl stop {unit}")
        machine.wait_until_fails("test -e ${socket}")
        machine.wait_until_fails("test -e ${ageSocket}")

    descriptor = r"skagent:v1:portable:touch:[0-9a-f]{32}"
    derived_login = "-o IdentitiesOnly=yes -i ~/derived.pub -o BatchMode=yes localhost"
    # From the session the agent was forwarded to, back to this machine.
    inner = f"ssh {derived_login} echo inner"

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("sshd.service")
    machine.wait_until_succeeds("loginctl show-user alice -p Sessions --value | grep . >/dev/null")
    machine.succeed(
        "systemd-run --unit testkey --setenv SKAGENT_TESTKEY_PIN=${pin}"
        " ${testkey}/bin/skagent-testkey --touch file --touch-file ${touchFile}"
        " --touch-timeout 3 --name 'test key one' --tamper-file ${tamperFile}"
    )
    machine.wait_until_succeeds("fido2-token -L | grep -F 'test key one' >/dev/null")
    machine.succeed("install -d -m 0700 -o alice -g users ${socketDir}")
    machine.succeed("install -m 0600 -o alice -g users /dev/null ${answerFile}")
    machine.succeed("echo ${pin} > ${answerFile}")
    start_agent("skagent")

    with subtest("a new key takes the PIN and two touches, and comes with its recovery descriptor"):
        before = counts()
        status, out = touching("skagent ssh new --comment 'work laptop'", 2)
        assert status == 0, out
        line = out.splitlines()[0]
        assert re.fullmatch(rf"ssh-ed25519 AAAA\S+ {descriptor} work laptop", line), line
        assert counts() == (before[0] + 1, before[1] + 2), (before, counts())
        key_log = journal("testkey")
        created = 'touch requested operation="makeCredential" rp_id="skagent:ssh"'
        assert key_log.count(created) == 1, key_log
        assert "credential created rp_id=skagent:ssh discoverable=true cred_protect=3" in key_log, key_log
        alice_ok(f"echo {shlex.quote(line)} > ~/derived.pub")
        # ssh finds it in the agent, with its comment.
        assert line in alice_ok("ssh-add -L")
        state = "/home/alice/.local/state/skagent/ssh.toml"
        assert machine.succeed(f"stat -c %a {state}").strip() == "600"
        assert re.search(rf'comment = "{descriptor} work laptop"', machine.succeed(f"cat {state}"))

    with subtest("a login takes a touch and the cached PIN"):
        alice_ok("install -d -m 700 ~/.ssh && cp ~/derived.pub ~/.ssh/authorized_keys")
        before = counts()
        status, out = login("derived.pub")
        assert status == 0 and "logged-in" in out, out
        assert counts() == (before[0], before[1] + 1), (before, counts())
        assert "signed with a derived key" in journal("skagent")

    with subtest("what it signs verifies with stock ssh-keygen"):
        alice_ok("echo \"alice $(cat ~/derived.pub)\" > ~/allowed && echo hello > ~/msg")
        before = counts()
        touch()
        alice_ok("ssh-keygen -Y sign -f ~/derived.pub -n test ~/msg")
        assert "Good" in alice_ok("ssh-keygen -Y verify -f ~/allowed -I alice -n test -s ~/msg.sig < ~/msg")
        assert counts() == (before[0], before[1] + 1), (before, counts())

    with subtest("without a touch there is no signature"):
        before = touches()
        status, out = alice(
            "ssh -o IdentitiesOnly=yes -i ~/derived.pub -o BatchMode=yes localhost echo logged-in"
        )
        assert status != 0 and "logged-in" not in out, out
        assert touches() == before + 1

    with subtest("a second key on the same security key takes one touch, and is another key"):
        before = counts()
        status, out = touching("skagent ssh new", 1)
        assert status == 0, out
        second = out.splitlines()[0]
        assert re.fullmatch(rf"ssh-ed25519 AAAA\S+ {descriptor}", second), second
        assert second.split()[1] != line.split()[1], "the same key twice"
        # Creating asks for the PIN afresh; the credential is there.
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert journal("testkey").count(created) == 1
        alice_ok(f"echo {shlex.quote(second)} > ~/second.pub && cat ~/second.pub >> ~/.ssh/authorized_keys")
        status, out = login("second.pub")
        assert status == 0 and "logged-in" in out, out

    with subtest("the keys are remembered across a restart, their PIN isn't"):
        stop_agent("skagent")
        start_agent("skagent-again")
        listed = alice_ok("ssh-add -L")
        assert line in listed and second in listed, listed
        before = counts()
        status, out = login("derived.pub")
        assert status == 0 and "logged-in" in out, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())

    with subtest("an answer changed on its way is refused, and nothing of it is kept"):
        alice_ok("skagent forget --socket ${socket}")
        machine.succeed("touch ${tamperFile}")
        before = counts()
        status, out = login("derived.pub")
        assert status != 0 and "logged-in" not in out, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert "changed a derivation's answer after it was signed" in journal("testkey")
        assert "isn't signed by the credential skagent knows" in journal("skagent-again")
        machine.succeed("rm ${tamperFile}")
        before = counts()
        status, out = login("derived.pub")
        assert status == 0 and "logged-in" in out, out
        # The PIN of the refused answer wasn't cached.
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())

        # Through a forwarded agent: a touch, like here.
        before = counts()
        status, out = touching(f"ssh -A {derived_login} {shlex.quote(inner)}", 2)
        assert status == 0 and "inner" in out, out
        assert counts() == (before[0], before[1] + 2), (before, counts())
        stop_agent("skagent-again")

    with subtest("forwarded = refuse in the configuration refuses forwarded requests"):
        fingerprint = alice_ok("ssh-keygen -lf ~/derived.pub").split()[1]
        alice_ok(f"printf '[keys.\"%s\"]\\nforwarded = \"refuse\"\\n' '{fingerprint}' > ${socketDir}/config.toml")
        start_agent("skagent-refuse", "--config ${socketDir}/config.toml")
        before = counts()
        status, out = touching(f"ssh -A {derived_login} {shlex.quote(inner)}", 1)
        # The login here with the PIN and a touch; the one from there
        # refused, without a touch.
        assert status != 0 and "inner" not in out, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert "refuses requests through a forwarded agent" in journal("skagent-refuse")
        stop_agent("skagent-refuse")

    with subtest("the popup says that it creates an SSH key"):
        start_agent("skagent-popup", popup=True)
        status, out = touching("skagent ssh new", 1)
        assert status == 0, out
        lines = machine.succeed("cat ${popupLog}").splitlines()
        shown = [json.loads(entry) for entry in lines if entry.startswith("{")]
        states = [message["state"] for message in shown if message["type"] == "show"]
        names = [state["name"] for state in states]
        assert names == ["finding", "pin", "touch", "signed"], names
        assert all(state["request"] == {"kind": "create-ssh-key"} for state in states), states
        stop_agent("skagent-popup")

    with subtest("PINs never reach the journal"):
        for unit in ["skagent", "skagent-again", "skagent-refuse", "skagent-popup"]:
            assert "${pin}" not in messages(unit), unit
  '';
}
