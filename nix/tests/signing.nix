# Signing through skagent with a (virtual) security key, end to end: stock
# ssh-keygen and ssh as clients, a real sshd as the server, logind for screen
# lock events. Covers the PIN cache and every way a cached PIN goes away, and
# keys that sign without a touch once the user granted it.
#
# Signing with the virtual key, sk keys without a touch once granted
# (`forwarded = "refuse"` and `"allow"` included), sshd `verify-required`,
# touch/PIN counting, retry/device guards, expiry, pinentry, eviction during
# prompts/assertions, logind lock/sleep/outage handling, a `no-touch-required`
# key that takes a touch and offers nothing without PIN caching, cancellation
# on forget and on client hangup, unplug eviction as the node leaves `/dev`, a
# replug's serial read before any request. A key made with
# `no-touch-required`: logins without a touch once the PIN prompt said so,
# signed data and a login through a forwarded agent touched for, a cached PIN
# confirmed first (a no ends the request), the grant gone with the PIN,
# `forwarded = "refuse"`. Suspend uses real logind but replaces
# systemd-suspend's kernel action with a short sleep.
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
  touchFile = "/run/testkey-touch";
  # In alice's private directory: with fs.protected_regular, root may not
  # write into another user's files in the sticky /tmp.
  answerFile = "${socketDir}/pin";
  promptLog = "${socketDir}/prompts";
  pinentryLog = "${socketDir}/pinentry";
  notifications = common.notificationSetup socketDir;
  askpass = "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=${pin}";
  startTestkey =
    unit: name:
    "systemd-run --unit ${unit} --setenv SKAGENT_TESTKEY_PIN=${pin}"
    + " ${testkey}/bin/skagent-testkey --touch file --touch-file ${touchFile} --name '${name}'";
in
pkgs.testers.runNixOSTest {
  name = "skagent-signing";

  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      package
      testkey
      common.testAskpass
      common.testPinentry
      common.fakeNotifications
      common.fakePopup
      pkgs.libfido2
      pkgs.openssh
    ];
    services.openssh.enable = true;
    security.polkit.enable = true;
    # Exercise real logind PrepareForSleep without suspending the test driver.
    systemd.services.systemd-suspend.serviceConfig.ExecStart = [
      ""
      "${pkgs.coreutils}/bin/sleep 1"
    ];
    # A logind session for alice, so screen lock events have someone to lock.
    services.getty.autologinUser = "alice";
    # logind only allows Lock on graphical sessions. No compositor needed.
    security.pam.services.login.rules.session.systemd.args = [ "type=wayland" ];
    users.users.alice.isNormalUser = true;
  };

  testScript = ''
    import json
    import re
    import shlex
    import time

    def alice(command: str) -> tuple[int, str]:
        return machine.execute(f"su - alice -c {shlex.quote(command)} 2>&1")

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
        askpass = machine.succeed("cat ${promptLog} 2>/dev/null || true").count("Enter PIN")
        pinentry = machine.succeed("cat ${pinentryLog} 2>/dev/null || true").count("GETPIN")
        return askpass + pinentry

    def touch() -> None:
        machine.succeed("touch ${touchFile}")

    def pin_retries() -> str:
        device = machine.succeed("fido2-token -L | grep -F 'test key one' | cut -d: -f1").strip()
        return machine.succeed(f"fido2-token -I {device}")

    def sign() -> tuple[int, str]:
        return alice("rm -f ~/msg.sig && SSH_AUTH_SOCK=${socket} ssh-keygen -Y sign -f ~/id_sk.pub -n test ~/msg")

    def sign_ok() -> None:
        touch()
        status, out = sign()
        assert status == 0, f"signing failed: {out}"
        out = alice_ok("ssh-keygen -Y verify -f ~/allowed -I alice -n test -s ~/msg.sig < ~/msg")
        assert "Good" in out, out

    def expect_prompt(reason: str = "") -> None:
        """One signature that must ask for the PIN (once) and use one touch."""
        before = (prompts(), touches())
        sign_ok()
        assert (prompts(), touches()) == (before[0] + 1, before[1] + 1), (reason, before, prompts(), touches())
        if reason:
            assert reason in journal("skagent"), f"{reason!r} not in the journal"

    def expect_cached() -> None:
        """One signature that must use the cached PIN: no prompt, one touch."""
        before = (prompts(), touches())
        sign_ok()
        assert (prompts(), touches()) == (before[0], before[1] + 1), (before, prompts(), touches())

    def start_agent(unit: str, *args: str) -> None:
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice"
            " --setenv SKAGENT_TEST_ANSWER_FILE=${answerFile}"
            " --setenv SKAGENT_TEST_ASKPASS_LOG=${promptLog}"
            " --setenv SKAGENT_TEST_ASKPASS_GATE=${socketDir}/hold-prompt"
            " --setenv SKAGENT_TEST_PINENTRY_LOG=${pinentryLog}"
            " --setenv SKAGENT_TEST_CONFIRM_FILE=${socketDir}/confirm"
            " --setenv SKAGENT_TEST_POPUP_DIR=${socketDir}"
            " --setenv DBUS_SESSION_BUS_ADDRESS=${notifications.address}"
            # No pairing: its first-use touch is vm-popup's subject.
            f" --setenv XDG_RUNTIME_DIR=${socketDir} ${package}/bin/skagent serve --no-pairing {' '.join(args)}"
        )
        machine.wait_for_file("${socket}")
        retry(lambda _last_try: "machine sleeps (logind)" in journal(unit), timeout_seconds=10)
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_sk")

    def stop_agent(unit: str) -> None:
        machine.succeed(f"systemctl stop {unit}")
        machine.wait_until_fails("test -e ${socket}")

    def alice_session() -> str:
        session = machine.succeed("loginctl show-user alice -p Display --value").strip()
        reply = machine.succeed(
            "busctl call org.freedesktop.login1 /org/freedesktop/login1"
            f" org.freedesktop.login1.Manager GetSession s {session}"
        )
        return reply.split('"')[1]

    askpass_agent = "--askpass /run/current-system/sw/bin/test-askpass"

    machine.wait_for_unit("sshd.service")
    machine.wait_until_succeeds("loginctl show-user alice -p Sessions --value | grep . >/dev/null")
    # Reports a serial like a YubiKey; the other keys in this test don't.
    machine.succeed("${startTestkey "testkey" "test key one"} --serial 12345678")
    machine.wait_until_succeeds("fido2-token -L | grep -F 'test key one' >/dev/null")

    with subtest("enroll a verify-required key and authorize it for ssh"):
        touch()
        alice_ok(
            "${askpass} ssh-keygen -q -t ed25519-sk -O resident -O verify-required"
            " -O application=ssh:example -N ''' -C alice@virtual -f ~/id_sk"
        )
        # verify-required makes sshd check that the signature says the PIN was used.
        alice_ok("install -d -m 700 ~/.ssh && echo \"verify-required $(cat ~/id_sk.pub)\" > ~/.ssh/authorized_keys")
        alice_ok("echo \"alice $(cat ~/id_sk.pub)\" > ~/allowed && echo hello > ~/msg")
        machine.succeed("install -d -m 0700 -o alice -g users ${socketDir}")
        machine.succeed("install -m 0600 -o alice -g users /dev/null ${answerFile}")
        machine.succeed("echo ${pin} > ${answerFile}")
        machine.succeed("${builtins.elemAt notifications.start 0}")
        machine.wait_for_file("${socketDir}/bus")
        machine.succeed("${builtins.elemAt notifications.start 1}")
        machine.wait_until_succeeds("${notifications.ready}")

    def notifications() -> str:
        return machine.succeed("cat ${socketDir}/notifications 2>/dev/null || true")

    def touch_notifications() -> list[tuple[str, str]]:
        return re.findall(r"notify (\d+) Touch your security key \| (.*)", notifications())

    with subtest("the first signature asks for the PIN, the next ones only need a touch"):
        start_agent("skagent", askpass_agent)
        assert "alice@virtual (ED25519-SK)" in alice_ok("SSH_AUTH_SOCK=${socket} ssh-add -l")
        expect_prompt()
        expect_cached()
        expect_cached()

    with subtest("a notification asks for each touch and is closed afterwards"):
        shown = touch_notifications()
        assert len(shown) == 3, notifications()
        # What is signed, and who asks: ssh-keygen, run by alice's shell in her home.
        assert all(body == 'alice@virtual: sign "test" data (asked by ssh-keygen, in ~)' for _, body in shown), shown
        for number, _ in shown:
            retry(lambda _last_try: f"close {number}\n" in notifications(), timeout_seconds=5)

    with subtest("ssh logs in with the cached PIN, and sshd sees user verification"):
        before = (prompts(), touches())
        touch()
        out = alice_ok(
            "ssh -o IdentityAgent=${socket} -o IdentitiesOnly=yes -i ~/id_sk.pub"
            " -o StrictHostKeyChecking=accept-new -o BatchMode=yes localhost echo logged-in"
        )
        assert "logged-in" in out, out
        assert (prompts(), touches()) == (before[0], before[1] + 1), (before, prompts(), touches())

    with subtest("without a touch there is no signature, and the PIN stays cached"):
        before = touches()
        status, out = sign()
        assert status != 0, f"signed without a touch: {out}"
        assert touches() == before + 1
        assert "TimedOut" in journal("testkey"), journal("testkey")
        expect_cached()

    with subtest("a wrong PIN entered elsewhere invalidates the cached PIN (retry guard)"):
        machine.succeed("echo 000000 > /tmp/wrong-pin && chmod 644 /tmp/wrong-pin")
        status, out = alice(
            "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=000000"
            " ssh-keygen -Y sign -f ~/id_sk -n test ~/msg"
        )
        assert status != 0, f"signed with a wrong PIN: {out}"
        assert "pin retries: 7" in pin_retries(), pin_retries()
        expect_prompt("retry counter changed from 8 to 7")
        assert "pin retries: 8" in pin_retries(), pin_retries()
        expect_cached()

    with subtest("skagent forget drops the PIN and keeps the key"):
        alice_ok("XDG_RUNTIME_DIR=${socketDir} skagent forget")
        assert "alice@virtual" in alice_ok("SSH_AUTH_SOCK=${socket} ssh-add -l")
        expect_prompt()
        expect_cached()

    with subtest("locking the agent drops the PIN"):
        lock = "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=lock-passphrase"
        alice_ok(f"{lock} SSH_AUTH_SOCK=${socket} ssh-add -x")
        alice_ok(f"{lock} SSH_AUTH_SOCK=${socket} ssh-add -X")
        expect_prompt()

    with subtest("removing and re-adding the key drops its PIN"):
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add -d ~/id_sk")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_sk")
        expect_prompt()

    with subtest("a key whose ssh-add -t lifetime ended takes its PIN along"):
        # Replacing the identity with a lifetime keeps the PIN for now.
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add -t 2 ~/id_sk")
        expect_cached()
        machine.sleep(3)
        # Re-adding finds the expired identity: it is removed like ssh-add -d,
        # PIN included, instead of being silently replaced.
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_sk")
        assert "key lifetime ended, removed from the agent" in journal("skagent")
        expect_prompt()
        expect_cached()

    with subtest("remove-all drops the PIN"):
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add -D")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_sk")
        expect_prompt()

    with subtest("forget cancels an outstanding prompt without refilling the cache"):
        alice_ok("XDG_RUNTIME_DIR=${socketDir} skagent forget")
        machine.succeed("touch ${socketDir}/hold-prompt")
        pending_prompts = prompts()
        machine.succeed(
            "systemd-run --unit pending-sign --uid alice --setenv SSH_AUTH_SOCK=${socket}"
            " ${pkgs.openssh}/bin/ssh-keygen -Y sign -f /home/alice/id_sk.pub -n test /home/alice/msg"
        )
        retry(lambda _last_try: prompts() == pending_prompts + 1, timeout_seconds=10)
        alice_ok("XDG_RUNTIME_DIR=${socketDir} skagent forget")
        machine.wait_until_succeeds("test $(systemctl show pending-sign -p ExecMainStatus --value) != 0")
        machine.succeed("rm ${socketDir}/hold-prompt")
        expect_prompt()
        expect_cached()

    def cancelled() -> int:
        return journal("testkey").count("outcome=Cancelled")

    def wait_for_touch_request(unit: str) -> None:
        pending_touches = touches()
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice --setenv SSH_AUTH_SOCK=${socket}"
            " ${pkgs.openssh}/bin/ssh-keygen -Y sign -f /home/alice/id_sk.pub -n test /home/alice/msg"
        )
        retry(lambda _last_try: touches() == pending_touches + 1, timeout_seconds=10)

    with subtest("forget cancels an assertion that waits for a touch, on the key itself"):
        expect_cached()
        before_cancel = cancelled()
        wait_for_touch_request("pending-touch")
        alice_ok("XDG_RUNTIME_DIR=${socketDir} skagent forget")
        # CTAPHID_CANCEL reaches the key well before its own 10 s touch timeout.
        retry(lambda _last_try: cancelled() == before_cancel + 1, timeout_seconds=3)
        machine.wait_until_succeeds("test $(systemctl show pending-touch -p ExecMainStatus --value) != 0")
        assert "cancelling the security key operation of a revoked request" in journal("skagent")
        expect_prompt()
        expect_cached()

    with subtest("a client that hangs up during the touch wait cancels its assertion"):
        before_cancel = cancelled()
        wait_for_touch_request("hangup-touch")
        machine.succeed("systemctl kill --signal=KILL hangup-touch")
        retry(lambda _last_try: cancelled() == before_cancel + 1, timeout_seconds=3)
        assert "the client disconnected" in journal("skagent")
        # A hangup isn't an eviction: the PIN stays cached, and the key is
        # free for the next signature right away.
        expect_cached()

    with subtest("loginctl lock-session drops the PIN"):
        expect_cached()
        session = machine.succeed("loginctl show-user alice -p Display --value").strip()
        machine.succeed(f"loginctl lock-session {session}")
        retry(lambda _last_try: "reason=\"session locked\"" in journal("skagent"), timeout_seconds=10)
        expect_prompt()

    with subtest("a session's LockedHint (GNOME's lock) drops the PIN"):
        expect_cached()
        machine.succeed(
            f"busctl call org.freedesktop.login1 {alice_session()}"
            " org.freedesktop.login1.Session SetLockedHint b true"
        )
        retry(lambda _last_try: "LockedHint" in journal("skagent"), timeout_seconds=10)
        expect_prompt()
        machine.succeed(
            f"busctl call org.freedesktop.login1 {alice_session()}"
            " org.freedesktop.login1.Session SetLockedHint b false"
        )

    with subtest("suspend preparation drops the PIN through real logind"):
        expect_cached()
        machine.succeed("systemctl suspend")
        retry(lambda _last_try: 'reason="suspending"' in journal("skagent"), timeout_seconds=10)
        machine.wait_until_succeeds("busctl get-property org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager PreparingForSleep | grep 'false' >/dev/null")
        # Receipt of PrepareForSleep(false) reacquires the delay inhibitor.
        machine.wait_until_succeeds("systemd-inhibit --list --no-pager | grep skagent >/dev/null")
        expect_prompt()
        expect_cached()

    with subtest("losing logind disables caching until subscriptions are restored"):
        machine.succeed("systemctl mask --runtime --now systemd-logind.service")
        retry(lambda _last_try: "PIN caching is disabled" in journal("skagent"), timeout_seconds=10)
        expect_prompt()
        expect_prompt()
        machine.succeed("systemctl unmask --runtime systemd-logind.service && systemctl start systemd-logind.service")
        retry(lambda _last_try: journal("skagent").count("machine sleeps (logind)") == 2, timeout_seconds=40)
        # logind reapplies hidraw ACLs on restart, changing ctime: a new
        # device identity, so no cached PIN carries over. The key reports a
        # serial, so it's recognized without a selection touch; keys without
        # one would be selected again.
        recovery_touches = touches()
        alice_ok("rm -f ~/msg.sig")
        machine.succeed(
            "systemd-run --unit recovered-sign --uid alice --setenv SSH_AUTH_SOCK=${socket}"
            " ${pkgs.openssh}/bin/ssh-keygen -Y sign -f /home/alice/id_sk.pub -n test /home/alice/msg"
        )
        retry(lambda _last_try: touches() == recovery_touches + 1, timeout_seconds=10)
        touch()
        machine.wait_for_file("/home/alice/msg.sig")
        assert touches() == recovery_touches + 1, "selected by touch"
        expect_cached()

    with subtest("a wrong PIN is refused, not retried, and mentioned in the next prompt"):
        alice_ok("XDG_RUNTIME_DIR=${socketDir} skagent forget")
        machine.succeed("echo 000000 > ${answerFile}")
        before = prompts()
        status, out = sign()
        assert status != 0, f"signed with a wrong PIN: {out}"
        assert prompts() == before + 1, "a wrong PIN was retried without asking"
        assert "pin retries: 7" in pin_retries(), pin_retries()

        machine.succeed("echo ${pin} > ${answerFile}")
        expect_prompt()
        assert "The previous PIN was wrong" in machine.succeed("cat ${promptLog}")
        assert "pin retries: 8" in pin_retries(), pin_retries()
        expect_cached()

    with subtest("a second connected key does not disturb the established binding"):
        machine.succeed("${startTestkey "testkey-two" "test key two"}")
        machine.wait_until_succeeds("fido2-token -L | grep -F 'test key two' >/dev/null")
        expect_cached()
        assert "touch requested" not in journal("testkey-two"), "unrelated key was probed"
        machine.succeed("systemctl stop testkey-two")
        machine.wait_until_fails("fido2-token -L | grep -F 'test key two' >/dev/null")
        expect_cached()

    with subtest("the PIN lifetime ends the cache"):
        stop_agent("skagent")
        start_agent("skagent-short", askpass_agent, "--pin-lifetime 3s", "--no-touch-notification")
        shown_before = len(touch_notifications())
        expect_prompt()
        expect_cached()
        machine.sleep(4)
        expect_prompt()
        stop_agent("skagent-short")
        assert len(touch_notifications()) == shown_before, "notified despite --no-touch-notification"

    with subtest("the idle timeout expires an unused PIN"):
        start_agent("skagent-idle", askpass_agent, "--pin-idle 3s")
        expect_prompt()
        expect_cached()
        machine.sleep(4)
        expect_prompt()
        stop_agent("skagent-idle")

    with subtest("zero lifetime disables caching"):
        start_agent("skagent-no-cache", askpass_agent, "--pin-lifetime 0")
        expect_prompt()
        expect_prompt()
        stop_agent("skagent-no-cache")

    with subtest("SIGTERM during a touch wait cancels the assertion and exits promptly"):
        start_agent("skagent-term", askpass_agent)
        expect_prompt()
        before_cancel = cancelled()
        wait_for_touch_request("term-touch")
        # Without a cancel the key would wait for its own 10 s touch timeout,
        # and the agent's runtime for the assertion until then.
        stopped = time.monotonic()
        stop_agent("skagent-term")
        assert time.monotonic() - stopped < 5, "the agent waited for the touch timeout"
        retry(lambda _last_try: cancelled() == before_cancel + 1, timeout_seconds=3)
        machine.wait_until_succeeds("test $(systemctl show term-touch -p ExecMainStatus --value) != 0")

    with subtest("a configured label names the key in prompts"):
        fingerprint = alice_ok("ssh-keygen -lf ~/id_sk.pub").split()[1]
        alice_ok(
            f"printf '[keys.\"%s\"]\\nlabel = \"work laptop key\"\\n[security-keys.12345678]\\nname = \"test desk key\"\\n' '{fingerprint}' > ${socketDir}/config.toml"
        )
        start_agent("skagent-config", askpass_agent, "--config ${socketDir}/config.toml")
        expect_prompt()
        last_prompt = machine.succeed("tail -n 1 ${promptLog}")
        assert f"Enter PIN for work laptop key ({fingerprint})" in last_prompt, last_prompt
        # The test key reported its serial, and the configuration names it.
        assert "security_key=test desk key serial=12345678" in journal("skagent-config"), journal("skagent-config")
        assert "answered READ_CONFIG" in journal("testkey")
        stop_agent("skagent-config")

    with subtest("a broken configuration keeps the agent from starting"):
        alice_ok("echo 'lable = 1' > ${socketDir}/broken.toml")
        status, out = alice("XDG_RUNTIME_DIR=${socketDir} skagent serve --instance broken --config ${socketDir}/broken.toml")
        assert status != 0 and "unknown field" in out, (status, out)
        machine.fail("test -e ${socketDir}/skagent/broken/ssh.sock")

    with subtest("a per-key policy changes the lifetime of matching keys only"):
        start_agent(
            "skagent-policy",
            askpass_agent,
            "--pin-policy application=ssh:other,lifetime=1s",
            "--pin-policy application=ssh:example,lifetime=5s",
        )
        expect_prompt()
        machine.sleep(2)
        # Past the 1 s rule for another application, within the 5 s rule.
        expect_cached()
        machine.sleep(4)
        expect_prompt()
        stop_agent("skagent-policy")

    with subtest("with memfd_secret, the cached PIN lives outside the kernel's direct map"):
        start_agent("skagent-secretmem", askpass_agent, "--secret-memory memfd-secret")
        expect_prompt()
        expect_cached()
        pid = machine.succeed("systemctl show skagent-secretmem -p MainPID --value").strip()
        maps = machine.succeed(f"cat /proc/{pid}/maps")
        assert "secretmem" in maps, "no memfd_secret memory in the agent"
        stop_agent("skagent-secretmem")

    def login(identity: str, command: str = "echo logged-in", forward: bool = False) -> tuple[int, str]:
        agent = "-A" if forward else ""
        return alice(
            f"SSH_AUTH_SOCK=${socket} ssh {agent} -o IdentitiesOnly=yes -i ~/{identity}.pub"
            f" -o StrictHostKeyChecking=accept-new -o BatchMode=yes localhost {shlex.quote(command)}"
        )

    # From the session the agent was forwarded to, back to this machine.
    inner = "ssh -o IdentitiesOnly=yes -i ~/id_nt.pub -o BatchMode=yes localhost echo inner"

    def confirmations() -> list[str]:
        return [line for line in machine.succeed("cat ${promptLog}").splitlines() if line.startswith("Use ")]

    def latest_prompt() -> str:
        return machine.succeed("tail -n 1 ${promptLog}").strip()

    def counts() -> tuple[int, int]:
        return (prompts(), touches())

    # The virtual key sets the present flag from a fresh PIN token even
    # when asked without a touch, unlike a YubiKey (docs/research/test-key.md):
    # what these show is that the key isn't asked for a touch.
    with subtest("a key made with no-touch-required logs in without a touch once the PIN prompt said so"):
        touch()
        alice_ok(
            "${askpass} ssh-keygen -q -t ed25519-sk -O resident -O verify-required -O no-touch-required"
            " -O application=ssh:touchless -N ''' -C alice@touchless -f ~/id_nt"
        )
        alice_ok("echo \"no-touch-required,verify-required $(cat ~/id_nt.pub)\" >> ~/.ssh/authorized_keys")
        alice_ok("echo \"alice $(cat ~/id_nt.pub)\" >> ~/allowed")
        start_agent("skagent-touchless", askpass_agent)
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_nt")
        before = counts()
        status, out = login("id_nt")
        assert status == 0 and "logged-in" in out, out
        # The PIN, asked for with what it grants, and no touch for this one.
        assert counts() == (before[0] + 1, before[1]), (before, counts())
        prompted = latest_prompt()
        assert "Enter PIN for alice@touchless" in prompted, prompted
        assert prompted.endswith(", and then sign logins without a touch until the PIN is forgotten"), prompted
        # The next ones ask nothing.
        before = counts()
        for _ in range(2):
            status, out = login("id_nt")
            assert status == 0 and "logged-in" in out, out
        assert counts() == before, (before, counts())
        assert "the key signs this without a touch until its PIN is forgotten" in journal("skagent-touchless")
        activity = alice_ok("XDG_RUNTIME_DIR=${socketDir} skagent status")
        assert "No touch: logins (" in activity and "local only, until PIN expiry" in activity, activity

    with subtest("signed data and a login through a forwarded agent still take a touch"):
        # ssh-keygen -Y verify doesn't look at the flag: data is touched for.
        before = counts()
        touch()
        alice_ok("rm -f ~/msg.sig && SSH_AUTH_SOCK=${socket} ssh-keygen -Y sign -f ~/id_nt.pub -n test ~/msg")
        assert "Good" in alice_ok("ssh-keygen -Y verify -f ~/allowed -I alice -n test -s ~/msg.sig < ~/msg")
        assert counts() == (before[0], before[1] + 1), (before, counts())
        # The login here goes without; the one from there, through the
        # forwarded agent, takes a touch.
        before = counts()
        touch()
        status, out = login("id_nt", inner, forward=True)
        assert status == 0 and "inner" in out, out
        assert counts() == (before[0], before[1] + 1), (before, counts())

    with subtest("with the PIN cached and nothing granted, askpass confirms first, and a no ends the request"):
        alice_ok("XDG_RUNTIME_DIR=${socketDir} skagent forget")
        assert "No touch:" not in alice_ok("XDG_RUNTIME_DIR=${socketDir} skagent status")
        # Signed data asks for the PIN, which grants nothing.
        before = counts()
        touch()
        alice_ok("rm -f ~/msg.sig && SSH_AUTH_SOCK=${socket} ssh-keygen -Y sign -f ~/id_nt.pub -n test ~/msg")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert "without a touch" not in latest_prompt(), latest_prompt()
        # Said no: no touch, no login.
        machine.succeed("echo no > ${socketDir}/confirm")
        confirmed_before = len(confirmations())
        before = counts()
        status, out = login("id_nt")
        assert status != 0, out
        assert counts() == before, (before, counts())
        said = confirmations()
        assert len(said) == confirmed_before + 1, said
        assert said[-1].startswith("Use alice@touchless") and said[-1].endswith(
            ", and then sign logins without a touch until the PIN is forgotten? Then touch the key"
        ), said[-1]
        # Yes: this login takes the touch, and the next ones none.
        machine.succeed("rm ${socketDir}/confirm")
        before = counts()
        touch()
        status, out = login("id_nt")
        assert status == 0 and "logged-in" in out, out
        assert counts() == (before[0], before[1] + 1), (before, counts())
        before = counts()
        status, out = login("id_nt")
        assert status == 0 and counts() == before, (out, before, counts())

    with subtest("whatever drops the PIN ends the grant"):
        alice_ok("XDG_RUNTIME_DIR=${socketDir} skagent forget")
        before = counts()
        status, out = login("id_nt")
        assert status == 0, out
        # Asked again, with what typing it grants.
        assert counts() == (before[0] + 1, before[1]), (before, counts())
        assert latest_prompt().endswith("until the PIN is forgotten"), latest_prompt()
        stop_agent("skagent-touchless")

    def popup_lines() -> list[str]:
        # Whole lines: the fake popup may be writing the last one.
        return machine.succeed("cat ${socketDir}/log 2>/dev/null || true").split("\n")[:-1]

    def popup_left() -> None:
        """Waits for the last request's popup to leave, so that a mark after
        it sees only what comes next."""
        retry(lambda _last_try: popup_lines()[-1:] == ["exit"], timeout_seconds=15)

    def popup_states(since: int) -> list[dict]:
        """The states the fake popup was shown after its line `since`."""
        return [
            json.loads(line)["state"]
            for line in popup_lines()[since:]
            if line.startswith("{") and json.loads(line)["type"] == "show"
        ]

    def state_names(since: int) -> list[str]:
        return [state["name"] for state in popup_states(since)]

    logins_granted = {"kind": "no-touch", "scope": {"logins": True}}

    with subtest("in the popup, the PIN says what typing it grants, and the next logins show nothing"):
        start_agent("skagent-popup-grant", "--popup /run/current-system/sw/bin/fake-popup")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_nt")
        mark = len(popup_lines())
        touched = touches()
        status, out = login("id_nt")
        assert status == 0 and "logged-in" in out, out
        # The PIN, on a screen that says what it grants, and no touch.
        states = popup_states(mark)
        assert [state["name"] for state in states] == ["finding", "pin", "signed"], states
        assert states[1]["grant"]["what"] == logins_granted, states[1]
        assert 0 < states[1]["grant"]["lasts_ms"] <= 8 * 3600 * 1000, states[1]
        assert touches() == touched
        # The last screen says it is in place.
        assert states[2]["grant"]["what"] == logins_granted, states[2]
        # Its notification counts what it signs, and has a Stop button.
        retry(lambda _last_try: "1 login signed without a touch" in notifications(), timeout_seconds=10)
        popup_left()
        mark = len(popup_lines())
        for _ in range(2):
            status, out = login("id_nt")
            assert status == 0 and "logged-in" in out, out
        # Nothing shows: the popup doesn't open.
        assert popup_lines()[mark:] == [], popup_lines()[mark:]
        assert touches() == touched
        retry(lambda _last_try: "3 logins signed without a touch" in notifications(), timeout_seconds=10)
        # A forwarded login isn't in the grant: a touch, and nothing granted.
        mark = len(popup_lines())
        touch()
        status, out = login("id_nt", inner, forward=True)
        assert status == 0 and "inner" in out, out
        assert touches() == touched + 1
        forwarded = [state for state in popup_states(mark) if state["name"] == "touch"]
        assert forwarded and "grant" not in forwarded[0], forwarded

    with subtest("Stop in the notification ends the grant and keeps the PIN; Esc on the touch grants nothing"):
        # The askpass agent's grant before ended too: count this one.
        ended = notifications().count("takes a touch again")
        machine.succeed("echo stop > ${socketDir}/notifications.press")
        retry(lambda _last_try: notifications().count("takes a touch again") > ended, timeout_seconds=10)
        retry(
            lambda _last_try: "reason=stopped in its notification" in journal("skagent-popup-grant"),
            timeout_seconds=5,
        )
        # With the PIN cached, the touch screen says what the touch grants:
        # Esc ends the request, and nothing is granted.
        machine.succeed("touch ${socketDir}/cancel-touch")
        mark = len(popup_lines())
        touched = touches()
        status, out = login("id_nt")
        assert status != 0, out
        assert state_names(mark) == ["finding", "touch"], state_names(mark)
        assert popup_states(mark)[1]["grant"]["what"] == logins_granted, popup_states(mark)
        machine.succeed("rm ${socketDir}/cancel-touch")
        # The touch it shows agrees: this login takes it, the next none.
        mark = len(popup_lines())
        touch()
        status, out = login("id_nt")
        assert status == 0 and "logged-in" in out, out
        assert state_names(mark) == ["finding", "touch", "signed"], state_names(mark)
        assert "grant" in popup_states(mark)[2], popup_states(mark)
        assert touches() == touched + 2, (touched, touches())
        popup_left()
        mark = len(popup_lines())
        status, out = login("id_nt")
        assert status == 0 and popup_lines()[mark:] == [], popup_lines()[mark:]
        # The PIN was never asked for again.
        assert not any(state["name"] == "pin" for state in popup_states(0)[3:]), popup_states(0)
        # Signed data isn't in the grant: its touch screen grants nothing.
        mark = len(popup_lines())
        touch()
        alice_ok("rm -f ~/msg.sig && SSH_AUTH_SOCK=${socket} ssh-keygen -Y sign -f ~/id_nt.pub -n test ~/msg")
        touches_shown = [state for state in popup_states(mark) if state["name"] == "touch"]
        assert touches_shown and "grant" not in touches_shown[0], touches_shown
        # Queue Stop on the old ID while the next login refreshes the count.
        ended = notifications().count("takes a touch again")
        machine.succeed("touch ${socketDir}/notifications.stop-on-refresh")
        status, out = login("id_nt")
        assert status == 0, out
        retry(lambda _last_try: notifications().count("takes a touch again") > ended, timeout_seconds=10)
        stop_agent("skagent-popup-grant")

    with subtest("forwarded = refuse in the configuration refuses forwarded requests"):
        fingerprint = alice_ok("ssh-keygen -lf ~/id_nt.pub").split()[1]
        alice_ok(f"printf '[keys.\"%s\"]\\nforwarded = \"refuse\"\\n' '{fingerprint}' > ${socketDir}/touchless.toml")
        start_agent("skagent-refuse", askpass_agent, "--config ${socketDir}/touchless.toml")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_nt")
        before = counts()
        status, out = login("id_nt", inner, forward=True)
        # The login here with the PIN and without a touch; the one through
        # the forwarded agent refused, without a touch.
        assert status != 0 and "inner" not in out, out
        assert counts() == (before[0] + 1, before[1]), (before, counts())
        assert "refuses requests through a forwarded agent" in journal("skagent-refuse")
        stop_agent("skagent-refuse")

    with subtest("forwarded = allow: the PIN prompt grants forwarded logins too, and they go without a touch"):
        alice_ok(f"printf '[keys.\"%s\"]\\nforwarded = \"allow\"\\n' '{fingerprint}' > ${socketDir}/allow.toml")
        start_agent("skagent-allow", askpass_agent, "--config ${socketDir}/allow.toml")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_nt")
        before = counts()
        status, out = login("id_nt", inner, forward=True)
        # The PIN here, asked for with what it grants; no touch, here or
        # through the forwarded agent.
        assert status == 0 and "inner" in out, out
        assert counts() == (before[0] + 1, before[1]), (before, counts())
        assert latest_prompt().endswith(
            ", and then sign logins, also for the hosts you forward your agent to, without a touch until the PIN is forgotten"
        ), latest_prompt()
        stop_agent("skagent-allow")

    with subtest("without PIN caching there is no grant: a touch, and no prompt promises one"):
        start_agent("skagent-uncached", askpass_agent, "--pin-lifetime 0")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_nt")
        for _ in range(2):
            before = counts()
            touch()
            status, out = login("id_nt")
            assert status == 0 and "logged-in" in out, out
            # The PIN each time, and the touch: an ordinary request.
            assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
            prompted = latest_prompt()
            assert "Enter PIN for alice@touchless" in prompted and "without a touch" not in prompted, prompted
        assert "the key signs this without a touch" not in journal("skagent-uncached")
        stop_agent("skagent-uncached")

    with subtest("pinentry asks, shows errors, and its PIN is cached too"):
        # At debug level: the unplug below is to be seen noticed.
        start_agent("skagent-pinentry", "--pinentry /run/current-system/sw/bin/test-pinentry --log skagent=debug")
        expect_prompt()
        expect_cached()
        commands = machine.succeed("cat ${pinentryLog}")
        assert "SETDESC Enter the PIN of the security key holding%0Aalice@virtual" in commands, commands
        assert "SETERROR" not in commands, commands
        alice_ok("XDG_RUNTIME_DIR=${socketDir} skagent forget")
        machine.succeed("echo 000000 > ${answerFile}")
        status, out = sign()
        assert status != 0, out
        machine.succeed("echo ${pin} > ${answerFile}")
        expect_prompt()
        assert "SETERROR The previous PIN was wrong" in machine.succeed("cat ${pinentryLog}")
        expect_cached()

    with subtest("an unplugged key's PIN is dropped, a replugged key gets none"):
        machine.succeed("systemctl stop testkey")
        machine.wait_until_fails("fido2-token -L | grep -F 'test key one' >/dev/null")
        # Noticed as it happens (the node leaving /dev), not at the 15 s sweep.
        retry(
            lambda _last_try: "dropped the cached PINs of unplugged security keys" in journal("skagent-pinentry"),
            timeout_seconds=5,
        )
        assert "unplugged=true" in journal("skagent-pinentry"), "the unplug wasn't noticed by the watcher"
        # Same serial, like a real replug: recognized without selection, but
        # the cached PIN stays behind with the old plug-in.
        read = journal("skagent-pinentry").count("read the security key's serial")
        machine.succeed("${startTestkey "testkey-replugged" "test key one"} --serial 12345678")
        machine.wait_until_succeeds("fido2-token -L | grep -F 'test key one' >/dev/null")
        # Its serial is read as it is plugged in, before a request asks.
        retry(
            lambda _last_try: journal("skagent-pinentry").count("read the security key's serial") > read,
            timeout_seconds=5,
        )
        reads = [line for line in journal("skagent-pinentry").splitlines() if "read the security key's serial" in line]
        assert "serial=12345678" in reads[-1], reads
        # The virtual key lost its credentials with the restart, so the
        # signature fails either way; what matters is that the PIN was asked
        # for instead of being sent to the new device.
        before = prompts()
        touch()
        status, out = sign()
        assert status != 0, f"signed with a credential the new key doesn't have: {out}"
        assert prompts() == before + 1, "the cached PIN went to a replugged device"

    with subtest("PINs never reach the journal"):
        for unit in [
            "skagent",
            "skagent-short",
            "skagent-idle",
            "skagent-no-cache",
            "skagent-policy",
            "skagent-secretmem",
            "skagent-touchless",
            "skagent-refuse",
            "skagent-allow",
            "skagent-pinentry",
        ]:
            assert "${pin}" not in messages(unit), f"PIN in the journal of {unit}"
  '';
}
