# Two distinct authenticators and PINs, and two keys on one of them. A
# wrong-device cached PIN would cost a retry, which this test checks in
# addition to prompt/touch counts.
#
# Two keys with different PINs; selection before prompting, independent
# caches, parallel bound signing, removal, cancellation, replacement, a key
# that gives up waiting during selection, and a client hanging up during
# selection. Also two SSH keys on one security key: separate bindings and PIN
# caches, a wrong PIN for one makes the other's cached PIN unusable (shared
# retry counter), and their signatures queue on the device. Checks retry
# counters stay at 8.
{
  pkgs,
  package,
  testkey,
}:
let
  common = import ./common.nix { inherit pkgs; };
  dir = "/run/skagent-alice";
  socket = "${dir}/skagent/default/ssh.sock";
  prompts = "${dir}/prompts";
  notifications = common.notificationSetup dir;
  askpass = pkgs.writeShellApplication {
    name = "multi-askpass";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      printf '%s\n' "$1" >> ${prompts}
      case "$1" in
        *personal*) cat ${dir}/personal-pin ;;
        *work*) cat ${dir}/work-pin ;;
        *) exit 1 ;;
      esac
    '';
  };
in
pkgs.testers.runNixOSTest {
  name = "skagent-multiple-keys";
  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      package
      testkey
      common.testAskpass
      common.fakeNotifications
      pkgs.openssh
      pkgs.libfido2
    ];
    security.polkit.enable = true;
    users.users.alice.isNormalUser = true;
  };
  testScript = ''
    import re
    import shlex

    def alice(command: str) -> str:
        return machine.succeed(f"su - alice -c {shlex.quote(command)} 2>&1")

    def journal(unit: str) -> str:
        return machine.succeed(f"journalctl -u {unit} --no-pager -o cat")

    def messages(unit: str) -> str:
        # The journal without the time of day: its microseconds are six
        # digits, and now and then they spell a PIN.
        return re.sub(r"T\d\d:\d\d:\d\d\.\d+Z", "", journal(unit))

    def count(key: str, operation: str, event: str = "requested") -> int:
        return journal(f"key-{key}").count(f'touch {event} operation="{operation}"')

    def prompts() -> int:
        return machine.succeed("cat ${prompts} 2>/dev/null || true").count("Enter PIN")

    def touch(key: str) -> None:
        machine.succeed(f"touch /run/{key}-touch")

    def device(key: str) -> str:
        return machine.succeed(f"fido2-token -L | grep -F 'multi-{key}' | cut -d: -f1").strip()

    def retries(key: str) -> None:
        info = machine.succeed(f"fido2-token -I {device(key)}")
        assert "pin retries: 8" in info, (key, info)

    def start_key(key: str, pin: str, extra: str = "") -> None:
        machine.succeed(
            f"systemd-run --unit key-{key} --setenv SKAGENT_TESTKEY_PIN={pin}"
            f" ${testkey}/bin/skagent-testkey --name multi-{key} --touch file --touch-file /run/{key}-touch {extra}"
        )
        machine.wait_until_succeeds(f"fido2-token -L | grep -F multi-{key} >/dev/null")

    def start_sign(key: str, unit: str) -> None:
        alice(f"echo {unit} > ~/{unit}")
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice --setenv SSH_AUTH_SOCK=${socket}"
            f" ${pkgs.openssh}/bin/ssh-keygen -Y sign -f /home/alice/{key}.pub -n test /home/alice/{unit}"
        )

    def finished(unit: str, success: bool = True) -> None:
        machine.wait_until_succeeds(
            f"systemctl show {unit} -p ActiveState --value | grep -E '^(inactive|failed)$' >/dev/null"
        )
        status = machine.succeed(f"systemctl show {unit} -p ExecMainStatus --value").strip()
        assert (status == "0") == success, (unit, status, journal(unit), journal("skagent"))

    def verify(key: str, unit: str) -> None:
        out = alice(f"ssh-keygen -Y verify -f ~/{key}.allowed -I alice -n test -s ~/{unit}.sig < ~/{unit}")
        assert "Good" in out, out

    def wait_selections_idle() -> None:
        # Unselected probes get CTAPHID_CANCEL when they are dropped; wait
        # until every key answered its selection request.
        for key in ["work", "personal"]:
            retry(lambda _last_try: count(key, "select") == count(key, "select", "answered"), timeout_seconds=15)

    def gave_up(key: str) -> int:
        return journal(f"key-{key}").count("outcome=TimedOut")

    # `key` is the virtual security key, `stub` the SSH key on it (by default
    # the one named after the security key).
    def select_and_sign(key: str, unit: str, stub: str = "") -> None:
        stub = stub or key
        selections = count(key, "select")
        assertions = count(key, "getAssertion")
        asked = prompts()
        start_sign(stub, unit)
        retry(lambda _last_try: count(key, "select") == selections + 1, timeout_seconds=10)
        assert prompts() == asked, "asked before the user chose a device"
        touch(key)
        retry(lambda _last_try: count(key, "getAssertion") == assertions + 1, timeout_seconds=10)
        touch(key)
        finished(unit)
        verify(stub, unit)
        assert prompts() == asked + 1, "first use must ask for this device's PIN"
        wait_selections_idle()
        retries("work")
        retries("personal")

    def bound_sign(key: str, unit: str, prompt: bool = False, stub: str = "") -> None:
        stub = stub or key
        selected = count(key, "select")
        asserted = count(key, "getAssertion")
        asked = prompts()
        touch(key)
        start_sign(stub, unit)
        finished(unit)
        verify(stub, unit)
        assert count(key, "select") == selected, "lost a live binding"
        assert count(key, "getAssertion") == asserted + 1, "signature didn't need exactly one touch"
        assert prompts() == asked + int(prompt), (key, asked, prompts())

    machine.start()
    machine.wait_for_unit("multi-user.target")
    machine.succeed("install -d -m 0700 -o alice -g users ${dir}")
    machine.succeed("${builtins.elemAt notifications.start 0}")
    machine.wait_for_file("${dir}/bus")
    machine.succeed("${builtins.elemAt notifications.start 1}")
    machine.wait_until_succeeds("${notifications.ready}")

    with subtest("enroll two verify-required keys with different PINs"):
        for key, pin in [("work", "246810"), ("personal", "135790")]:
            start_key(key, pin)
            alice(f"umask 077; echo {pin} > ${dir}/{key}-pin")
            touch(key)
            alice(
                f"SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER={pin}"
                f" ssh-keygen -q -t ed25519-sk -O resident -O verify-required -O device={device(key)}"
                f" -O application=ssh:{key} -N ''' -C {key} -f ~/{key}"
            )
            alice(f"echo \"alice $(cat ~/{key}.pub)\" > ~/{key}.allowed")
        machine.succeed(
            "systemd-run --unit skagent --uid alice"
            " --setenv DBUS_SESSION_BUS_ADDRESS=${notifications.address}"
            # No pairing: its first-use touch is vm-popup's subject.
            " --setenv XDG_RUNTIME_DIR=${dir} ${package}/bin/skagent serve --no-pairing --askpass ${askpass}/bin/multi-askpass"
        )
        machine.wait_for_file("${socket}")
        retry(lambda _last_try: "machine sleeps (logind)" in journal("skagent"), timeout_seconds=10)
        alice("SSH_AUTH_SOCK=${socket} ssh-add ~/work ~/personal")

    with subtest("no selection touch means no PIN prompt or retry consumed"):
        asked = prompts()
        start_sign("work", "untouched-selection")
        finished("untouched-selection", success=False)
        wait_selections_idle()
        assert prompts() == asked
        retries("work")
        retries("personal")

    with subtest("unknown credentials are selected by touch before asking for a PIN"):
        select_and_sign("work", "select-work")
        select_and_sign("personal", "select-personal")
        shown = machine.succeed("cat ${dir}/notifications")
        for key in ["work", "personal"]:
            selection = re.search(rf"notify (\d+) Touch the security key to use \| The one holding {key} ", shown)
            assert selection, shown
            number = selection.group(1)
            retry(lambda _last_try: f"close {number}\n" in machine.succeed("cat ${dir}/notifications"), timeout_seconds=5)

    with subtest("each cached PIN goes only to its bound device"):
        bound_sign("personal", "personal-cached")
        bound_sign("work", "work-cached")
        bound_sign("personal", "personal-cached-again")
        retries("work")
        retries("personal")

    with subtest("waiting for work's touch does not block personal"):
        waiting = count("work", "getAssertion")
        asked = prompts()
        start_sign("work", "parallel-work")
        retry(lambda _last_try: count("work", "getAssertion") == waiting + 1, timeout_seconds=5)
        bound_sign("personal", "parallel-personal")
        # Work is still waiting, personal has already signed and verified.
        assert machine.succeed("systemctl show parallel-work -p ActiveState --value").strip() == "active"
        touch("work")
        finished("parallel-work")
        verify("work", "parallel-work")
        assert prompts() == asked

    with subtest("a second key on the same security key has its own binding and PIN cache"):
        # Another application: a second resident key with the same application
        # and user would replace the first one on the device.
        touch("work")
        alice(
            "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=246810"
            f" ssh-keygen -q -t ed25519-sk -O resident -O verify-required -O device={device('work')}"
            " -O application=ssh:deploy -N ''' -C work-deploy -f ~/work-deploy"
        )
        alice("echo \"alice $(cat ~/work-deploy.pub)\" > ~/work-deploy.allowed")
        alice("SSH_AUTH_SOCK=${socket} ssh-add ~/work-deploy")
        # Work's binding and cached PIN don't carry over: with two devices
        # connected, the new key is selected by touch and asks for the (same)
        # PIN once more. A PIN cached for one key never signs with another.
        select_and_sign("work", "deploy-first", stub="work-deploy")
        bound_sign("work", "deploy-cached", stub="work-deploy")
        bound_sign("work", "work-still-cached")
        retries("work")

    with subtest("a wrong PIN for one key on a security key makes the other key ask again"):
        alice("SSH_AUTH_SOCK=${socket} ssh-add -d ~/work-deploy && SSH_AUTH_SOCK=${socket} ssh-add ~/work-deploy")
        alice("echo 000000 > ${dir}/work-pin")
        selections = count("work", "select")
        asked = prompts()
        start_sign("work-deploy", "deploy-wrong-pin")
        retry(lambda _last_try: count("work", "select") == selections + 1, timeout_seconds=10)
        touch("work")
        finished("deploy-wrong-pin", success=False)
        wait_selections_idle()
        assert prompts() == asked + 1
        assert "pin retries: 7" in machine.succeed(f"fido2-token -I {device('work')}")
        alice("echo 246810 > ${dir}/work-pin")
        # Work's PIN is still cached, but the shared retry counter changed
        # since it was stored, so it isn't used until the user enters it again.
        bound_sign("work", "work-after-wrong-pin", prompt=True)
        assert "the PIN retry counter changed from 8 to 7" in journal("skagent")
        retries("work")

    with subtest("two keys on one security key sign one after the other"):
        select_and_sign("work", "deploy-again", stub="work-deploy")
        selections = count("work", "select")
        asserted = count("work", "getAssertion")
        asked = prompts()
        start_sign("work", "same-device-work")
        start_sign("work-deploy", "same-device-deploy")
        retry(lambda _last_try: count("work", "getAssertion") == asserted + 1, timeout_seconds=10)
        touch("work")
        retry(lambda _last_try: count("work", "getAssertion") == asserted + 2, timeout_seconds=10)
        touch("work")
        finished("same-device-work")
        finished("same-device-deploy")
        verify("work", "same-device-work")
        verify("work-deploy", "same-device-deploy")
        assert prompts() == asked, "a cached PIN was asked for again"
        assert count("work", "select") == selections, "a bound key needed selection"
        retries("work")
        alice("SSH_AUTH_SOCK=${socket} ssh-add -d ~/work-deploy")

    with subtest("forget evicts PINs but preserves both device bindings"):
        alice("XDG_RUNTIME_DIR=${dir} skagent forget")
        bound_sign("work", "work-forgotten", prompt=True)
        bound_sign("personal", "personal-forgotten", prompt=True)

    with subtest("removing one identity leaves the other PIN cached"):
        alice("SSH_AUTH_SOCK=${socket} ssh-add -d ~/work && SSH_AUTH_SOCK=${socket} ssh-add ~/work")
        bound_sign("personal", "personal-unaffected")
        select_and_sign("work", "work-readded")

    with subtest("cancelling selection asks for no PIN and costs no retries"):
        alice("SSH_AUTH_SOCK=${socket} ssh-add -d ~/work && SSH_AUTH_SOCK=${socket} ssh-add ~/work")
        selecting = count("work", "select")
        asked = prompts()
        start_sign("work", "cancel-selection")
        retry(lambda _last_try: count("work", "select") == selecting + 1, timeout_seconds=10)
        alice("XDG_RUNTIME_DIR=${dir} skagent forget")
        finished("cancel-selection", success=False)
        wait_selections_idle()
        assert prompts() == asked
        retries("work")
        retries("personal")
        select_and_sign("work", "work-after-cancel")
        bound_sign("personal", "personal-after-cancel", prompt=True)

    with subtest("remove-all clears both bindings as well as both PINs"):
        alice("SSH_AUTH_SOCK=${socket} ssh-add -D && SSH_AUTH_SOCK=${socket} ssh-add ~/work ~/personal")
        select_and_sign("personal", "personal-after-clear")
        select_and_sign("work", "work-after-clear")

    with subtest("a replacement device never receives the old device's cached PIN"):
        machine.succeed("systemctl stop key-work")
        machine.wait_until_fails("fido2-token -L | grep -F multi-work >/dev/null")
        bound_sign("personal", "personal-without-work")
        # A different PIN and no credentials after restarting the virtual key.
        alice("echo 999999 > ${dir}/work-pin")
        start_key("work", "999999")
        selecting = count("work", "select")
        asked = prompts()
        start_sign("work", "replacement")
        retry(lambda _last_try: count("work", "select") == selecting + 1, timeout_seconds=10)
        assert prompts() == asked, "prompted before selection"
        touch("work")
        finished("replacement", success=False)
        wait_selections_idle()
        assert prompts() == asked + 1, "reused a PIN from the old device"
        retries("work")
        retries("personal")
        bound_sign("personal", "personal-after-replacement")

    with subtest("a key that gives up waiting drops out of selection, the others still count"):
        # Like a YubiKey that stops blinking: answers OPERATION_DENIED after 1s.
        start_key("impatient", "424242", "--touch-timeout 1")
        alice("SSH_AUTH_SOCK=${socket} ssh-add -d ~/personal && SSH_AUTH_SOCK=${socket} ssh-add ~/personal")
        timed_out = gave_up("impatient")
        selections = count("personal", "select")
        asserted = count("personal", "getAssertion")
        asked = prompts()
        start_sign("personal", "after-impatient")
        retry(lambda _last_try: gave_up("impatient") == timed_out + 1, timeout_seconds=10)
        retry(lambda _last_try: count("personal", "select") == selections + 1, timeout_seconds=10)
        machine.sleep(1)
        state = machine.succeed("systemctl show after-impatient -p ActiveState --value").strip()
        assert state == "active", f"selection ended when one key gave up: {state}, {journal('skagent')}"
        assert prompts() == asked, "asked for a PIN before a key was chosen"
        touch("personal")
        retry(lambda _last_try: count("personal", "getAssertion") == asserted + 1, timeout_seconds=10)
        touch("personal")
        finished("after-impatient")
        verify("personal", "after-impatient")
        assert prompts() == asked + 1
        assert "dropped out of touch selection" in journal("skagent")
        wait_selections_idle()
        retries("personal")
        retries("impatient")
        machine.succeed("systemctl stop key-impatient")
        machine.wait_until_fails("fido2-token -L | grep -F multi-impatient >/dev/null")

    with subtest("a client that hangs up during selection frees all keys at once"):
        alice("SSH_AUTH_SOCK=${socket} ssh-add -d ~/personal && SSH_AUTH_SOCK=${socket} ssh-add ~/personal")
        hangup_keys = ["work", "personal"]
        hangup_selects = {key: count(key, "select") for key in hangup_keys}
        hangup_cancels = {key: journal(f"key-{key}").count("outcome=Cancelled") for key in hangup_keys}
        asked = prompts()
        start_sign("personal", "hangup-select")
        for key in hangup_keys:
            retry(lambda _last_try: count(key, "select") == hangup_selects[key] + 1, timeout_seconds=10)
        machine.succeed("systemctl kill --signal=KILL hangup-select")
        for key in hangup_keys:
            retry(
                lambda _last_try: journal(f"key-{key}").count("outcome=Cancelled") == hangup_cancels[key] + 1,
                timeout_seconds=3,
            )
        assert "the client disconnected" in journal("skagent")
        assert prompts() == asked, "asked for a PIN for a client that left"
        # Nobody waits out the abandoned selection: the next one starts now.
        select_and_sign("personal", "after-hangup-select")

    with subtest("PINs are absent from the agent journal"):
        for pin in ["246810", "135790", "999999"]:
            assert pin not in messages("skagent"), "PIN leaked"
  '';
}
