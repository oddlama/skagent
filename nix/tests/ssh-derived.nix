# SSH keys derived from a (virtual) security key, end to end: `skagent ssh
# new` makes them, stock ssh logs in with them against a real sshd, and
# stock ssh-keygen verifies what they signed. Every signature derives the
# key anew, with the PIN (cached) and a touch. Also: what is checked before
# a key signs, the PIN its credential's keys share, removal and recovery,
# ssh.toml as recovery data, pairing, and creation cancelled.
#
# Derived SSH keys with sshd and `ssh-keygen -Y verify`: `skagent ssh new`
# (without `--create-credential` a bare security key makes nothing, after the
# PIN and before a touch, with pairing on too, and the command line names it;
# with it the PIN and two touches, one for a second key), ended by its client
# at the PIN prompt and at either touch with nothing made, logins and
# signatures for a touch each, none without, the keys across a restart, an
# answer the virtual key changed refused with no PIN cached, a derivation that
# gives another key than `ssh.toml` says refused, a forwarded login touched
# for and refused with `forwarded = "refuse"`, the shared PIN under the
# strictest `--pin-policy` (a key that joins, one that leaves, a login queued
# behind a creation), a PIN rejected while creating dropping the key's cached
# PIN, removal (`ssh-add -d`, `-D`) and `skagent ssh recover`, a key that
# can't be written down not made, an `ssh.toml` that can't be read kept,
# pairing when a key is made and proved after a replug, the popup's
# `create-ssh-key` states, `skagent ssh list` and `skagent status`, a key this
# machine never knew recovered by its line or its descriptor (the popup's
# `recover-ssh-key`) and a line whose key isn't its descriptor's refused,
# `skagent load` adding the keys the configuration names for this security key
# (not one for another, not a removed one) and their first uses checking them
# (a stranger's let go of), a configured destination allowing a login to
# localhost and one without a host key allowing nothing, a stalled host file
# skipped unless needed and bounded even on shutdown, signed data refused
# for a key with destinations. Unlocked keys: the unlock offered in the first
# use's prompt, confirmed with a cached PIN and a no ending the request,
# `skagent ssh unlock`, signed data and forwarded logins taking a confirming
# touch instead of a derivation (the forwarded one after askpass warned that a
# remote host uses the key in memory, a no ending it; a confirmation changed
# on its way signing nothing; a detached key away from its security key
# waiting for it), with `forwarded = "allow"` the unlock covering forwarded
# logins, a second instance without those keys, the notification
# counting and its Stop, held keys listed first, and every end (agent lock,
# session lock, suspend, forget, unplug but not for `unlocked-detached`,
# removal, `-D`, forget during the unlock's touch, lifetime, idle time).
# Reject a fresh proof on an already recognized attachment: ordinary
# derivation, confirmation with an unlocked seed, recovery, load, creation
# and age decryption must all stop before using the PIN.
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
  # While this exists, the test key changes a derivation's answer after
  # signing it, as a relay that read it would.
  tamperFile = "/run/testkey-tamper";
  denyProof = "/run/testkey-deny-proof";
  answerFile = "${socketDir}/pin";
  promptLog = "${socketDir}/prompts";
  # What the fake popup was shown; it answers with the PIN in the answer file.
  popupLog = "${socketDir}/log";
  # While this exists, the askpass holds its prompt open.
  gateFile = "${socketDir}/gate";
  # Answers for one prompt each, before the answer file's.
  answerOnce = "${socketDir}/once";
  # What askpass answers a confirmation with, while it exists: yes without.
  confirmFile = "${socketDir}/confirm";
  # While this exists, the test key is unplugged, keeping its credentials.
  unpluggedFile = "/run/testkey-unplugged";
  # A session bus with a notification service that records what it shows.
  notifications = common.notificationSetup socketDir;
  notificationLog = "${socketDir}/notifications";
  # What alice's commands need to find the agent.
  environment = "XDG_RUNTIME_DIR=${socketDir} SSH_AUTH_SOCK=${socket}";
in
pkgs.testers.runNixOSTest {
  name = "skagent-ssh-derived";

  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      package
      testkey
      common.fakeNotifications
      common.fakePopup
      common.testAskpass
      pkgs.age
      pkgs.libfido2
      pkgs.openssh
    ];
    services.openssh.enable = true;
    security.polkit.enable = true;
    # Real logind PrepareForSleep, without suspending the test driver.
    systemd.services.systemd-suspend.serviceConfig.ExecStart = [
      ""
      "${pkgs.coreutils}/bin/sleep 1"
    ];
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

    def cancels() -> int:
        return journal("testkey").count("outcome=Cancelled")

    def prompts() -> int:
        return machine.succeed("cat ${promptLog} 2>/dev/null || true").count("Enter PIN")

    def counts() -> tuple[int, int]:
        return (prompts(), touches())

    def touch() -> None:
        machine.succeed("touch ${touchFile}")

    def touched() -> None:
        """Touches the key once it asks, and waits until it took the touch."""
        touch()
        machine.wait_until_fails("test -e ${touchFile}", timeout=30)

    def background(command: str, job: str = "job") -> None:
        """Runs `command` as alice without waiting: its output goes to ~/JOB.out, its exit status to ~/JOB.status."""
        alice_ok(f"rm -f ~/{job}.out ~/{job}.status")
        script = f"export ${environment}; {command} > ~/{job}.out 2>&1; echo $? > ~/{job}.status"
        machine.succeed(f"su - alice -c {shlex.quote(script)} >/dev/null 2>&1 &")

    def finished(job: str = "job") -> tuple[int, str]:
        machine.wait_for_file(f"/home/alice/{job}.status")
        status = int(machine.succeed(f"cat /home/alice/{job}.status").strip())
        return status, machine.succeed(f"cat /home/alice/{job}.out")

    def touching(command: str, count: int) -> tuple[int, str]:
        """Runs `command` and touches the key `count` times, each once the key took the one before."""
        background(command)
        for _ in range(count):
            touched()
        return finished()

    def login_command(key: str) -> str:
        return (
            f"ssh -o IdentitiesOnly=yes -i ~/{key} -o StrictHostKeyChecking=accept-new"
            " -o BatchMode=yes localhost echo logged-in"
        )

    def login(key: str) -> tuple[int, str]:
        """A login with the derived key in `key`, one touch offered."""
        touch()
        return alice(login_command(key))

    def logged_in(key: str) -> None:
        status, out = login(key)
        assert status == 0 and "logged-in" in out, out

    def fingerprint(key: str) -> str:
        return alice_ok(f"ssh-keygen -lf ~/{key}").split()[1]

    def listed() -> str:
        """What ssh-add -L lists; it exits 1 when that is nothing."""
        return alice("ssh-add -L")[1]

    def start_agent(
        unit: str,
        *args: str,
        popup: bool = False,
        pairing: bool = False,
        instance: str = "default",
        bus: bool = False,
    ) -> None:
        socket = f"${socketDir}/skagent/{instance}/ssh.sock"
        prompt = "--popup /run/current-system/sw/bin/fake-popup" if popup else "--askpass /run/current-system/sw/bin/test-askpass"
        no_pairing = "" if pairing else "--no-pairing"
        session_bus = " --setenv DBUS_SESSION_BUS_ADDRESS=${notifications.address}" if bus else ""
        # The same transient notifier handles touches and plug-in waits.
        silent = "" if bus else "--no-touch-notification"
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice --setenv SKAGENT_INSTANCE={instance}{session_bus}"
            " --setenv SKAGENT_TEST_ANSWER_FILE=${answerFile}"
            " --setenv SKAGENT_TEST_ASKPASS_LOG=${promptLog}"
            " --setenv SKAGENT_TEST_ASKPASS_GATE=${gateFile}"
            " --setenv SKAGENT_TEST_ANSWER_ONCE=${answerOnce}"
            " --setenv SKAGENT_TEST_CONFIRM_FILE=${confirmFile}"
            " --setenv SKAGENT_TEST_POPUP_DIR=${socketDir}"
            f" --setenv XDG_RUNTIME_DIR=${socketDir} ${package}/bin/skagent serve {no_pairing} {silent}"
            f" {prompt} {' '.join(args)}"
        )
        machine.wait_for_file(socket)
        if socket == "${socket}":
            machine.wait_for_file("${controlSocket}")
        retry(lambda _last_try: "machine sleeps (logind)" in journal(unit), timeout_seconds=10)

    def latest_prompt() -> str:
        return machine.succeed("tail -n 1 ${promptLog}").strip()

    def confirmations() -> list[str]:
        return [line for line in machine.succeed("cat ${promptLog}").splitlines() if line.startswith("Use ")]

    def quietly(key: str) -> None:
        """A login with `key` that asks nothing: no PIN, no touch."""
        before = counts()
        status, out = alice(login_command(key))
        assert status == 0 and "logged-in" in out, out
        assert counts() == before, (before, counts())

    def stop_agent(unit: str) -> None:
        machine.succeed(f"systemctl stop {unit}")
        machine.wait_until_fails("test -e ${socket}")
        machine.wait_until_fails("test -e ${controlSocket}")

    descriptor = r"skagent:v1:portable:touch:[0-9a-f]{32}"
    state = "/home/alice/.local/state/skagent/default/ssh.toml"
    created = 'touch requested operation="makeCredential" rp_id="skagent:ssh"'
    derivation = 'touch requested operation="getAssertion" rp_id="skagent:ssh"'
    hung_up = "the client disconnected, its request was cancelled"
    derived_login = "-o IdentitiesOnly=yes -i ~/derived.pub -o BatchMode=yes localhost"
    # From the session the agent was forwarded to, back to this machine.
    inner = f"ssh {derived_login} echo inner"

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("sshd.service")
    machine.wait_until_succeeds("loginctl show-user alice -p Sessions --value | grep . >/dev/null")
    machine.succeed(
        "systemd-run --unit testkey --setenv SKAGENT_TESTKEY_PIN=${pin}"
        " ${testkey}/bin/skagent-testkey --touch file --touch-file ${touchFile}"
        " --touch-timeout 3 --name 'test key one' --tamper-file ${tamperFile} --deny-pairing-file ${denyProof}"
        " --unplugged-file ${unpluggedFile}"
    )
    machine.wait_until_succeeds("fido2-token -L | grep -F 'test key one' >/dev/null")
    machine.succeed("install -d -m 0700 -o alice -g users ${socketDir}")
    machine.succeed("install -m 0600 -o alice -g users /dev/null ${answerFile}")
    machine.succeed("echo ${pin} > ${answerFile}")
    start_agent("skagent")

    with subtest("creating a key ends with its client: at the PIN prompt, and at the touch for its credential"):
        # At the PIN prompt, held open: nothing is asked of the key.
        machine.succeed("install -m 0600 -o alice -g users /dev/null ${gateFile}")
        before = counts()
        background("skagent ssh new")
        retry(lambda _last_try: prompts() == before[0] + 1, timeout_seconds=15)
        machine.succeed("pkill -f '^skagent ssh new'")
        status, out = finished()
        assert status != 0, out
        retry(lambda _last_try: hung_up in journal("skagent"), timeout_seconds=10)
        machine.succeed("rm ${gateFile}")
        assert touches() == before[1], "the key was asked"
        # At the touch that creates the credential: cancelled on the key,
        # which takes back what it made.
        background("skagent ssh new --create-credential")
        retry(lambda _last_try: created in journal("testkey"), timeout_seconds=15)
        machine.succeed("pkill -f '^skagent ssh new'")
        status, out = finished()
        assert status != 0, out
        retry(lambda _last_try: cancels() == 1, timeout_seconds=10)
        assert "removed credentials created without a touch" in journal("testkey")
        # Nothing of either is known.
        machine.fail(f"test -e {state}")
        assert "ssh-ed25519" not in listed()

    with subtest("without --create-credential a security key without the credential makes nothing, after the PIN and before a touch"):
        before = counts()
        made = journal("testkey").count(created)
        status, out = alice("skagent ssh new --comment 'work laptop'")
        assert status != 0, out
        assert "test key one holds no credential SSH keys are derived from" in out, out
        assert "repeat the same command with `--create-credential` added" in out, out
        assert counts() == (before[0] + 1, before[1]), (before, counts())
        assert journal("testkey").count(created) == made
        assert "creating one wasn't asked for: nothing is made" in journal("skagent")
        machine.fail(f"test -e {state}")
        status, out = alice("skagent ssh recover skagent:v1:portable:touch:" + "01" * 16)
        assert status != 0 and "use the original security key" in out, out
        assert journal("testkey").count(created) == made
        # With pairing on, too: refused before skagent's pairing would go
        # on the key, with no touch for it.
        stop_agent("skagent")
        start_agent("skagent-refusing", pairing=True)
        before = counts()
        status, out = alice("skagent ssh new")
        assert status != 0 and "holds no credential SSH keys are derived from" in out, out
        assert counts() == (before[0] + 1, before[1]), (before, counts())
        assert 'rp_id="skagent:pairing"' not in journal("testkey")
        stop_agent("skagent-refusing")
        start_agent("skagent")

    with subtest("a new key takes the PIN and two touches, and comes with its recovery descriptor"):
        before = counts()
        made = journal("testkey").count(created)
        status, out = touching("skagent ssh new --create-credential --comment 'work laptop'", 2)
        assert status == 0, out
        line = out.splitlines()[0]
        assert re.fullmatch(rf"ssh-ed25519 AAAA\S+ {descriptor} work laptop", line), line
        assert counts() == (before[0] + 1, before[1] + 2), (before, counts())
        key_log = journal("testkey")
        assert key_log.count(created) == made + 1, key_log
        assert "credential created rp_id=skagent:ssh discoverable=true cred_protect=3" in key_log, key_log
        alice_ok(f"echo {shlex.quote(line)} > ~/derived.pub")
        # ssh finds it in the agent, with its comment.
        assert line in listed()
        assert machine.succeed(f"stat -c %a {state}").strip() == "600"
        assert re.search(rf'comment = "{descriptor} work laptop"', machine.succeed(f"cat {state}"))

    with subtest("a login takes a touch and the cached PIN"):
        alice_ok("install -d -m 700 ~/.ssh && cp ~/derived.pub ~/.ssh/authorized_keys")
        before = counts()
        logged_in("derived.pub")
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
        touched_before = touches()
        status, out = alice(login_command("derived.pub"))
        assert status != 0 and "logged-in" not in out, out
        assert touches() == touched_before + 1

    with subtest("a second key on the same security key takes one touch, and is another key"):
        before = counts()
        made = journal("testkey").count(created)
        status, out = touching("skagent ssh new", 1)
        assert status == 0, out
        second = out.splitlines()[0]
        assert re.fullmatch(rf"ssh-ed25519 AAAA\S+ {descriptor}", second), second
        assert second.split()[1] != line.split()[1], "the same key twice"
        # Creating asks for the PIN afresh; the credential is there.
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert journal("testkey").count(created) == made
        alice_ok(f"echo {shlex.quote(second)} > ~/second.pub && cat ~/second.pub >> ~/.ssh/authorized_keys")
        logged_in("second.pub")

    with subtest("the keys are remembered across a restart, their PIN isn't"):
        stop_agent("skagent")
        start_agent("skagent-again")
        keys = listed()
        assert line in keys and second in keys, keys
        before = counts()
        logged_in("derived.pub")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())

    with subtest("an answer changed on its way is refused, and nothing of it is kept"):
        alice_ok("skagent forget")
        machine.succeed("touch ${tamperFile}")
        before = counts()
        status, out = login("derived.pub")
        assert status != 0 and "logged-in" not in out, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert "changed a derivation's answer after it was signed" in journal("testkey")
        assert "isn't signed by the credential skagent knows" in journal("skagent-again")
        machine.succeed("rm ${tamperFile}")
        before = counts()
        logged_in("derived.pub")
        # The PIN of the refused answer wasn't cached.
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())

        # Through a forwarded agent: a touch, like here.
        before = counts()
        status, out = touching(f"ssh -A {derived_login} {shlex.quote(inner)}", 2)
        assert status == 0 and "inner" in out, out
        assert counts() == (before[0], before[1] + 2), (before, counts())
        stop_agent("skagent-again")

    with subtest("forwarded = refuse in the configuration refuses forwarded requests"):
        alice_ok(
            f"printf '[keys.\"%s\"]\\nforwarded = \"refuse\"\\n' '{fingerprint('derived.pub')}'"
            " > ${socketDir}/config.toml"
        )
        start_agent("skagent-refuse", "--config ${socketDir}/config.toml")
        before = counts()
        status, out = touching(f"ssh -A {derived_login} {shlex.quote(inner)}", 1)
        # The login here with the PIN and a touch; the one from there
        # refused, without a touch.
        assert status != 0 and "inner" not in out, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert "refuses requests through a forwarded agent" in journal("skagent-refuse")
        stop_agent("skagent-refuse")

    with subtest("a derivation that gives another key than the one known signs nothing"):
        # ssh.toml says the derived key's descriptor gives another key: the
        # answer is signed by the credential, and still refused.
        alice_ok("ssh-keygen -q -t ed25519 -N ''' -f ~/other && rm ~/other")
        other = alice_ok("cat ~/other.pub").split()[1]
        original = machine.succeed(f"cat {state}")
        alice_ok(f"cp {state} ~/ssh.toml.saved")
        alice_ok(f"sed -i 's|{line.split()[1]}|{other}|' {state}")
        assert other in machine.succeed(f"cat {state}")
        alice_ok("cat ~/other.pub >> ~/.ssh/authorized_keys")
        start_agent("skagent-other-key")
        before = counts()
        status, out = login("other.pub")
        assert status != 0 and "logged-in" not in out, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert "gives another key than the derived SSH key skagent knows" in journal("skagent-other-key")
        # Nor is its PIN kept.
        before = counts()
        logged_in("second.pub")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        stop_agent("skagent-other-key")
        alice_ok(f"cp ~/ssh.toml.saved {state}")
        assert machine.succeed(f"cat {state}") == original

    with subtest("a key that joins a credential keeps the PIN its keys share under the strictest policy"):
        # Both keys cache for an hour; a new one caches nothing.
        start_agent(
            "skagent-strict",
            "--pin-lifetime 0",
            f"--pin-policy fingerprint={fingerprint('derived.pub')},lifetime=1h",
            f"--pin-policy fingerprint={fingerprint('second.pub')},lifetime=1h",
        )
        before = counts()
        logged_in("derived.pub")
        logged_in("second.pub")
        assert counts() == (before[0] + 1, before[1] + 2), (before, counts())
        # The new key's policy takes the PIN cached for the others at once.
        before = counts()
        status, out = touching("skagent ssh new --comment strict", 1)
        assert status == 0, out
        alice_ok(f"echo {shlex.quote(out.splitlines()[0])} > ~/strict.pub")
        logged_in("derived.pub")
        assert counts() == (before[0] + 2, before[1] + 2), (before, counts())
        # Removed again: PINs stored from now on are kept for the hour.
        alice_ok("ssh-add -d ~/strict.pub")
        before = counts()
        logged_in("derived.pub")
        logged_in("derived.pub")
        assert counts() == (before[0] + 1, before[1] + 2), (before, counts())

        # A login queued while another key joins stores its PIN afterwards:
        # under the new key's policy too, though it started before.
        alice_ok("skagent forget")
        machine.succeed("install -m 0600 -o alice -g users /dev/null ${gateFile}")
        before = counts()
        background("skagent ssh new --comment queued-behind", "new")
        retry(lambda _last_try: prompts() == before[0] + 1, timeout_seconds=15)
        resolving = journal("skagent-strict").count("resolving the signing device")
        background(login_command("derived.pub"), "login")
        # It waits for the security key the creation holds.
        retry(
            lambda _last_try: journal("skagent-strict").count("resolving the signing device") > resolving,
            timeout_seconds=15,
        )
        machine.succeed("rm ${gateFile}")
        touched()
        touched()
        status, out = finished("new")
        assert status == 0, out
        status, out = finished("login")
        assert status == 0 and "logged-in" in out, out
        assert counts() == (before[0] + 2, before[1] + 2), (before, counts())
        before = counts()
        logged_in("derived.pub")
        assert counts() == (before[0] + 1, before[1] + 1), "the queued login kept its PIN"
        stop_agent("skagent-strict")

    with subtest("creating a key stops at its touch when the client goes away, and makes nothing"):
        start_agent("skagent-keys")
        keys = listed()
        remembered = machine.succeed(f"cat {state}")
        derivations, cancelled = journal("testkey").count(derivation), cancels()
        background("skagent ssh new --comment cancelled")
        retry(lambda _last_try: journal("testkey").count(derivation) > derivations, timeout_seconds=15)
        machine.succeed("pkill -f '^skagent ssh new'")
        status, out = finished()
        assert status != 0, out
        retry(lambda _last_try: cancels() == cancelled + 1, timeout_seconds=10)
        assert hung_up in journal("skagent-keys")
        assert listed() == keys and machine.succeed(f"cat {state}") == remembered

    with subtest("a PIN the key refuses while a key is made drops the PIN cached for the key"):
        logged_in("derived.pub")
        machine.succeed("install -m 0600 -o alice -g users /dev/null ${answerOnce}")
        machine.succeed("echo 000000 > ${answerOnce}")
        before = counts()
        status, out = alice("skagent ssh new")
        assert status != 0, out
        assert counts() == (before[0] + 1, before[1]), (before, counts())
        # Dropped then: the next login finds no PIN, rather than one whose
        # retry counter changed.
        changed = journal("skagent-keys").count("the PIN retry counter changed")
        before = counts()
        logged_in("derived.pub")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert journal("skagent-keys").count("the PIN retry counter changed") == changed

    with subtest("a removed key is kept to recover it: ssh-add -d, -D and skagent ssh recover"):
        alice_ok("ssh-add -d ~/derived.pub")
        keys = listed()
        assert line not in keys and second in keys, keys
        assert "removed = true" in machine.succeed(f"cat {state}")
        touched_before = touches()
        status, out = alice(login_command("derived.pub"))
        assert status != 0 and touches() == touched_before, out
        # Back by its line, whose key is checked.
        assert alice_ok("skagent ssh recover \"$(cat ~/derived.pub)\" 2>/dev/null").strip() == line
        assert line in listed()
        logged_in("derived.pub")
        # A line whose key isn't the descriptor's brings nothing back.
        alice_ok("ssh-add -d ~/derived.pub")
        mixed = " ".join(second.split()[:2] + line.split()[2:])
        status, out = alice(f"skagent ssh recover {shlex.quote(mixed)}")
        assert status != 0 and line not in listed(), out
        assert "the public keys don't match" in out, out
        own = line.split()[2]
        assert alice_ok(f"skagent ssh recover {own} 2>/dev/null").strip() == line
        # All of them, across a restart.
        alice_ok("ssh-add -D")
        assert "ssh-ed25519" not in listed()
        stop_agent("skagent-keys")
        start_agent("skagent-keys-again")
        assert "ssh-ed25519" not in listed()
        alice_ok(f"skagent ssh recover {second.split()[2]}")
        assert second in listed()
        alice_ok(f"skagent ssh recover {own}")
        logged_in("derived.pub")

    with subtest("a key that can't be written down isn't made, and an ssh.toml that can't be read is kept"):
        keys = listed()
        directory = "/home/alice/.local/state/skagent/default"
        alice_ok(f"chmod 500 {directory}")
        before = counts()
        status, out = touching("skagent ssh new --comment unwritten", 1)
        alice_ok(f"chmod 700 {directory}")
        assert status != 0, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert "recording the new derived key" in journal("skagent-keys-again")
        assert listed() == keys
        stop_agent("skagent-keys-again")
        alice_ok(f"cp {state} ~/ssh.toml.saved && echo 'not = [toml' >> {state}")
        broken = machine.succeed(f"cat {state}")
        start_agent("skagent-broken")
        assert "can't read the derived SSH keys" in journal("skagent-broken")
        inventory = json.loads(alice_ok("skagent status --json 2>/dev/null"))
        assert inventory["stores"]["ssh"] == "unreadable" and inventory["capacity"]["remaining"] == 0
        for command in ["skagent ssh list", "skagent ssh export incomplete.json"]:
            status, out = alice(command)
            assert status != 0 and "unreadable" in out and "ssh new" not in out, out
        machine.fail("test -e /home/alice/incomplete.json")
        before = counts()
        status, out = alice("skagent ssh new")
        assert status != 0 and counts() == before, out
        alice("ssh-add -D")
        assert machine.succeed(f"cat {state}") == broken, "the file changed"
        stop_agent("skagent-broken")
        alice_ok(f"cp ~/ssh.toml.saved {state}")

    with subtest("skagent ssh list prints the keys' lines, skagent status shows them under their security key"):
        start_agent("skagent-listing")
        lines = alice_ok("skagent ssh list 2>/dev/null").splitlines()
        assert line in lines and second in lines, lines
        alice_ok("ssh-add -d ~/second.pub")
        assert second not in alice_ok("skagent ssh list 2>/dev/null")
        assert second in alice_ok("skagent ssh list --removed 2>/dev/null").splitlines()
        hint = alice_ok("skagent ssh list 2>&1 >/dev/null")
        assert re.search(r"^\d+ removed: `skagent ssh list --removed` shows them", hint), hint
        listing = json.loads(alice_ok("skagent status --json 2>/dev/null"))
        assert fingerprint("second.pub") in [key["fingerprint"] for key in listing["removed"]], listing
        alice_ok(f"skagent ssh recover {second.split()[2]}")
        logged_in("derived.pub")
        listing = json.loads(alice_ok("skagent status --json 2>/dev/null"))
        held = [key for security_key in listing["security_keys"] for key in security_key["derived_keys"]]
        derived_key = next(key for key in held if key["fingerprint"] == fingerprint("derived.pub"))
        assert derived_key["line"] == line and derived_key["policy"] == "touch", derived_key
        assert derived_key["pin_kept_until"] is not None and derived_key["unlocked_until"] is None, derived_key
        text = alice_ok("skagent status")
        assert "Derived: skagent:v1:portable:touch:" in text and "work laptop:" in text, text
        stop_agent("skagent-listing")

    with subtest("a key this machine never knew is recovered from its security key, and has to be the line's"):
        alice_ok(f"mv {state} ~/ssh.toml.known")
        start_agent("skagent-fresh")
        assert "ssh-ed25519" not in listed()
        # A line whose key isn't its descriptor's: derived, compared, refused.
        before = counts()
        mixed = " ".join(second.split()[:2] + line.split()[2:])
        status, out = touching(f"skagent ssh recover {shlex.quote(mixed)}", 1)
        assert status != 0, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        prompted = latest_prompt()
        assert f"Enter PIN for the SSH key {line.split()[2]} on " in prompted and "to recover it" in prompted, prompted
        assert "derives another key than the line's" in journal("skagent-fresh")
        assert "ssh-ed25519" not in listed()
        # Its own line: the same key, its comment with it.
        before = counts()
        status, out = touching(f"skagent ssh recover {shlex.quote(line)}", 1)
        assert status == 0 and line in out.splitlines(), out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert listed().strip() == line
        # Its PIN is cached, as after making a key.
        before = counts()
        logged_in("derived.pub")
        assert counts() == (before[0], before[1] + 1), (before, counts())
        stop_agent("skagent-fresh")
        # By its descriptor alone, in the popup: nothing to check it
        # against but the credential's signature.
        mark = len(machine.succeed("cat ${popupLog} 2>/dev/null || true").splitlines())
        start_agent("skagent-fresh-popup", popup=True)
        status, out = touching(f"skagent ssh recover {second.split()[2]}", 1)
        assert status == 0 and second.split()[1] in out, out
        shown = [json.loads(entry) for entry in machine.succeed("cat ${popupLog}").splitlines()[mark:] if entry.startswith("{")]
        states = [message["state"] for message in shown if message["type"] == "show"]
        assert [state["name"] for state in states] == ["finding", "pin", "touch", "signed"], states
        assert all(state["request"]["kind"] == "recover-ssh-key" for state in states), states
        assert all(state["request"]["command"]["words"][:3] == ["skagent", "ssh", "recover"] for state in states), states
        stop_agent("skagent-fresh-popup")
        alice_ok(f"mv ~/ssh.toml.known {state}")

    with subtest("a fresh machine adds the derived keys its configuration names with skagent load, and their first use checks them"):
        alice_ok(f"mv {state} ~/ssh.toml.known")
        # A key of another credential, named under a descriptor of its own.
        alice_ok("rm -f ~/stranger ~/stranger.pub && ssh-keygen -q -t ed25519 -N ''' -f ~/stranger")
        stranger = " ".join(alice_ok("cat ~/stranger.pub").split()[:2] + ["skagent:v1:portable:touch:" + "ab" * 16, "stranger"])
        alice_ok(f"echo {shlex.quote(stranger)} > ~/stranger.line")
        configuration = (
            f'[keys."{fingerprint("derived.pub")}"]\nderived = "{line}"\n'
            # On another security key: not added from this one.
            f'[keys."{fingerprint("second.pub")}"]\nderived = "{second}"\nsecurity-key = "11111111"\n'
            f'[keys."{fingerprint("stranger.line")}"]\nderived = "{stranger}"\n'
        )
        alice_ok(f"printf %s {shlex.quote(configuration)} > ${socketDir}/derived.toml")
        start_agent("skagent-configured", "--config ${socketDir}/derived.toml")
        assert "ssh-ed25519" not in listed()
        # A recovery by descriptor alone is checked against the line the
        # configuration names for it.
        before = counts()
        status, out = touching(f"skagent ssh recover {stranger.split()[2]}", 1)
        assert status != 0, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert "derives another key than the line's" in journal("skagent-configured")
        assert "ssh-ed25519" not in listed()
        # The load: the PIN, no touch; the keys of no other security key.
        before = counts()
        out = alice_ok("skagent load --json")
        assert json.loads(out)["derived_keys"] == 2, out
        assert counts() == (before[0] + 1, before[1]), (before, counts())
        keys = listed()
        assert line in keys and stranger in keys and second.split()[1] not in keys, keys
        assert machine.succeed(f"cat {state}").count("unverified = true") == 2
        def configured_keys() -> dict[str, dict]:
            listing = json.loads(alice_ok("skagent status --json 2>/dev/null"))
            return {key["fingerprint"]: key for security_key in listing["security_keys"] for key in security_key["derived_keys"]}
        shown = configured_keys()
        assert shown[fingerprint("derived.pub")]["unchecked"] and shown[fingerprint("stranger.line")]["unchecked"], shown
        assert shown[fingerprint("derived.pub")]["pin_kept_until"] is not None, shown
        assert "Checked: not yet" in alice_ok("skagent status")
        # Its first use: the PIN the load cached, a touch, and it is the
        # key the configuration says.
        before = counts()
        logged_in("derived.pub")
        assert counts() == (before[0], before[1] + 1), (before, counts())
        assert "a derived key the configuration names is its credential's" in journal("skagent-configured")
        assert not configured_keys()[fingerprint("derived.pub")]["unchecked"]
        assert machine.succeed(f"cat {state}").count("unverified = true") == 1
        # The stranger: this security key derives another key for its
        # descriptor. Nothing is signed, and it is let go of, not removed.
        before = counts()
        touch()
        status, out = alice("ssh-keygen -Y sign -f ~/stranger.line -n test < ~/msg")
        assert status != 0, out
        machine.wait_until_fails("test -e ${touchFile}", timeout=30)
        assert counts() == (before[0], before[1] + 1), (before, counts())
        assert "the security key derives another key for this one: it isn't on it" in journal("skagent-configured")
        assert stranger.split()[1] not in listed()
        listing = json.loads(alice_ok("skagent status --json 2>/dev/null"))
        assert fingerprint("stranger.line") not in json.dumps(listing), listing
        assert stranger.split()[1] not in machine.succeed(f"cat {state}")
        stop_agent("skagent-configured")
        # After a restart the key is known and checked. A load caches its
        # PIN, and adds the stranger again, as the log said it would.
        start_agent("skagent-configured-again", "--config ${socketDir}/derived.toml")
        assert line in listed() and stranger.split()[1] not in listed()
        before = counts()
        out = alice_ok("skagent load --json")
        assert json.loads(out)["derived_keys"] == 1, out
        assert stranger in listed()
        logged_in("derived.pub")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        # A configured key the user removed stays removed.
        alice_ok("ssh-add -d ~/derived.pub")
        out = alice_ok("skagent load --json")
        assert json.loads(out)["derived_keys"] == 0, out
        assert line not in listed()
        stop_agent("skagent-configured-again")
        alice_ok(f"mv ~/ssh.toml.known {state}")

    with subtest("a derived key keeps to the destinations its configuration names, looked up in known_hosts"):
        configuration = (
            f'[keys."{fingerprint("derived.pub")}"]\nderived = "{line}"\ndestinations = ["localhost"]\n'
            f'[keys."{fingerprint("second.pub")}"]\nderived = "{second}"\ndestinations = ["nowhere.example"]\n'
        )
        alice_ok(f"printf %s {shlex.quote(configuration)} > ${socketDir}/destinations.toml")
        # No writer opens this FIFO: even a blocked kernel read must not
        # block startup or shutdown. An unresolved destination stays a constraint.
        alice_ok("mkfifo ${socketDir}/slow-hosts")
        start_agent("skagent-no-destinations", "--known-hosts ${socketDir}/slow-hosts")
        assert "known_hosts unavailable" not in journal("skagent-no-destinations")
        stop_agent("skagent-no-destinations")
        start_agent("skagent-slow-hosts", "--config ${socketDir}/destinations.toml", "--known-hosts ${socketDir}/slow-hosts")
        assert "known_hosts unavailable" in journal("skagent-slow-hosts")
        before = counts()
        status, out = alice(login_command("derived.pub"))
        assert status != 0 and "logged-in" not in out and counts() == before, out
        stop_agent("skagent-slow-hosts")
        start_agent("skagent-destinations", "--config ${socketDir}/destinations.toml")
        assert "hold no host key skagent knows for this destination" in journal("skagent-destinations")
        # Unbound, on this machine: both.
        keys = listed()
        assert line in keys and second in keys, keys
        listing = json.loads(alice_ok("skagent status --json 2>/dev/null"))
        destinations = {key["fingerprint"]: key["destinations"] for security_key in listing["security_keys"] + [listing["unbound"]] for key in security_key["derived_keys"]}
        assert destinations[fingerprint("derived.pub")] == ["localhost"], destinations
        assert "Only for: localhost" in alice_ok("skagent status")
        # A login to localhost, which known_hosts holds.
        before = counts()
        logged_in("derived.pub")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        # The other key goes nowhere known: ssh doesn't see it, and the
        # security key isn't asked.
        before = counts()
        status, out = alice(login_command("second.pub"))
        assert status != 0 and "logged-in" not in out, out
        assert counts() == before, (before, counts())
        # Signed data, bound to no session: a key with destinations signs
        # only logins into the session it is bound to, as with OpenSSH's
        # ssh-add -h. Refused before the security key is asked.
        before = counts()
        status, out = alice("ssh-keygen -Y sign -f ~/derived.pub -n test < ~/msg")
        assert status != 0, out
        assert counts() == before, (before, counts())
        assert "a destination-constrained key only signs on connections bound to an SSH session" in journal("skagent-destinations")
        stop_agent("skagent-destinations")

    unlocks = "for up to 8 hours it signs logins from this machine without a touch, until a lock, sleep, skagent forget or an unplug ends it"

    with subtest("a key of the policy unlocked is another key, and its first use unlocks it on a prompt that says so"):
        start_agent("skagent-unlock")
        status, out = touching("skagent ssh new --policy unlocked --comment unlocking", 1)
        assert status == 0, out
        unlocking = out.splitlines()[0]
        assert re.fullmatch(r"ssh-ed25519 AAAA\S+ skagent:v1:portable:unlocked:[0-9a-f]{32} unlocking", unlocking), unlocking
        alice_ok(f"echo {shlex.quote(unlocking)} > ~/unlocking.pub && cat ~/unlocking.pub >> ~/.ssh/authorized_keys")
        alice_ok("skagent forget")
        before = counts()
        logged_in("unlocking.pub")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        prompted = latest_prompt()
        assert f", and then keep the key unlocked: {unlocks}" in prompted, prompted
        assert "unlocked the key" in journal("skagent-unlock")
        # Then nothing is asked, and the held key signs.
        quietly("unlocking.pub")
        quietly("unlocking.pub")
        assert journal("skagent-unlock").count("signed with the unlocked key, without a touch") == 2

    with subtest("signed data and forwarded logins take a confirming touch, the held key signs, and the unlock stays"):
        alice_ok("echo \"alice $(cat ~/unlocking.pub)\" >> ~/allowed")
        confirmed = "signed with the unlocked key after a confirming touch"
        signed_before = journal("skagent-unlock").count(confirmed)
        asked = len(confirmations())
        before = counts()
        touch()
        alice_ok("rm -f ~/msg.sig && ssh-keygen -Y sign -f ~/unlocking.pub -n test ~/msg")
        assert "Good" in alice_ok("ssh-keygen -Y verify -f ~/allowed -I alice -n test -s ~/msg.sig < ~/msg")
        # The cached PIN and a touch that confirms: no confirmation asked,
        # no derivation, no second unlock.
        assert counts() == (before[0], before[1] + 1), (before, counts())
        assert len(confirmations()) == asked, confirmations()
        assert journal("skagent-unlock").count(confirmed) == signed_before + 1
        # The login here goes without; the one from there takes a touch,
        # after askpass said that a remote host uses the key in memory.
        unlocking_login = "-o IdentitiesOnly=yes -i ~/unlocking.pub -o BatchMode=yes localhost"
        from_there = shlex.quote(f"ssh {unlocking_login} echo inner")
        before = counts()
        status, out = touching(f"ssh -A {unlocking_login} {from_there}", 1)
        assert status == 0 and "inner" in out, out
        assert counts() == (before[0], before[1] + 1), (before, counts())
        said = confirmations()
        assert len(said) == asked + 1 and said[-1].endswith(
            "with the key unlocked in this machine's memory: a remote host is using it? Then touch the key"
        ), said
        assert journal("skagent-unlock").count(confirmed) == signed_before + 2
        # Said no: nothing asked of the key, no login from there.
        machine.succeed("install -m 0600 -o alice -g users /dev/null ${confirmFile} && echo no > ${confirmFile}")
        before = counts()
        status, out = alice(f"ssh -A {unlocking_login} {from_there}")
        assert status != 0 or "inner" not in out, out
        assert counts() == before, (before, counts())
        machine.succeed("rm ${confirmFile}")
        # A confirmation changed on its way isn't the credential's: nothing
        # is signed, and the unlock stays.
        machine.succeed("touch ${tamperFile}")
        before = counts()
        touch()
        status, out = alice("rm -f ~/msg.sig && ssh-keygen -Y sign -f ~/unlocking.pub -n test ~/msg")
        machine.succeed("rm ${tamperFile}")
        assert status != 0, out
        assert counts() == (before[0], before[1] + 1), (before, counts())
        assert "isn't signed by the credential skagent knows" in journal("skagent-unlock")
        quietly("unlocking.pub")

    with subtest("with the PIN cached, a confirmation names the unlock first, and a no ends the request"):
        # skagent forget ends the unlock with the PINs.
        alice_ok("skagent forget")
        # The PIN, cached by a login with a key of the same credential.
        logged_in("derived.pub")
        machine.succeed("install -m 0600 -o alice -g users /dev/null ${confirmFile} && echo no > ${confirmFile}")
        asked = len(confirmations())
        before = counts()
        status, out = alice(login_command("unlocking.pub"))
        assert status != 0 and "logged-in" not in out, out
        assert counts() == before, (before, counts())
        said = confirmations()
        assert len(said) == asked + 1, said
        assert f", and then keep the key unlocked: {unlocks}? Then touch the key" in said[-1], said[-1]
        machine.succeed("rm ${confirmFile}")
        before = counts()
        logged_in("unlocking.pub")
        assert counts() == (before[0], before[1] + 1), (before, counts())
        quietly("unlocking.pub")

    with subtest("skagent ssh unlock unlocks a key ahead of its first use"):
        alice_ok("skagent forget")
        before = counts()
        status, out = touching(f"skagent ssh unlock {fingerprint('unlocking.pub')}", 1)
        assert status == 0 and "Unlocked: signs logins without a touch for up to 8 hours, until a lock, sleep or skagent forget ends it (or an unplug, unless the key is unlocked-detached)." in out, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert f"unlock it: {unlocks}" in latest_prompt(), latest_prompt()
        quietly("unlocking.pub")
        # The only key that unlocks, unlocked already: nothing asked.
        before = counts()
        assert "Unlocked already, for up to" in alice_ok("skagent ssh unlock")
        assert counts() == before
        # A key of the policy touch is never unlocked.
        status, out = alice(f"skagent ssh unlock {fingerprint('derived.pub')}")
        assert status != 0 and counts() == before, out
        assert "is of the policy touch" in journal("skagent-unlock")

    with subtest("independent instances never inherit keys or grants"):
        start_agent("skagent-second", instance="second")
        assert "ssh-ed25519" not in alice_ok("SKAGENT_INSTANCE=second skagent ssh list")
        assert "ssh-ed25519" in alice_ok("SKAGENT_INSTANCE=second skagent --instance default ssh list")
        assert "ssh-ed25519" not in alice_ok("skagent --instance second ssh list")
        machine.fail("test -e /home/alice/.local/state/skagent/second/ssh.toml")
        machine.succeed("systemctl stop skagent-second")
        stop_agent("skagent-unlock")

    with subtest("with forwarded = allow an unlock covers forwarded logins, its prompt says so; a forwarded request never unlocks"):
        alice_ok(
            f"printf '[keys.\"%s\"]\\nforwarded = \"allow\"\\n' '{fingerprint('unlocking.pub')}'"
            " > ${socketDir}/allow.toml"
        )
        start_agent("skagent-allow", "--config ${socketDir}/allow.toml")
        unlocking_login = "-o IdentitiesOnly=yes -i ~/unlocking.pub -o BatchMode=yes localhost"
        from_there = shlex.quote(f"ssh {unlocking_login} echo inner")
        # Its first use through the forwarded agent: a touch, and no unlock.
        before = counts()
        status, out = touching(f"ssh -A {derived_login} {from_there}", 2)
        assert status == 0 and "inner" in out, out
        assert counts() == (before[0] + 1, before[1] + 2), (before, counts())
        assert "keep the key unlocked" not in latest_prompt(), latest_prompt()
        assert "unlocked the key" not in journal("skagent-allow")
        # Here, the cached PIN: a confirmation names the unlock, through
        # forwarded agents too, then a touch.
        asked = len(confirmations())
        before = counts()
        logged_in("unlocking.pub")
        assert counts() == (before[0], before[1] + 1), (before, counts())
        said = confirmations()
        assert len(said) == asked + 1, said
        assert "it signs logins from this machine and from the hosts you forward your agent to without a touch" in said[-1], said
        # Held now, and granted for them: from there, nothing asked.
        before = counts()
        status, out = alice(f"ssh -A {unlocking_login} {from_there}")
        assert status == 0 and "inner" in out, out
        assert counts() == before and len(confirmations()) == asked + 1, (before, counts())
        stop_agent("skagent-allow")

    def notified() -> list[str]:
        return machine.succeed("cat ${notificationLog} 2>/dev/null || true").splitlines()

    def shown_last(ending: str) -> None:
        """Waits until the notification shown last ends with `ending`."""
        for _ in range(20):
            lines = [line for line in notified() if line.startswith("notify ")]
            if lines and lines[-1].endswith(ending):
                return
            machine.sleep(1)
        raise AssertionError(f"never shown last: {ending!r} in {notified()}")

    with subtest("an unlocked key is listed first and shows a notification with what it signed, whose Stop locks it"):
        machine.succeed("${builtins.elemAt notifications.start 0}")
        machine.wait_for_file("${socketDir}/bus")
        machine.succeed("${builtins.elemAt notifications.start 1}")
        machine.wait_until_succeeds("${notifications.ready}")
        start_agent("skagent-notified", bus=True)
        logged_in("unlocking.pub")
        unlocked = "notify {} unlocking is unlocked | {} signed without a touch. Ends in 8 hours at most, at a lock, sleep or skagent forget, or when the security key is unplugged."
        retry(lambda _last_try: any(line.endswith(unlocked.format("", "Nothing")[len("notify "):]) for line in notified()), timeout_seconds=10)
        quietly("unlocking.pub")
        shown_last(" unlocking is unlocked | 1 login" + unlocked.split("| {}")[1])
        # First in the list: ssh tries it before the keys that would ask.
        assert listed().splitlines()[0] == unlocking, listed()
        machine.succeed("echo stop > ${notificationLog}.press")
        retry(lambda _last_try: "the unlock ended" in journal("skagent-notified"), timeout_seconds=10)
        assert "reason=stopped by the user" in journal("skagent-notified")
        shown_last(" unlocking is locked again | Ended: stopped by the user. 1 login signed without a touch; the next signature takes a touch.")
        assert listed().splitlines()[0] != unlocking, listed()
        # Stopped, not forgotten: the cached PIN, a confirmation of the
        # unlock again, and a touch.
        asked = len(confirmations())
        before = counts()
        logged_in("unlocking.pub")
        assert counts() == (before[0], before[1] + 1) and len(confirmations()) == asked + 1, (before, counts())
        # Stop on the old ID while the next login updates its notification.
        shown_last(" unlocking is unlocked | Nothing" + unlocked.split("| {}")[1])
        machine.succeed("touch ${notificationLog}.stop-on-refresh")
        quietly("unlocking.pub")
        retry(lambda _last_try: journal("skagent-notified").count("reason=stopped by the user") >= 2, timeout_seconds=10)

    with subtest("a plug-in notice lasts through the wait and closes on arrival"):
        machine.succeed("touch ${unpluggedFile}")
        machine.wait_until_fails("fido2-token -L | grep -F /dev/hidraw >/dev/null")
        background("skagent load")
        retry(lambda _last_try: any("Plug in your security key" in line for line in notified()), timeout_seconds=15)
        notice = next(line.split()[1] for line in reversed(notified()) if "Plug in your security key" in line)
        expiry = machine.succeed("cat ${notificationLog}.expiry").splitlines()
        assert any(line.split()[0] == notice and 90000 < int(line.split()[1]) <= 120000 for line in expiry), expiry
        machine.succeed("rm ${unpluggedFile}")
        assert finished()[0] == 0
        retry(lambda _last_try: f"close {notice}" in notified(), timeout_seconds=10)
        stop_agent("skagent-notified")

    def ended(unit: str, reason: str, count: int) -> None:
        """Waits until the unit logged `count` unlocks ended for `reason`."""
        retry(
            lambda _last_try: journal(unit).count(f"reason={reason}") >= count,
            timeout_seconds=15,
        )

    def touched_again(key: str) -> None:
        """A login with `key` that takes a touch: the key was locked. It unlocks it again."""
        touched_before = touches()
        logged_in(key)
        assert touches() == touched_before + 1, "no touch"

    with subtest("whatever ends PINs ends an unlock: the agent's lock, the session's lock, suspend, forget"):
        start_agent("skagent-ends")
        status, out = touching("skagent ssh new --policy unlocked-detached --comment detached", 1)
        assert status == 0, out
        detached = out.splitlines()[0]
        assert ":unlocked-detached:" in detached, detached
        alice_ok(f"echo {shlex.quote(detached)} > ~/detached.pub && cat ~/detached.pub >> ~/.ssh/authorized_keys")
        dropped = "PINs were dropped (lock, sleep or a request to forget them)"
        logged_in("unlocking.pub")
        quietly("unlocking.pub")
        lock = "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=lock-passphrase"
        alice_ok(f"{lock} ssh-add -x && {lock} ssh-add -X")
        ended("skagent-ends", dropped, 1)
        touched_again("unlocking.pub")
        quietly("unlocking.pub")
        session = machine.succeed("loginctl show-user alice -p Display --value").strip()
        machine.succeed(f"loginctl lock-session {session}")
        ended("skagent-ends", dropped, 2)
        touched_again("unlocking.pub")
        quietly("unlocking.pub")
        machine.succeed("systemctl suspend")
        ended("skagent-ends", dropped, 3)
        machine.wait_until_succeeds("systemd-inhibit --list --no-pager | grep skagent >/dev/null")
        touched_again("unlocking.pub")
        # A detached key as well: nothing but the security key's absence spares it.
        # The PIN is cached: the confirmation says what a detached unlock is.
        asked = len(confirmations())
        logged_in("detached.pub")
        said = confirmations()
        assert len(said) == asked + 1, said
        assert ", also while the security key is unplugged, until a lock, sleep or skagent forget ends it?" in said[-1], said[-1]
        quietly("detached.pub")
        alice_ok("skagent forget")
        ended("skagent-ends", dropped, 5)
        touched_again("detached.pub")
        touched_again("unlocking.pub")

    with subtest("unplugging the security key ends an unlock, not a detached one, which signs on without it"):
        quietly("unlocking.pub")
        quietly("detached.pub")
        machine.succeed("touch ${unpluggedFile}")
        machine.wait_until_fails("fido2-token -L | grep -F 'test key one' >/dev/null", timeout=10)
        ended("skagent-ends", "the security key was unplugged", 1)
        quietly("detached.pub")
        quietly("detached.pub")
        machine.succeed("rm ${unpluggedFile}")
        machine.wait_until_succeeds("fido2-token -L | grep -F 'test key one' >/dev/null", timeout=10)
        # Replugged: still the same unlock.
        quietly("detached.pub")
        assert journal("skagent-ends").count("the security key was unplugged") == 1
        # The other key: a new plug-in that nothing proves to be the bound
        # one (no pairing here) is selected by a touch, then the derivation.
        touched_before = touches()
        status, out = touching(login_command("unlocking.pub"), 2)
        assert status == 0 and "logged-in" in out and touches() == touched_before + 2, out
        quietly("unlocking.pub")

    with subtest("a forwarded login with a detached key away from its security key waits for it, and warns"):
        detached_login = "-o IdentitiesOnly=yes -i ~/detached.pub -o BatchMode=yes localhost"
        machine.succeed("touch ${unpluggedFile}")
        machine.wait_until_fails("fido2-token -L | grep -F 'test key one' >/dev/null", timeout=10)
        ended("skagent-ends", "the security key was unplugged", 2)
        quietly("detached.pub")
        before = counts()
        background(f"ssh -A {detached_login} {shlex.quote(f'ssh {detached_login} echo inner')}")
        machine.sleep(3)
        assert counts() == before, "asked without the security key"
        machine.succeed("rm ${unpluggedFile}")
        # Picked by a touch, the PIN its unplug dropped, asked for with the
        # warning, and the confirming touch.
        touched()
        touched()
        status, out = finished()
        assert status == 0 and "inner" in out, out
        assert counts() == (before[0] + 1, before[1] + 2), (before, counts())
        assert "with the key unlocked in this machine's memory: a remote host is using it, then touch" in latest_prompt(), latest_prompt()
        quietly("detached.pub")
        touched_again("unlocking.pub")

    with subtest("removing a key ends its unlock, and ssh-add -D every unlock"):
        quietly("unlocking.pub")
        quietly("detached.pub")
        alice_ok("ssh-add -d ~/unlocking.pub")
        ended("skagent-ends", "the key was removed", 1)
        quietly("detached.pub")
        alice_ok(f"skagent ssh recover {shlex.quote(unlocking.split()[2])}")
        touched_again("unlocking.pub")
        alice_ok("ssh-add -D")
        ended("skagent-ends", "PINs were dropped (lock, sleep or a request to forget them)", 7)
        alice_ok(f"skagent ssh recover {shlex.quote(unlocking.split()[2])}")
        alice_ok(f"skagent ssh recover {shlex.quote(detached.split()[2])}")
        for key in ["derived.pub", "second.pub"]:
            name = alice_ok(f"cat ~/{key}").split()[2]
            alice(f"skagent ssh recover {shlex.quote(name)}")
        touched_again("unlocking.pub")
        touched_again("detached.pub")

    with subtest("forget while the unlock's touch is awaited: nothing is held"):
        alice_ok("skagent forget")
        background(f"skagent ssh unlock {fingerprint('unlocking.pub')}")
        derivations = journal("testkey").count(derivation)
        retry(lambda _last_try: journal("testkey").count(derivation) > derivations, timeout_seconds=15)
        alice_ok("skagent forget")
        status, out = finished()
        assert status != 0, out
        touched_again("unlocking.pub")
        stop_agent("skagent-ends")

    with subtest("an unlock ends with its key's lifetime, and when it isn't used for its idle time"):
        start_agent(
            "skagent-short",
            f"--pin-policy fingerprint={fingerprint('unlocking.pub')},lifetime=4s",
            # Room for a login under load between uses two seconds apart.
            f"--pin-policy fingerprint={fingerprint('detached.pub')},idle=6s",
        )
        logged_in("unlocking.pub")
        quietly("unlocking.pub")
        ended("skagent-short", "its time is up", 1)
        touched_again("unlocking.pub")
        logged_in("detached.pub")
        # Each use starts its idle time again.
        machine.sleep(2)
        quietly("detached.pub")
        machine.sleep(2)
        quietly("detached.pub")
        ended("skagent-short", "it wasn't used for a while", 1)
        touched_again("detached.pub")
        stop_agent("skagent-short")

    def popup_lines() -> list[str]:
        # Whole lines: the fake popup may be writing the last one.
        return machine.succeed("cat ${popupLog} 2>/dev/null || true").split("\n")[:-1]

    def popup_left() -> None:
        """Waits for the last request's popup to leave, so that a mark after
        it sees only what comes next."""
        retry(lambda _last_try: popup_lines()[-1:] == ["exit"], timeout_seconds=15)

    def popup_states(since: int) -> list[dict]:
        """The states the fake popup was shown after its line `since`."""
        sent = [json.loads(line) for line in popup_lines()[since:] if line.startswith("{")]
        return [message["state"] for message in sent if message["type"] == "show"]

    with subtest("in the popup, the PIN and the touch say that they unlock the key, which then signs with nothing on the screen"):
        mark = len(popup_lines())
        start_agent("skagent-popup-unlock", popup=True)
        touched_before = touches()
        logged_in("unlocking.pub")
        states = popup_states(mark)
        assert [popup_state["name"] for popup_state in states] == ["finding", "pin", "touch", "signed"], states
        # The PIN's and the touch's card say what they unlock, the last
        # screen that it is unlocked.
        for popup_state in states[1:]:
            assert popup_state["grant"]["what"] == {"kind": "unlock", "scope": {"logins": True}}, popup_state
            assert 0 < popup_state["grant"]["lasts_ms"] <= 8 * 3600 * 1000, popup_state
        assert touches() == touched_before + 1
        popup_left()
        mark = len(popup_lines())
        quietly("unlocking.pub")
        assert popup_lines()[mark:] == [], popup_lines()[mark:]

    with subtest("in the popup, a remote host using the unlocked key is a warning on the touch that confirms it"):
        unlocking_login = "-o IdentitiesOnly=yes -i ~/unlocking.pub -o BatchMode=yes localhost"
        from_there = shlex.quote(f"ssh {unlocking_login} echo inner")
        confirmed = "signed with the unlocked key after a confirming touch"
        signed_before = journal("skagent-popup-unlock").count(confirmed)
        mark = len(popup_lines())
        status, out = touching(f"ssh -A {unlocking_login} {from_there}", 1)
        assert status == 0 and "inner" in out, out
        warned = [popup_state for popup_state in popup_states(mark) if popup_state["name"] == "touch"]
        assert warned and warned[0].get("warning") == "remote-uses-unlocked", warned
        assert "grant" not in warned[0], warned
        assert journal("skagent-popup-unlock").count(confirmed) == signed_before + 1
        # Esc on it: no signature for the remote host, and the unlock stays.
        machine.succeed("touch ${socketDir}/cancel-touch")
        status, out = alice(f"ssh -A {unlocking_login} {from_there}")
        machine.succeed("rm ${socketDir}/cancel-touch")
        assert status != 0 or "inner" not in out, out
        assert journal("skagent-popup-unlock").count(confirmed) == signed_before + 1
        quietly("unlocking.pub")
        # A confirmation changed on its way: the popup says so, amber, and
        # the failure stays until the next request.
        machine.succeed("touch ${tamperFile}")
        mark = len(popup_lines())
        status, out = touching(f"ssh -A {unlocking_login} {from_there}", 1)
        machine.succeed("rm ${tamperFile}")
        assert status != 0 or "inner" not in out, out
        failed = popup_states(mark)[-1]
        assert (failed["name"], failed["reason"]) == ("failed", "answer-changed"), popup_states(mark)

    with subtest("in the popup, skagent ssh unlock is a request of its own, and a detached unlock says it lasts unplugged"):
        mark = len(popup_lines())
        status, out = touching(f"skagent ssh unlock {fingerprint('detached.pub')}", 1)
        assert status == 0, out
        states = popup_states(mark)
        # The keys share their credential: its PIN is cached by now.
        asked = [popup_state for popup_state in states if popup_state["name"] in ("pin", "touch", "signed")]
        assert [popup_state["name"] for popup_state in asked if popup_state["name"] != "pin"] == ["touch", "signed"], states
        for popup_state in asked:
            assert popup_state["request"]["kind"] == "unlock", popup_state
            assert popup_state["grant"]["what"] == {"kind": "unlock", "scope": {"logins": True}, "detached": True}, popup_state
        quietly("detached.pub")
        stop_agent("skagent-popup-unlock")

    with subtest("creating a key pairs with its security key, the next one finds the pairing, and the key proves it after a replug"):
        alice_ok("rm -f ~/.local/state/skagent/default/bindings.toml")
        start_agent("skagent-paired", "--log skagent=debug", pairing=True)
        before = counts()
        status, out = touching("skagent ssh new --comment paired", 2)
        assert status == 0, out
        # The PIN, the pairing's touch, the key's.
        assert counts() == (before[0] + 1, before[1] + 2), (before, counts())
        assert 'operation="makeCredential" rp_id="skagent:pairing"' in journal("testkey")
        assert "paired with the security key" in journal("skagent-paired")
        assert "pairing-key = " in alice_ok("cat ~/.local/state/skagent/default/bindings.toml")
        # The next creation finds it, without a touch of its own.
        before = counts()
        status, out = touching("skagent ssh new --comment found", 1)
        assert status == 0, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert "found skagent's pairing on the security key" in journal("skagent-paired")
        stop_agent("skagent-paired")
        # Replugged, and a fresh agent: the key proves the pairing before
        # any PIN is typed, and pairing takes no touch again.
        machine.succeed("touch ${unpluggedFile}")
        machine.wait_until_fails("fido2-token -L | grep -F 'test key one' >/dev/null", timeout=10)
        machine.succeed("rm ${unpluggedFile}")
        machine.wait_until_succeeds("fido2-token -L | grep -F 'test key one' >/dev/null", timeout=10)
        start_agent("skagent-paired-again", "--log skagent=debug", pairing=True)
        before = counts()
        logged_in("derived.pub")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        agent_log = journal("skagent-paired-again")
        assert "asked for skagent's pairing" in agent_log and "proof=Proven" in agent_log, agent_log

    with subtest("a failed fresh pairing proof stops every device path, even with cached PINs"):
        status, out = touching("skagent age new", 2)
        assert status == 0, out
        recipient = out.splitlines()[0]
        alice_ok(f"echo paired | age -r {recipient} -o ~/paired.age && skagent age identity > ~/paired.txt")
        decrypt = "age -d -i ~/paired.txt ~/paired.age"
        touch()
        assert "paired" in alice_ok(decrypt)
        logged_in("unlocking.pub")
        quietly("unlocking.pub")
        confirm = "ssh-keygen -Y sign -f ~/unlocking.pub -n test < ~/msg"
        machine.succeed("touch ${denyProof}")
        before = counts()
        for command in [login_command("derived.pub"), confirm, decrypt,
                        "skagent ssh recover skagent:v1:portable:touch:" + "ef" * 16,
                        "skagent load", "skagent ssh new", "skagent age new --another"]:
            refused = journal("testkey").count("refused silent pairing proof")
            status, out = alice(command)
            assert status != 0, (command, out)
            assert journal("testkey").count("refused silent pairing proof") == refused + 1, command
            assert counts() == before, (command, before, counts())
        machine.succeed("rm ${denyProof}")
        # The same attachment can prove itself again. No permanent negative
        # placement or grant to sign arbitrary data came from the errors.
        logged_in("derived.pub")
        touch()
        assert "BEGIN SSH SIGNATURE" in alice_ok(confirm)
        touch()
        assert "paired" in alice_ok(decrypt)
        stop_agent("skagent-paired-again")

    with subtest("the popup says that it creates an SSH key, named by its comment, its kind and the command the user ran"):
        mark = len(machine.succeed("cat ${popupLog}").splitlines())
        start_agent("skagent-popup", popup=True)
        status, out = touching("skagent ssh new --type mldsa44-ed25519 --comment 'popup key'", 1)
        assert status == 0, out
        lines = machine.succeed("cat ${popupLog}").splitlines()[mark:]
        shown = [json.loads(entry) for entry in lines if entry.startswith("{")]
        states = [message["state"] for message in shown if message["type"] == "show"]
        names = [state["name"] for state in states]
        assert names == ["finding", "pin", "touch", "signed"], names
        for popup_state in states:
            request = popup_state["request"]
            assert request["kind"] == "create-ssh-key", popup_state
            assert request["command"]["words"] == ["skagent", "ssh", "new", "--type", "mldsa44-ed25519", "--comment", "popup key"], popup_state
            assert popup_state["key"]["label"] == "popup key", popup_state
            kind = popup_state["key"]["kind"]
            assert kind == {"algorithm": "ssh-mldsa44-ed25519", "post_quantum": True, "touch": "every-signature"}, kind
        stop_agent("skagent-popup")

    with subtest("a key that keeps no PIN joining the credential of an unlocked key ends the unlock at once"):
        # Every key on the credential keeps the PIN for an hour; the one
        # that joins keeps none.
        rules = []
        for public in re.findall(r'public-key = "([^"]+)"', machine.succeed(f"cat {state}")):
            machine.succeed(f"echo {shlex.quote(public)} > /tmp/public.pub")
            rules.append(f"--pin-policy fingerprint={machine.succeed('ssh-keygen -lf /tmp/public.pub').split()[1]},lifetime=1h")
        start_agent("skagent-joined", "--pin-lifetime 0", *rules)
        before = counts()
        logged_in("unlocking.pub")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        unlocks_made = journal("skagent-joined").count("unlocked the key")
        assert unlocks_made == 1
        quietly("unlocking.pub")
        status, out = touching("skagent ssh new --comment joins", 1)
        assert status == 0, out
        alice_ok(f"echo {shlex.quote(out.splitlines()[0])} > ~/joins.pub")
        assert "a key on the credential keeps no PIN: its unlocks ended" in journal("skagent-joined")
        # The key it held derives again, with the PIN and a touch, and isn't
        # unlocked again.
        before = counts()
        logged_in("unlocking.pub")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert journal("skagent-joined").count("unlocked the key") == unlocks_made
        alice_ok("ssh-add -d ~/joins.pub")
        stop_agent("skagent-joined")

    with subtest("PINs never reach the journal"):
        for unit in [
            "skagent",
            "skagent-again",
            "skagent-refuse",
            "skagent-other-key",
            "skagent-strict",
            "skagent-keys",
            "skagent-keys-again",
            "skagent-broken",
            "skagent-paired",
            "skagent-paired-again",
            "skagent-popup",
            "skagent-unlock",
            "skagent-second",
            "skagent-allow",
            "skagent-notified",
            "skagent-listing",
            "skagent-fresh",
            "skagent-fresh-popup",
            "skagent-configured",
            "skagent-configured-again",
            "skagent-destinations",
            "skagent-ends",
            "skagent-short",
            "skagent-popup-unlock",
            "skagent-joined",
            "skagent-refusing",
        ]:
            assert "${pin}" not in messages(unit), unit
  '';
}
