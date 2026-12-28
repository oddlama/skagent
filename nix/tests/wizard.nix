# `skagent new`, the questions on a terminal, end to end: driven through a
# pseudo-terminal (pty-keys), with the virtual security key and askpass.
# A hardware-backed key signs and reloads with stock OpenSSH. The first
# derived SSH key creates the derivation credential without a question; the next
# one comes from it; another security key without it is named, and the
# credential created there only when that is chosen. An age identity, and
# another one only when chosen. Stopping makes nothing; colors are the
# basic ANSI ones, and none with NO_COLOR; without a terminal nothing is
# asked.
#
# `skagent new` on a terminal, driven by `pty-keys.py` (pexpect: waits for a
# question's text, types its keys): nothing asked without a terminal; the
# first derived SSH key creating the credential without a question, with the
# missing TPM explained, the public line needed on another machine, the
# equivalent command and no color with `NO_COLOR`; the next from that
# credential with one touch; another security key without it named, stopped
# with nothing made and created only when chosen (the PIN twice); the named
# key swapped for another while the question stands (`pty-keys`' hold), which
# is asked nothing; the command it names run as it says, with an instance given
# and a comment like an option (`-prod`), making the same; a key whose line
# can't be written (stdout `/dev/full`) said to be made and in the agent; an
# identity whose second touch never comes not said to be nothing, and finished
# by "Make another one" with one touch; an age identity, another one only when
# chosen; Ctrl-C stopping; the colors it writes the basic ANSI ones and plain
# attributes only.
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
  # While this exists, the first test key is unplugged.
  unpluggedFile = "/run/testkey-unplugged";
  # What alice's commands need to find the agent.
  environment = "XDG_RUNTIME_DIR=${socketDir} SSH_AUTH_SOCK=${socket}";
in
pkgs.testers.runNixOSTest {
  name = "skagent-wizard";

  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      package
      testkey
      common.testAskpass
      common.ptyKeys
      pkgs.libfido2
      pkgs.openssh
    ];
    security.polkit.enable = true;
    # A logind session for alice: PINs are only cached while lock and sleep
    # can be watched.
    services.getty.autologinUser = "alice";
    security.pam.services.login.rules.session.systemd.args = [ "type=wayland" ];
    users.users.alice.isNormalUser = true;
  };

  testScript = ''
    import re
    import shlex

    def alice(command: str) -> tuple[int, str]:
        return machine.execute(f"su - alice -c {shlex.quote('export ${environment}; ' + command)} 2>&1")

    def journal(unit: str) -> str:
        return machine.succeed(f"journalctl -u {unit} --no-pager -o cat")

    def messages(unit: str) -> str:
        # The journal without the time of day: its microseconds are six
        # digits, and now and then they spell a PIN.
        return re.sub(r"T\d\d:\d\d:\d\d\.\d+Z", "", journal(unit))

    def touches() -> int:
        return journal("testkey").count("touch requested") + journal("testkey-two").count("touch requested")

    def prompts() -> int:
        return machine.succeed("cat ${promptLog} 2>/dev/null || true").count("Enter PIN")

    def touched() -> None:
        """Touches the key once it asks, and waits until it took the touch."""
        machine.succeed("touch ${touchFile}")
        machine.wait_until_fails("test -e ${touchFile}", timeout=30)

    def start_wizard(answers: list[tuple[str, str]], color: bool = False, hold: str = "", command: str = "skagent new") -> None:
        """Starts `command`, skagent new, on a terminal of its own, typing each answer once its text shows; the answer to `hold` waits for ~/hold."""
        keys = " ".join(f"{shlex.quote(text)} {shlex.quote(typed)}" for text, typed in answers)
        no_color = "" if color else "NO_COLOR=1 "
        held = f"PTY_KEYS_HOLD_TEXT={shlex.quote(hold)} PTY_KEYS_HOLD_FILE=/home/alice/hold " if hold else ""
        script = f"export ${environment}; {no_color}{held}pty-keys {keys} -- {command} > ~/job.out 2>&1; echo $? > ~/job.status"
        machine.succeed("rm -f /home/alice/job.out /home/alice/job.status /home/alice/hold /home/alice/hold.waiting")
        machine.succeed(f"su - alice -c {shlex.quote(script)} >/dev/null 2>&1 &")

    def wizard(answers: list[tuple[str, str]], count: int, color: bool = False) -> tuple[int, str]:
        """Runs skagent new on a terminal of its own, typing each answer once its text shows, and touches the key `count` times. Returns its status and what it showed."""
        start_wizard(answers, color)
        for _ in range(count):
            touched()
        machine.wait_for_file("/home/alice/job.status", timeout=120)
        return int(machine.succeed("cat /home/alice/job.status").strip()), machine.succeed("cat /home/alice/job.out")

    def start_key(unit: str, name: str, *extra: str) -> None:
        machine.succeed(
            f"systemd-run --unit {unit} --setenv SKAGENT_TESTKEY_PIN=${pin}"
            " ${testkey}/bin/skagent-testkey --touch file --touch-file ${touchFile}"
            f" --touch-timeout 5 --name {shlex.quote(name)} {' '.join(extra)}"
        )
        machine.wait_until_succeeds(f"fido2-token -L | grep -F {shlex.quote(name)} >/dev/null")

    def sgr(out: str) -> set[str]:
        """The SGR color codes in what a terminal showed."""
        return set(re.findall(r"\x1b\[([0-9;]*)m", out))

    what = "What do you want to make?"
    kind = "Which kind of SSH key?"
    when = "When should it ask for a touch?"
    comment = "A name for it, to recognize it in lists"
    down = "\\x1b[B"

    machine.wait_for_unit("multi-user.target")
    machine.wait_until_succeeds("loginctl show-user alice -p Sessions --value | grep . >/dev/null")
    start_key("testkey", "test key one", "--unplugged-file ${unpluggedFile}")
    # The second key stays away until it is plugged in.
    machine.succeed("install -d -m 0700 -o alice -g users ${socketDir}")
    machine.succeed("install -m 0600 -o alice -g users /dev/null ${answerFile}")
    machine.succeed("echo ${pin} > ${answerFile}")
    machine.succeed(
        "systemd-run --unit skagent --uid alice"
        " --setenv SKAGENT_TEST_ANSWER_FILE=${answerFile}"
        " --setenv SKAGENT_TEST_ASKPASS_LOG=${promptLog}"
        " --setenv XDG_RUNTIME_DIR=${socketDir} ${package}/bin/skagent serve --no-pairing --no-touch-notification"
        " --askpass /run/current-system/sw/bin/test-askpass"
    )
    machine.wait_for_file("${controlSocket}")
    retry(lambda _last_try: "machine sleeps (logind)" in journal("skagent"), timeout_seconds=10)

    with subtest("without a terminal nothing is asked"):
        status, out = alice("skagent new < /dev/null")
        assert status != 0 and "asks its questions on a terminal" in out, out

    with subtest("a hardware-backed SSH key signs on the device, with no derivation choices"):
        before = (prompts(), touches())
        for option in ["--policy unlocked", "--host-secure-boot", "--host-any-boot", "--create-credential", "--comment work"]:
            status, out = alice(f"skagent ssh new --type ed25519-sk {option}")
            assert status != 0 and "use --application" in out, out
        assert alice("skagent ssh new --type ed25519 --application ssh:work")[0] != 0
        assert (prompts(), touches()) == before
        status, out = wizard([(what, f"{down}\\r"), ("Name on the security key", "ssh:work\\r")], 1)
        assert status == 0, (out, journal("skagent"))
        assert when not in out and kind not in out and "Which machines" not in out, out
        assert "ssh export" not in out and "verify-required" in out, out
        assert "skagent load" in out and "not discoverable" not in out, out
        assert "skagent ssh new --type ed25519-sk --application ssh:work" in out, out
        match = re.search(r"sk-ssh-ed25519@openssh.com AAAA\S+ ssh:work", out)
        assert match, out
        public = match.group(0)
        assert (prompts(), touches()) == (before[0] + 1, before[1] + 1)
        assert public in alice("ssh-add -L")[1]
        assert any("ssh:work" in line and "cred_protect=3" in line for line in journal("testkey").splitlines())
        assert "skagent:ssh" not in journal("testkey")
        assert alice(f"echo {shlex.quote(public)} > ~/hardware.pub; echo alice {shlex.quote(public)} > ~/allowed; echo test > ~/msg")[0] == 0
        for _ in range(2):
            machine.succeed("touch ${touchFile}")
            status, out = alice("rm -f ~/msg.sig && ssh-keygen -Y sign -f ~/hardware.pub -n test ~/msg")
            assert status == 0, out
            assert alice("ssh-keygen -Y verify -f ~/allowed -I alice -n test -s ~/msg.sig < ~/msg")[0] == 0
        assert (prompts(), touches()) == (before[0] + 1, before[1] + 3)

    with subtest("no replacement, and both skagent and stock ssh-keygen can recover the same resident key"):
        before_touches = touches()
        status, out = alice("skagent ssh new --type ed25519-sk --application ssh:work")
        assert status != 0 and "nothing was replaced" in out and touches() == before_touches, out
        assert alice("ssh-add -d ~/hardware.pub && skagent load")[0] == 0
        assert public in alice("ssh-add -L")[1]
        status, out = alice(
            "mkdir ~/download && cd ~/download && SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force"
            " SKAGENT_TEST_ANSWER=${pin} ssh-keygen -K -N \"\""
        )
        assert status == 0, out
        assert public.split()[1] in alice("cat ~/download/id_ed25519_sk_rk_work*.pub")[1]
        assert touches() == before_touches

    with subtest("the first derived SSH key creates the credential without a question, with one more touch"):
        before = (prompts(), touches())
        status, out = wizard([(what, "\\r"), (when, "\\r"), (kind, "\\r"), (comment, "first\\r")], 2)
        assert status == 0, out
        assert "For all three types, this machine derives the private key in memory" in out, out
        assert "The first derived SSH key takes one extra touch" in out, out
        assert "a shared credential, not a list of derived keys" in out, out
        assert "Portable: any machine with this security key and the saved public key line" in out, out
        assert "No device found at /dev/tpmrm0" in out and "Which machines" not in out, out
        assert "skagent ssh check-host" in out and "Permission denied" not in out, out
        assert "Portable, not discoverable" in out and 'skagent ssh recover "$(cat key.pub)"' in out, out
        assert "The same without questions: skagent ssh new --type mldsa44-ed25519 --create-credential --comment=first" in out, out
        assert "ssh-copy-id" in out and "ssh export" in out and "PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519" in out, out
        line = re.search(r"ssh-mldsa44-ed25519 AAAA\S+ skagent:v1:portable:touch:mldsa44-ed25519:[0-9a-f]{32} first", out)
        assert line, out
        assert (prompts(), touches()) == (before[0] + 1, before[1] + 2), (before, prompts(), touches())
        assert line.group(0) in alice("ssh-add -L")[1]
        assert re.search(r"\x1b\[[0-9;]*m", out) is None, "colors with NO_COLOR"

    with subtest("the next key comes from that credential: one touch, nothing asked about it"):
        before_touches = touches()
        status, out = wizard([(what, "\\r"), (when, f"{down}\\r"), (kind, f"{down}\\r"), (comment, "\\r")], 1)
        assert status == 0, out
        assert "The first derived SSH key" not in out and "has no credential" not in out, out
        assert "The same without questions: skagent ssh new --type mldsa87-p384 --policy unlocked\r\n" in out, out
        assert re.search(r"ssh-mldsa87-p384 AAAA\S+ skagent:v1:portable:unlocked:mldsa87-p384:[0-9a-f]{32}", out), out
        assert touches() == before_touches + 1

    with subtest("the command it names makes the same: an instance given, a comment like an option"):
        start_wizard(
            [(what, "\\r"), (when, "\\r"), (kind, f"{down}{down}\\r"), (comment, "-prod\\r")],
            command="sh -c 'SKAGENT_INSTANCE=absent skagent new --instance default'",
        )
        touched()
        machine.wait_for_file("/home/alice/job.status", timeout=60)
        out = machine.succeed("cat /home/alice/job.out")
        assert machine.succeed("cat /home/alice/job.status").strip() == "0", out
        named = re.search(r"The same without questions: (.*?)\r?\n", out)
        assert named, out
        command = named.group(1)
        assert command == "skagent ssh new --instance default --type ed25519 --comment=-prod", command
        assert "skagent --instance default ssh check-host" in out, out
        assert "skagent --instance default ssh export backup.json" in out, out
        assert 'skagent --instance default ssh recover "$(cat key.pub)"' in out, out
        assert "skagent/default/ssh.sock" in out, out
        status, saved = alice("SKAGENT_INSTANCE=absent skagent --instance default ssh export backup.json")
        assert status == 0 and "-prod" in alice("cat backup.json")[1], saved
        # It selects the same instance even when the shell names another.
        machine.succeed("rm -f /home/alice/job.status")
        script = f"export ${environment} SKAGENT_INSTANCE=absent; {command} > ~/job.out 2>&1; echo $? > ~/job.status"
        machine.succeed(f"su - alice -c {shlex.quote(script)} >/dev/null 2>&1 &")
        touched()
        machine.wait_for_file("/home/alice/job.status", timeout=60)
        again = machine.succeed("cat /home/alice/job.out")
        assert machine.succeed("cat /home/alice/job.status").strip() == "0", again
        assert "Portable, not discoverable" in again and 'skagent --instance default ssh recover "$(cat key.pub)"' in again, again
        assert re.search(r"ssh-ed25519 AAAA\S+ skagent:v1:portable:touch:[0-9a-f]{32} -prod", again), again

    with subtest("a key whose line can't be written says that it was made"):
        start_wizard(
            [(what, "\\r"), (when, "\\r"), (kind, "\\r"), (comment, "unwritten\\r")],
            command="sh -c 'skagent new > /dev/full'",
        )
        touched()
        machine.wait_for_file("/home/alice/job.status", timeout=60)
        status = int(machine.succeed("cat /home/alice/job.status").strip())
        out = machine.succeed("cat /home/alice/job.out")
        assert status != 0, out
        assert "the key was made, and skagent knows it" in out and "skagent ssh list" in out, out
        assert "Nothing was made" not in out and "Stopped by the error below." in out, out
        assert " unwritten" in alice("ssh-add -L")[1]

    with subtest("another security key without the credential is named; the credential is created there only when chosen"):
        machine.succeed("touch ${unpluggedFile}")
        machine.wait_until_succeeds("! fido2-token -L | grep -F 'test key one'")
        start_key("testkey-two", "test key two")
        no_credential = "test key two has no credential for deriving SSH keys yet"
        before = (prompts(), touches())
        status, out = wizard([(what, "\\r"), (when, "\\r"), (kind, "\\r"), (comment, "\\r"), (no_credential, f"{down}\\r")], 0)
        assert status != 0 and "stopped: nothing was made" in out, out
        assert (prompts(), touches()) == (before[0] + 1, before[1]), (before, prompts(), touches())
        assert 'operation="makeCredential"' not in journal("testkey-two")
        before = (prompts(), touches())
        status, out = wizard([(what, "\\r"), (when, "\\r"), (kind, "\\r"), (comment, "second key\\r"), (no_credential, "\\r")], 2)
        assert status == 0, out
        assert "skagent ssh new --type mldsa44-ed25519 --create-credential --comment='second key'" in out, out
        assert re.search(r"ssh-mldsa44-ed25519 AAAA\S+ skagent:v1:portable:touch:mldsa44-ed25519:[0-9a-f]{32} second key", out), out
        # The PIN for the listing, and again for the request that creates.
        assert (prompts(), touches()) == (before[0] + 2, before[1] + 2), (before, prompts(), touches())

    with subtest("the credential is created on the security key the question named, or nowhere"):
        # A bare key is named; while the question stands, it goes and
        # another bare key comes.
        machine.succeed("systemctl stop testkey-two")
        machine.wait_until_succeeds("! fido2-token -L | grep -F 'test key two'")
        start_key("testkey-three", "test key three")
        named = "test key three has no credential for deriving SSH keys yet"
        start_wizard([(what, "\\r"), (when, "\\r"), (kind, "\\r"), (comment, "named\\r"), (named, "\\r")], hold=named)
        machine.wait_for_file("/home/alice/hold.waiting", timeout=60)
        machine.succeed("systemctl stop testkey-three")
        machine.wait_until_succeeds("! fido2-token -L | grep -F 'test key three'")
        start_key("testkey-four", "test key four")
        prompted = prompts()
        machine.succeed("touch /home/alice/hold")
        machine.wait_for_file("/home/alice/job.status", timeout=60)
        status = int(machine.succeed("cat /home/alice/job.status").strip())
        out = machine.succeed("cat /home/alice/job.out")
        assert status != 0, out
        assert "test key four isn't the security key that was named" in journal("skagent"), journal("skagent")
        # Nothing was asked of the other key: no PIN, no touch, no credential.
        assert prompts() == prompted, (prompted, prompts())
        four = journal("testkey-four")
        assert "touch requested" not in four and 'operation="makeCredential"' not in four, four
        machine.succeed("systemctl stop testkey-four")
        machine.wait_until_succeeds("! fido2-token -L | grep -F 'test key four'")
        start_key("testkey-two", "test key two")

    with subtest("an age identity, and another one only when chosen"):
        age_choice = (what, f"{down}{down}\\r")
        status, out = wizard([age_choice], 2)
        assert status == 0, out
        assert "The same without questions: skagent age new\r\n" in out, out
        assert re.search(r"age1pq1[0-9a-z]+", out), out
        before_touches = touches()
        status, out = wizard([age_choice, ("You already have an age identity.", f"{down}\\r")], 0)
        assert status != 0 and "stopped: nothing was made" in out, out
        assert touches() == before_touches

    with subtest("an identity whose second touch never comes doesn't say that nothing was made"):
        # The first touch creates the credential on the key; the second,
        # which reads the recipient, doesn't come.
        status, out = wizard([age_choice, ("You already have an age identity.", "\\r")], 1)
        assert status != 0, out
        assert "Nothing was made" not in out and "Stopped by the error below." in out, out
        # Asked again, it finishes that identity with one touch: the one
        # it was asked for, which this machine has no recipient for yet.
        status, out = wizard([age_choice, ("You already have an age identity.", "\\r")], 1)
        assert status == 0, out
        assert "the security key already held an identity" in out, out
        assert re.search(r"age1pq1[0-9a-z]+", out), out

    with subtest("Ctrl-C stops at a question, and colors are the basic ANSI ones"):
        before = (prompts(), touches())
        status, out = wizard([(what, "\\r"), (when, "\\x03")], 0, color=True)
        assert status != 0 and "stopped: nothing was made" in out, out
        assert (prompts(), touches()) == before
        codes = sgr(out)
        assert codes, "no colors on a terminal"
        # The basic colors, and attributes that leave colors alone: bold,
        # dim, inverted for the input's cursor, struck through for a
        # stopped answer. No 256 colors, no true color, no background.
        attributes = (0, 1, 2, 7, 9, 22, 27, 29, 39)
        for code in codes:
            parts = [int(part) for part in code.split(";") if part]
            assert all(part in attributes or 30 <= part <= 37 for part in parts), code

    with subtest("PINs never reach the journal"):
        for unit in ["skagent", "testkey", "testkey-two"]:
            assert "${pin}" not in messages(unit), unit
  '';
}
