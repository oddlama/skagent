# skagent's own popup (--popup), end to end with a fake popup that records
# every state it is shown and answers like a user (fake-popup.py): one popup
# per request, PIN retries in place, cancelling, queued requests.
#
# `--popup` with a fake popup (`fake-popup.py`, controlled by files in
# `$SKAGENT_TEST_POPUP_DIR`; it writes what it does to stderr, the agent's
# journal, and `linger` makes it hold states back behind final screens like
# the real one) that logs every state: the states of a request, a selection
# naming each blinking key (the YubiKey by its name, the other by its product
# string), a cached PIN, a wrong PIN asked again in place, cancelling the PIN
# and the touch, queued requests sharing one popup, waiting for a YubiKey that
# isn't plugged in (`wrong-key`, then `no-key`; another key plugged in during
# the wait, which goes on with the same countdown; cancelled in the popup,
# timing out, ended by a client hangup), a replugged YubiKey recognized by
# serial, pairing on the first signature (an extra touch), the pairing found
# without a touch by a fresh agent, a security key without a serial named by
# its pairing (the name the log gives) on every state after a restart,
# `skagent status` as text and as JSON (and refused on the ssh-agent socket), a
# fresh pairing proof before a cached PIN; a key claiming the paired serial
# refused (including on load and creation) and the real one used next to it,
# bindings remembered across an agent restart, on-device SSH enrollment
# (including refusal to replace an OpenSSH key), the failure reasons for a key
# the only security key doesn't hold and for one unplugged while its PIN is
# asked for (`hold-pin`), a popup that fails to start, a popup that takes the
# states and never says `SHOWN` (`blind`: the key isn't asked, the request
# fails after 10 s, the popup is killed and the next request gets a new one),
# the `[popup]` style sent right after `READY`, its renderer passed as an
# argument, and an unusable style setting logged, not fatal. The test keys
# unplug while `--unplugged-file` exists, keeping their credentials. Esc with
# a request in line keeps the window for it (`CANCEL`, not `LEAVE`), and three
# wrong PINs in a row are waited out through the unplug and the plug-in
# (`replug`'s steps on one fuse), the PIN asked again with the tries left
# (`mistake` with `replugged`). The fake popup says `LEAVE` when it leaves
# after a cancel, `CANCEL` with requests in line, and holds a touch's cancel
# while `hold-touch` exists. A refused pairing proof on an unchanged
# attachment, proof after PIN expiry, retry after a transient placement failure, duplicate proofs
# from a second virtual key restored from the first one's state, and a
# permanently blocked PIN on a disposable one-retry fixture. The sounds
# (`[popup.sounds]`), with a player that writes down what it was to play: one
# for a request however many screens it has, the key's own, another when it
# fails, none for a popup that shows nothing. No physical
# devices or PIN lockout experiments in the hardware check.
{
  pkgs,
  package,
  testkey,
}:
let
  common = import ./common.nix { inherit pkgs; };
  pin = "246810";
  dir = "/run/skagent-alice";
  socket = "${dir}/skagent/default/ssh.sock";
  touchFile = "/run/testkey-touch";
  otherTouchFile = "/run/testkey-other-touch";
  # While these exist, the test keys are unplugged (skagent-testkey --unplugged-file).
  unpluggedFile = "/run/testkey-unplugged";
  otherUnpluggedFile = "/run/testkey-other-unplugged";
  popupLog = "${dir}/log";
  keyState = "/run/popup-virtual-key.state";
  denyProof = "/run/popup-deny-pairing";
  # Writes down the file it is to play, and what stands before it.
  player = pkgs.writeShellScript "fake-player" ''
    echo "$*" >> ${dir}/played
  '';
  agent =
    unit: popup:
    "systemd-run --unit ${unit} --uid alice --setenv SKAGENT_TEST_POPUP_DIR=${dir}"
    + " --setenv XDG_RUNTIME_DIR=${dir} ${package}/bin/skagent serve --log skagent=debug"
    + " --config ${dir}/config.toml --plug-in-timeout 20s --popup ${popup}";
in
pkgs.testers.runNixOSTest {
  name = "skagent-popup";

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
    security.polkit.enable = true;
    users.users.alice.isNormalUser = true;
  };

  testScript = ''
    import json
    import re
    import shlex
    import time

    # The YubiKey the configuration names, as the popup gets it.
    desk = {"name": "Desk 5C NFC", "serial": 12345678, "own_name": True}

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

    def touches(operation: str = "") -> int:
        return journal("testkey").count(f'touch requested operation="{operation}' if operation else "touch requested")

    def touch() -> None:
        machine.succeed("touch ${touchFile}")

    def proofs() -> int:
        return journal("skagent").count("verified a fresh pairing challenge before PIN use")

    def tries() -> str:
        device = machine.succeed("fido2-token -L | grep -F 'popup key' | cut -d: -f1").strip()
        return machine.succeed(f"fido2-token -I {device}")

    popup_lines: list[str] = []

    def popup_log() -> list[str]:
        # Append-only, across restarts. Don't send the entire history over
        # the VM console for every read. Re-read an unfinished last line.
        first = len(popup_lines) + 1
        added = machine.succeed(f"if test -f ${popupLog}; then tail -n +{first} ${popupLog}; fi")
        popup_lines.extend(added.split("\n")[:-1])
        return popup_lines.copy()

    def shown(since: int) -> list[dict]:
        """The states shown since the log had `since` lines."""
        lines = popup_log()[since:]
        messages = [json.loads(line) for line in lines if line.startswith("{")]
        return [message["state"] for message in messages if message["type"] == "show"]

    def names(since: int) -> list[str]:
        return [state["name"] for state in shown(since)]

    def queued(since: int) -> list[list[dict]]:
        """The waiting requests in every queue message since `since`."""
        lines = popup_log()[since:]
        messages = [json.loads(line) for line in lines if line.startswith("{")]
        return [message["waiting"] for message in messages if message["type"] == "queue"]

    def heard(mark: int, expected: list[str]) -> None:
        """Waits until the sounds since `mark` are `expected`, and no more."""
        def sounds(_last_try: bool) -> bool:
            return played()[mark:] == [f"-q /sounds/{sound}.oga" for sound in expected]
        retry(sounds, timeout_seconds=10)

    def played() -> list[str]:
        return machine.succeed("cat ${dir}/played 2>/dev/null || true").splitlines()

    def closed() -> None:
        """Waits until the popup exited after its last request."""
        retry(lambda _last_try: popup_log()[-1:] == ["exit"], timeout_seconds=10)

    def sign(message: str = "msg") -> tuple[int, str]:
        return alice(f"rm -f ~/{message}.sig && SSH_AUTH_SOCK=${socket} ssh-keygen -Y sign -f ~/id_sk.pub -n test ~/{message}")

    def sign_ok() -> None:
        status, out = sign()
        assert status == 0, f"signing failed: {out}"
        out = alice_ok("ssh-keygen -Y verify -f ~/allowed -I alice -n test -s ~/msg.sig < ~/msg")
        assert "Good" in out, out

    def start_sign(unit: str) -> None:
        alice_ok(f"echo {unit} > ~/{unit}")
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice --setenv SSH_AUTH_SOCK=${socket}"
            f" ${pkgs.openssh}/bin/ssh-keygen -Y sign -f /home/alice/id_sk.pub -n test /home/alice/{unit}"
        )

    def unplug(name: str, flag: str) -> None:
        machine.succeed(f"touch {flag}")
        machine.wait_until_fails(f"fido2-token -L | grep -F '{name}' >/dev/null", timeout=10)

    def plug_in(name: str, flag: str) -> None:
        machine.succeed(f"rm -f {flag}")
        machine.wait_until_succeeds(f"fido2-token -L | grep -F '{name}' >/dev/null", timeout=10)

    def finished(unit: str, success: bool = True) -> None:
        machine.wait_until_succeeds(f"systemctl show {unit} -p ActiveState --value | grep -E '^(inactive|failed)$' >/dev/null")
        status = machine.succeed(f"systemctl show {unit} -p ExecMainStatus --value").strip()
        assert (status == "0") == success, (unit, status, journal("skagent"))

    machine.wait_for_unit("multi-user.target")
    machine.succeed(
        "systemd-run --unit testkey --setenv SKAGENT_TESTKEY_PIN=${pin}"
        " ${testkey}/bin/skagent-testkey --touch file --touch-file ${touchFile}"
        " --name 'popup key' --serial 12345678 --unplugged-file ${unpluggedFile}"
        " --state-file ${keyState} --deny-pairing-file ${denyProof}"
    )
    # The node may be visible to root before udev makes it usable by alice.
    retry(lambda _last_try: "popup key" in alice("fido2-token -L")[1], timeout_seconds=30)

    with subtest("set up a key, its names and the agent with a popup"):
        touch()
        alice_ok(
            "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=${pin}"
            " ssh-keygen -q -t ed25519-sk -O resident -O verify-required -O application=ssh:example"
            " -N ''' -C alice@virtual -f ~/id_sk"
        )
        alice_ok("echo \"alice $(cat ~/id_sk.pub)\" > ~/allowed && echo hello > ~/msg")
        machine.succeed("install -d -m 0700 -o alice -g users ${dir}")
        alice_ok("umask 077 && echo ${pin} > ${dir}/pin")
        fingerprint = alice_ok("ssh-keygen -lf ~/id_sk.pub").split()[1]
        alice_ok(
            f"printf '[keys.\"%s\"]\\nemoji = \"🦊\"\\nlabel = \"github-work\"\\n"
            f"sound = \"/sounds/fox.oga\"\\n"
            f"[security-keys.12345678]\\nname = \"Desk 5C NFC\"\\n"
            f"[popup]\\nrenderer = \"gpu\"\\nscale = 1.25\\nsurprise = 1\\n[popup.dark]\\naccent = \"#88c0d0\"\\n"
            f"[popup.sounds]\\nplayer = [\"${player}\", \"-q\"]\\ndefault = \"/sounds/ask.oga\"\\n"
            f"failed = \"/sounds/failed.oga\"\\n'"
            f" '{fingerprint}' > ${dir}/config.toml"
        )
        machine.succeed("${agent "skagent" "/run/current-system/sw/bin/fake-popup"}")
        machine.wait_for_file("${socket}")
        retry(lambda _last_try: "machine sleeps (logind)" in journal("skagent"), timeout_seconds=10)
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_sk")

    with subtest("a first signature shows PIN, touch, pairing and the result in one popup"):
        mark = len(popup_log())
        requested = touches()
        start_sign("first")
        retry(lambda _last_try: touches() == requested + 1, timeout_seconds=10)
        touch()
        # The key just signed with a PIN typed for it: pair, with one more touch.
        retry(lambda _last_try: "pair" in names(mark), timeout_seconds=10)
        retry(lambda _last_try: touches() == requested + 2, timeout_seconds=10)
        touch()
        finished("first")
        closed()
        assert names(mark) == ["finding", "pin", "touch", "pair", "signed"], names(mark)
        # Three screens that need somebody, and who heard one is there.
        heard(0, ["fox"])
        finding, pin_state, touch_state, pair_state, _ = shown(mark)
        # At once, while the key is looked for: what the PIN prompt then asks.
        assert (finding["key"], finding["request"]) == (pin_state["key"], pin_state["request"]), finding
        assert pair_state["security_key"] == desk, pair_state
        assert 'operation="makeCredential" rp_id="skagent:pairing"' in journal("testkey")
        remembered = alice_ok("cat ~/.local/state/skagent/default/bindings.toml")
        assert "serial = 12345678" in remembered and "pairing-key = " in remembered, remembered
        pairing_key = next(line for line in remembered.splitlines() if line.startswith("pairing-key"))
        assert pin_state["key"] == {
            "emoji": "🦊",
            "label": "github-work",
            "fingerprint": fingerprint,
            # An sk key says its algorithm, and nothing else of its kind.
            "kind": {"algorithm": "sk-ssh-ed25519@openssh.com"},
        }, pin_state
        # Who asks: ssh-keygen, run by the service manager, in /, with its
        # command line, the program by its name and not its path.
        by = dict(pin_state["request"]["by"])
        command = by.pop("command")
        assert (pin_state["request"]["kind"], pin_state["request"]["namespace"]) == ("sign", "test"), pin_state
        assert by == {"program": "ssh-keygen", "directory": "/"}, pin_state
        assert command["words"][:3] == ["ssh-keygen", "-Y", "sign"] and "test" in command["words"], command
        assert "wrappers" not in command, command
        assert pin_state["security_key"] == desk, pin_state
        assert pin_state["mistake"] is None, pin_state
        assert touch_state["again"] is False and touch_state["timeout_ms"] > 0, touch_state
        assert popup_log()[mark:].count("start") == 1
        # Right after READY, before any state: how to look, from [popup].
        lines = popup_log()
        first = json.loads(lines[lines.index("start", mark) + 1])
        assert first["type"] == "style", first
        style = first["style"]
        assert style["scale-percent"] == 125 and style["dark"]["accent"] == "#88c0d0", style
        assert style["light"]["accent"] == "#2f6fe4", style
        # What to draw with can't follow later: it is an argument.
        assert alice_ok("cat ${dir}/args").strip() == "--renderer gpu"
        # A setting it can't use is skipped with a warning, not fatal.
        assert "skipped a setting: popup.surprise: no such setting" in journal("skagent")

    with subtest("a cached PIN goes straight to the touch after a fresh proof"):
        mark = len(popup_log())
        prior = proofs()
        touch()
        sign_ok()
        closed()
        assert proofs() == prior + 1
        assert names(mark) == ["finding", "touch", "signed"], names(mark)

    with subtest("cached placement and a cached PIN do not excuse a refused proof on the same handle"):
        # No replug. This would sign if routing's remembered placement alone sufficed.
        mark = len(popup_log())
        quiet = len(played())
        prior, requested = proofs(), touches()
        reads = journal("skagent").count("read the PIN retry counter")
        machine.succeed("touch ${denyProof}")
        status, out = sign()
        assert status != 0, out
        closed()
        assert names(mark) == ["finding", "failed"], names(mark)
        assert shown(mark)[-1]["reason"] == "unrecognized", shown(mark)
        heard(quiet, ["failed"])
        assert "refused silent pairing proof" in journal("testkey")
        assert journal("skagent").count("read the PIN retry counter") == reads
        assert (proofs(), touches()) == (prior, requested)
        machine.fail("test -e /home/alice/msg.sig")
        machine.succeed("rm ${denyProof}")
        touch()
        sign_ok()
        closed()
        assert proofs() == prior + 1 and touches() == requested + 1

    with subtest("a popup that shows nothing: the key isn't asked, the request fails, the popup is replaced"):
        # It takes the states and nobody sees them, like a popup whose window
        # never appears. The PIN is cached: all that is left is the touch.
        alice_ok("touch ${dir}/blind")
        mark = len(popup_log())
        quiet = len(played())
        requested = touches()
        # A touch is on offer the whole time.
        touch()
        start_sign("blind")
        retry(lambda _last_try: names(mark) == ["finding", "touch"], timeout_seconds=10)
        machine.succeed("pgrep -x fake-popup")
        finished("blind", success=False)
        assert touches() == requested, "the key was asked for a touch nobody was told about"
        machine.succeed("test -e ${touchFile}")
        assert names(mark)[:2] == ["finding", "touch"] and "signed" not in names(mark), names(mark)
        # Ten seconds were long enough to be heard.
        heard(quiet, [])
        assert "the popup didn't show the request within 10 s; nothing was asked of the security key" in journal("skagent")
        assert "the popup didn't say that the request is on the screen" in journal("skagent")
        # Killed, not asked to leave, and not kept for the next request.
        machine.wait_until_fails("pgrep -x fake-popup", timeout=10)
        assert "exit" not in popup_log()[mark:], popup_log()[mark:]
        alice_ok("rm ${dir}/blind")
        mark = len(popup_log())
        sign_ok()
        closed()
        assert names(mark) == ["finding", "touch", "signed"], names(mark)
        assert popup_log()[mark:].count("start") == 1

    with subtest("a wrong PIN is asked for again in the same popup"):
        alice_ok("XDG_RUNTIME_DIR=${dir} skagent forget")
        alice_ok("echo 000000 > ${dir}/answers")
        mark = len(popup_log())
        prior = proofs()
        touch()
        sign_ok()
        closed()
        assert proofs() == prior + 2, "the second PIN attempt didn't get its own proof"
        assert names(mark) == ["finding", "pin", "pin", "touch", "signed"], names(mark)
        first, again = shown(mark)[1:3]
        assert first["mistake"] is None and again["mistake"] == {"tries_left": 7}, (first, again)
        assert popup_log()[mark:].count("start") == 1
        assert "pin retries: 8" in tries(), "the right PIN didn't reset the counter"

    with subtest("three wrong PINs in a row: the popup waits for the key to be unplugged and plugged back in, then asks again"):
        alice_ok("XDG_RUNTIME_DIR=${dir} skagent forget")
        alice_ok("printf '000000\\n000000\\n000000\\n' > ${dir}/answers")
        mark = len(popup_log())
        prior = proofs()
        touch()
        start_sign("reinserted")

        def replugs() -> list[dict]:
            return [state for state in shown(mark) if state["name"] == "replug"]

        retry(lambda _last_try: len(replugs()) == 1, timeout_seconds=20)
        assert replugs()[0]["step"] == "unplug" and replugs()[0]["tries_left"] == 5, replugs()
        unplug("popup key", "${unpluggedFile}")
        retry(lambda _last_try: len(replugs()) == 2, timeout_seconds=10)
        plug_in("popup key", "${unpluggedFile}")
        finished("reinserted")
        closed()
        assert proofs() == prior + 4, "one proof per PIN attempt, including the reinserted key"
        assert names(mark) == ["finding", "pin", "pin", "pin", "replug", "replug", "pin", "touch", "signed"], names(mark)
        steps = [(state["step"], state["wait"]["total_ms"]) for state in replugs()]
        assert [step for step, _ in steps] == ["unplug", "plug-in"], steps
        # One wait across both steps.
        assert len({total for _, total in steps}) == 1, steps
        assert replugs()[1]["wait"]["left_ms"] < replugs()[0]["wait"]["left_ms"], replugs()
        again = [state for state in shown(mark) if state["name"] == "pin"][-1]
        assert again["mistake"] == {"tries_left": 5, "replugged": True}, again
        assert popup_log()[mark:].count("start") == 1
        assert "pin retries: 8" in tries(), "the right PIN didn't reset the counter"

    with subtest("cancelling the PIN prompt sends no PIN and shows no result"):
        alice_ok("XDG_RUNTIME_DIR=${dir} skagent forget")
        alice_ok("touch ${dir}/cancel-pin")
        mark = len(popup_log())
        prior = proofs()
        status, out = sign()
        assert status != 0, out
        closed()
        assert proofs() == prior + 1
        assert names(mark) == ["finding", "pin"], names(mark)
        assert "cancelled in the popup" in journal("skagent")
        assert "pin retries: 8" in tries()
        alice_ok("rm ${dir}/cancel-pin")

    with subtest("cancelling during the touch stops the key and keeps the PIN"):
        touch()
        sign_ok()
        closed()
        # The cancel waits for the key to be asked: one that comes before
        # asks the key nothing, and there is nothing to stop.
        alice_ok("touch ${dir}/cancel-touch ${dir}/hold-touch")
        cancelled = journal("testkey").count("outcome=Cancelled")
        asked = touches()
        mark = len(popup_log())
        start_sign("cancelled-touch")
        retry(lambda _last_try: touches() == asked + 1, timeout_seconds=10)
        alice_ok("rm ${dir}/hold-touch")
        finished("cancelled-touch", success=False)
        closed()
        assert names(mark) == ["finding", "touch"], names(mark)
        retry(lambda _last_try: journal("testkey").count("outcome=Cancelled") == cancelled + 1, timeout_seconds=5)
        alice_ok("rm ${dir}/cancel-touch")
        mark = len(popup_log())
        touch()
        sign_ok()
        closed()
        assert names(mark) == ["finding", "touch", "signed"], "the PIN was dropped"

    with subtest("requests wait for the popup and reuse it"):
        mark = len(popup_log())
        requested = touches()
        start_sign("queued-one")
        retry(lambda _last_try: touches() == requested + 1, timeout_seconds=10)
        start_sign("queued-two")
        retry(lambda _last_try: [1] == [len(waiting) for waiting in queued(mark)][:1], timeout_seconds=10)
        assert queued(mark)[0][0]["key"]["label"] == "github-work", queued(mark)
        touch()
        retry(lambda _last_try: touches() == requested + 2, timeout_seconds=10)
        touch()
        finished("queued-one")
        finished("queued-two")
        closed()
        assert names(mark) == ["finding", "touch", "signed", "finding", "touch", "signed"], names(mark)
        assert popup_log()[mark:].count("start") == 1, "the popup was started again"
        assert popup_log()[mark:].count("exit") == 1, "the popup closed in between"

    with subtest("Esc with a request in line keeps the window for it"):
        mark = len(popup_log())
        requested = touches()
        alice_ok("touch ${dir}/cancel-touch ${dir}/hold-touch")
        start_sign("ended-in-line")
        retry(lambda _last_try: touches() == requested + 1, timeout_seconds=10)
        start_sign("next-in-line")
        retry(lambda _last_try: [1] == [len(waiting) for waiting in queued(mark)][:1], timeout_seconds=10)
        # Esc on the first while the second waits: CANCEL, not LEAVE, and
        # the second takes the same window.
        alice_ok("rm ${dir}/cancel-touch ${dir}/hold-touch")
        finished("ended-in-line", success=False)
        retry(lambda _last_try: touches() == requested + 2, timeout_seconds=10)
        touch()
        finished("next-in-line")
        closed()
        assert names(mark) == ["finding", "touch", "finding", "touch", "signed"], names(mark)
        assert popup_log()[mark:].count("start") == 1, "a new popup opened for the request in line"
        assert "fake-popup: the request ended: staying for the requests in line" in journal("skagent")

    with subtest("a touch timeout offers to try again with the PIN kept"):
        alice_ok("touch ${dir}/retry")
        mark = len(popup_log())
        requested = touches()
        start_sign("timed-out")
        # The test key gives up after 10 s without a touch.
        retry(lambda _last_try: "timeout" in names(mark), timeout_seconds=30)
        retry(lambda _last_try: touches() == requested + 2, timeout_seconds=10)
        touch()
        finished("timed-out")
        closed()
        assert names(mark) == ["finding", "touch", "timeout", "touch", "signed"], names(mark)
        assert shown(mark)[2]["security_key"] == desk, shown(mark)
        alice_ok("rm ${dir}/retry")

    with subtest("with two keys plugged in, the popup shows the selection, then a second touch"):
        machine.succeed(
            "systemd-run --unit other-key --setenv SKAGENT_TESTKEY_PIN=135790"
            " ${testkey}/bin/skagent-testkey --touch file --touch-file ${otherTouchFile} --name 'other key'"
            " --unplugged-file ${otherUnpluggedFile}"
        )
        machine.wait_until_succeeds("fido2-token -L | grep -F 'other key' >/dev/null")
        # Removing the key drops its binding (and PIN): it must be selected.
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add -d ~/id_sk && SSH_AUTH_SOCK=${socket} ssh-add ~/id_sk")
        mark = len(popup_log())
        selections, assertions = touches("select"), touches("getAssertion")
        start_sign("selected")
        retry(lambda _last_try: touches("select") == selections + 1, timeout_seconds=10)
        touch()
        retry(lambda _last_try: touches("getAssertion") == assertions + 1, timeout_seconds=10)
        touch()
        finished("selected")
        closed()
        assert names(mark) == ["finding", "select", "pin", "touch", "signed"], names(mark)
        _, select, _, touch_state, _ = shown(mark)
        assert select["devices"] == 2 and select["timeout_ms"] == 30000, select
        # Each blinking key named: the YubiKey by its configured name, the
        # other one, which has no serial, by its USB product string.
        named = sorted(security_key["name"] for security_key in select["security_keys"])
        assert named == ["Desk 5C NFC", "other key"], select
        assert select["key"]["label"] == "github-work", select
        assert touch_state["again"] is True, touch_state

    with subtest("a replugged YubiKey is recognized by its pairing, without a selection touch"):
        unplug("popup key", "${unpluggedFile}")
        plug_in("popup key", "${unpluggedFile}")
        mark = len(popup_log())
        selections = touches("select")
        touch()
        sign_ok()
        closed()
        # A new plug-in: its PIN is asked for again, but no key is selected.
        assert names(mark) == ["finding", "pin", "touch", "signed"], names(mark)
        assert touches("select") == selections, "selected by touch"
        assert shown(mark)[2]["again"] is False, shown(mark)

    with subtest("a request waits for its YubiKey, asking for it by name"):
        unplug("popup key", "${unpluggedFile}")
        mark = len(popup_log())
        start_sign("waiting")
        retry(lambda _last_try: "wrong-key" in names(mark), timeout_seconds=10)
        wrong = shown(mark)[1]
        assert wrong["security_key"] == desk and wrong["other"] is None, wrong
        assert wrong["key"]["label"] == "github-work", wrong
        unplug("other key", "${otherUnpluggedFile}")
        retry(lambda _last_try: "no-key" in names(mark), timeout_seconds=10)
        assert shown(mark)[2]["security_key"] == desk, shown(mark)
        touch()
        plug_in("popup key", "${unpluggedFile}")
        finished("waiting")
        closed()
        assert names(mark) == ["finding", "wrong-key", "no-key", "pin", "touch", "signed"], names(mark)
        plug_in("other key", "${otherUnpluggedFile}")

    with subtest("another security key plugged in during the wait doesn't end it"):
        unplug("other key", "${otherUnpluggedFile}")
        unplug("popup key", "${unpluggedFile}")
        mark = len(popup_log())
        start_sign("elsewhere")
        retry(lambda _last_try: "no-key" in names(mark), timeout_seconds=10)
        plug_in("other key", "${otherUnpluggedFile}")
        retry(lambda _last_try: "wrong-key" in names(mark), timeout_seconds=10)
        # Still waiting a while later.
        time.sleep(3)
        assert names(mark) == ["finding", "no-key", "wrong-key"], names(mark)
        # One wait, one countdown: the other key changed what the popup
        # says, not the time, which went on instead of starting again.
        nothing, another = shown(mark)[1]["wait"], shown(mark)[2]["wait"]
        assert nothing["total_ms"] == another["total_ms"] == 20000, (nothing, another)
        assert 15000 < nothing["left_ms"] <= 20000, nothing
        assert another["left_ms"] < nothing["left_ms"] - 500, (nothing, another)
        touch()
        plug_in("popup key", "${unpluggedFile}")
        finished("elsewhere")
        closed()
        assert names(mark) == ["finding", "no-key", "wrong-key", "pin", "touch", "signed"], names(mark)

    with subtest("cancelling in the popup ends the wait"):
        unplug("popup key", "${unpluggedFile}")
        alice_ok("touch ${dir}/cancel-wait")
        mark = len(popup_log())
        status, out = sign()
        assert status != 0, out
        closed()
        assert names(mark) == ["finding", "wrong-key"], names(mark)
        alice_ok("rm ${dir}/cancel-wait")

    with subtest("a request gives up when its YubiKey isn't plugged in in time"):
        unplug("other key", "${otherUnpluggedFile}")
        mark = len(popup_log())
        quiet = len(played())
        started = time.monotonic()
        status, out = sign()
        waited = time.monotonic() - started
        assert status != 0, out
        # The key's, to plug it in, and that it's too late.
        heard(quiet, ["fox", "failed"])
        assert 19 < waited < 30, f"waited {waited:.1f} s, not the 20 s plug-in timeout"
        closed()
        assert names(mark) == ["finding", "no-key", "failed"], names(mark)
        failed = shown(mark)[-1]
        assert failed["reason"] == "not-plugged-in", failed
        assert failed["security_key"] == desk, failed
        assert "the YubiKey with serial 12345678 wasn't plugged in" in journal("skagent")

    with subtest("the client hanging up ends the wait"):
        # While the failure above is on the screen (RAN_OUT_FOR), a request
        # for the same YubiKey fails at once instead of waiting again
        # (vm-plugging): this one has to wait.
        machine.sleep(5)
        mark = len(popup_log())
        start_sign("hung-up")
        retry(lambda _last_try: "no-key" in names(mark), timeout_seconds=10)
        started = time.monotonic()
        machine.succeed("systemctl stop hung-up")
        closed()
        assert time.monotonic() - started < 10, "kept waiting after the client left"
        assert names(mark) == ["finding", "no-key"], names(mark)

    with subtest("which YubiKey holds a key is remembered across agent restarts"):
        remembered = alice_ok("cat ~/.local/state/skagent/default/bindings.toml")
        assert "serial = 12345678" in remembered, remembered
        assert alice_ok("stat -c %a ~/.local/state/skagent/default/bindings.toml").strip() == "600"
        machine.succeed("systemctl stop skagent")
        machine.wait_until_fails("test -e ${socket}")
        # --no-pairing suppresses new enrollment, never existing proof checks.
        machine.succeed("${agent "skagent" "/run/current-system/sw/bin/fake-popup"} --no-pairing --pin-lifetime 5s")
        machine.wait_for_file("${socket}")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_sk")
        mark = len(popup_log())
        prior = proofs()
        start_sign("remembered")
        retry(lambda _last_try: "no-key" in names(mark), timeout_seconds=10)
        assert shown(mark)[1]["security_key"] == desk, shown(mark)
        touch()
        plug_in("popup key", "${unpluggedFile}")
        finished("remembered")
        closed()
        assert names(mark) == ["finding", "no-key", "pin", "touch", "signed"], names(mark)
        assert proofs() == prior + 1

    with subtest("expiring the PIN keeps the pairing but doesn't authorize the next attempt"):
        def desk_has_pin() -> bool:
            inventory = json.loads(alice_ok("XDG_RUNTIME_DIR=${dir} skagent status --json 2>/dev/null"))
            record, = [item for device in inventory["security_keys"] for item in device["ssh_keys"]
                       if item["fingerprint"] == fingerprint]
            return record["pin_kept_until"] is not None

        assert desk_has_pin()
        retry(lambda _last_try: not desk_has_pin(), timeout_seconds=15)
        mark, prior = len(popup_log()), proofs()
        touch()
        sign_ok()
        closed()
        assert names(mark) == ["finding", "pin", "touch", "signed"], names(mark)
        assert proofs() == prior + 1

    with subtest("a transient proof failure neither authorizes the PIN nor poisons the next placement"):
        unplug("popup key", "${unpluggedFile}")
        refused = journal("testkey").count("refused silent pairing proof")
        machine.succeed("touch ${denyProof}")
        plug_in("popup key", "${unpluggedFile}")
        mark = len(popup_log())
        alice_ok("touch ${dir}/cancel-wait")
        status, out = sign()
        assert status != 0, out
        closed()
        assert names(mark) == ["finding", "wrong-key"], names(mark)
        assert journal("testkey").count("refused silent pairing proof") > refused
        alice_ok("rm ${dir}/cancel-wait")
        machine.succeed("rm ${denyProof}")
        mark = len(popup_log())
        touch()
        sign_ok()
        closed()
        assert names(mark) == ["finding", "pin", "touch", "signed"], names(mark)

    with subtest("two attachments proving the remembered pairing are ambiguous, not a selection prompt"):
        unplug("popup key", "${unpluggedFile}")
        # Copy while unplugged. This is a deliberate duplicate of the VM fixture,
        # not the independent credentials used for recovery tests.
        machine.succeed("cp ${keyState} /run/twin.state")
        machine.succeed(
            "systemd-run --unit twin --setenv SKAGENT_TESTKEY_PIN=${pin}"
            " ${testkey}/bin/skagent-testkey --state-file /run/twin.state --name twin --serial 12345678"
        )
        machine.wait_until_succeeds("fido2-token -L | grep -F twin >/dev/null")
        plug_in("popup key", "${unpluggedFile}")
        mark = len(popup_log())
        prior, requested = proofs(), touches()
        status, out = sign()
        assert status != 0, out
        closed()
        assert names(mark) == ["finding", "failed"], names(mark)
        assert shown(mark)[-1]["reason"] == "duplicate", shown(mark)
        assert (proofs(), touches()) == (prior, requested)
        assert "touch requested" not in journal("twin")
        machine.succeed("systemctl stop twin")
        machine.wait_until_fails("fido2-token -L | grep -F twin >/dev/null")
        touch()
        sign_ok()
        closed()
        plug_in("other key", "${otherUnpluggedFile}")

    with subtest("on another machine, the pairing is found without a touch"):
        # A fresh agent remembering nothing stands in for another machine.
        machine.succeed("systemctl stop skagent")
        machine.wait_until_fails("test -e ${socket}")
        alice_ok("rm ~/.local/state/skagent/default/bindings.toml")
        machine.succeed("${agent "skagent" "/run/current-system/sw/bin/fake-popup"}")
        machine.wait_for_file("${socket}")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_sk")
        unplug("other key", "${otherUnpluggedFile}")
        mark = len(popup_log())
        requested = touches()
        touch()
        sign_ok()
        closed()
        assert names(mark) == ["finding", "pin", "touch", "signed"], names(mark)
        assert touches() == requested + 1, "paired with a touch again"
        assert "found skagent's pairing on the security key" in journal("skagent")
        # The same credential, found rather than replaced.
        assert pairing_key in alice_ok("cat ~/.local/state/skagent/default/bindings.toml")
        plug_in("other key", "${otherUnpluggedFile}")

    with subtest("a key claiming the paired YubiKey's serial is told apart by the pairing"):
        machine.succeed(
            "systemd-run --unit impostor --setenv SKAGENT_TESTKEY_PIN=111111"
            " ${testkey}/bin/skagent-testkey --touch auto --name 'impostor key' --serial 12345678"
        )
        machine.wait_until_succeeds("fido2-token -L | grep -F 'impostor key' >/dev/null", timeout=10)
        # Replugged next to the fake, the real key proves the pairing.
        unplug("popup key", "${unpluggedFile}")
        plug_in("popup key", "${unpluggedFile}")
        mark = len(popup_log())
        touch()
        sign_ok()
        closed()
        assert names(mark) == ["finding", "pin", "touch", "signed"], names(mark)
        # Swapped for the fake: refused before any PIN.
        unplug("popup key", "${unpluggedFile}")
        mark = len(popup_log())
        status, out = sign()
        assert status != 0, out
        closed()
        assert names(mark) == ["finding", "failed"], names(mark)
        failed = shown(mark)[-1]
        assert failed["reason"] == "unrecognized", failed
        assert failed["security_key"] == desk, failed
        assert "can't prove skagent's pairing" in journal("skagent")
        unplug("other key", "${otherUnpluggedFile}")
        for action in ("load", "ssh new", "ssh new --type ed25519-sk", "age new"):
            mark = len(popup_log())
            assert alice(f"XDG_RUNTIME_DIR=${dir} skagent {action}")[0] != 0
            closed()
            refused = shown(mark)
            assert refused and refused[-1].get("reason") == "unrecognized", (action, refused)
            assert not any("pin" in state["name"] for state in refused), refused
        plug_in("other key", "${otherUnpluggedFile}")
        assert "touch requested" not in journal("impostor"), journal("impostor")
        machine.succeed("systemctl stop impostor")
        machine.wait_until_fails("fido2-token -L | grep -F 'impostor key' >/dev/null", timeout=10)
        plug_in("popup key", "${unpluggedFile}")

    with subtest("a key the only security key doesn't hold fails, saying so"):
        # A key of the other security key's own; then only the popup key stays.
        machine.succeed("touch ${otherTouchFile}")
        other_device = machine.succeed("fido2-token -L | grep -F 'other key' | cut -d: -f1").strip()
        alice_ok(
            "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=135790"
            f" ssh-keygen -t ed25519-sk -O resident -O verify-required -O device={other_device}"
            " -O application=ssh:other -N ''' -C other -f ~/id_other"
        )
        machine.succeed("systemctl stop other-key")
        machine.wait_until_fails("fido2-token -L | grep -F 'other key'")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_other && echo other > ~/other")
        # Unbound, with one security key plugged in: that one is asked, with
        # its own PIN (the popup's answer), and doesn't hold the key.
        mark = len(popup_log())
        touch()
        status, out = alice("SSH_AUTH_SOCK=${socket} ssh-keygen -Y sign -f ~/id_other.pub -n test ~/other")
        assert status != 0, out
        closed()
        assert names(mark)[:2] == ["finding", "pin"] and names(mark)[-1] == "failed", names(mark)
        failed = shown(mark)[-1]
        assert failed["reason"] == "not-on-key", failed
        assert failed["security_key"] == desk, failed
        assert "pin retries: 8" in tries()
        machine.succeed("rm -f ${touchFile}")

    with subtest("a security key of another make is named by its pairing"):
        def travel_touches() -> int:
            return journal("travel-key").count("touch requested")

        def travel_sign(unit: str) -> None:
            alice_ok(f"echo {unit} > ~/{unit}")
            machine.succeed(
                f"systemd-run --unit {unit} --uid alice --setenv SSH_AUTH_SOCK=${socket}"
                f" ${pkgs.openssh}/bin/ssh-keygen -Y sign -f /home/alice/id_travel.pub -n test /home/alice/{unit}"
            )

        # No serial: until it is named, the popup calls it by its product string.
        machine.succeed(
            "systemd-run --unit travel-key --setenv SKAGENT_TESTKEY_PIN=135790"
            " ${testkey}/bin/skagent-testkey --touch file --touch-file ${otherTouchFile} --name 'other key'"
            " --unplugged-file ${otherUnpluggedFile}"
        )
        machine.wait_until_succeeds("fido2-token -L | grep -F 'other key' >/dev/null")
        unplug("popup key", "${unpluggedFile}")
        machine.succeed("touch ${otherTouchFile}")
        travel_device = machine.succeed("fido2-token -L | grep -F 'other key' | cut -d: -f1").strip()
        alice_ok(
            "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=135790"
            f" ssh-keygen -q -t ed25519-sk -O resident -O verify-required -O device={travel_device}"
            " -O application=ssh:travel -N ''' -C travel -f ~/id_travel"
        )
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_travel")
        alice_ok("echo 135790 > ${dir}/answers")
        mark = len(popup_log())
        travel_sign("travel-first")
        retry(lambda _last_try: travel_touches() == 2, timeout_seconds=10)
        machine.succeed("touch ${otherTouchFile}")
        retry(lambda _last_try: travel_touches() == 3, timeout_seconds=10)
        machine.succeed("touch ${otherTouchFile}")
        finished("travel-first")
        closed()
        assert names(mark) == ["finding", "pin", "touch", "pair", "signed"], names(mark)
        assert shown(mark)[1]["security_key"] == {"name": "other key"}, shown(mark)
        # The log names the pairing as the configuration does. The popup key
        # was paired before, under its own name.
        paired = re.findall(
            r"paired with the security key security_key=other key pairing=(pairing-[0-9a-f]{16})",
            journal("skagent"),
        )
        assert len(paired) == 1, journal("skagent")
        pairing = paired[0]
        alice_ok(f"printf '[security-keys.{pairing}]\\nname = \"Travel key\"\\nemoji = \"🐸\"\\n' >> ${dir}/config.toml")
        machine.succeed("systemctl stop skagent")
        machine.wait_until_fails("test -e ${socket}")
        # A name it didn't know how to read would have stopped the agent.
        machine.succeed("${agent "skagent" "/run/current-system/sw/bin/fake-popup"}")
        machine.wait_for_file("${socket}")
        travel = {"name": "Travel key", "own_name": True, "emoji": "🐸"}
        # A fresh agent: the key proves the pairing, and is named by it from
        # the first state on.
        alice_ok("echo 135790 > ${dir}/answers")
        mark = len(popup_log())
        travel_sign("travel-named")
        retry(lambda _last_try: travel_touches() == 4, timeout_seconds=10)
        machine.succeed("touch ${otherTouchFile}")
        finished("travel-named")
        closed()
        assert names(mark) == ["finding", "pin", "touch", "signed"], names(mark)
        for state in shown(mark):
            assert state["security_key"] == travel, state
        # Waited for by its name.
        unplug("other key", "${otherUnpluggedFile}")
        alice_ok("touch ${dir}/cancel-wait")
        mark = len(popup_log())
        travel_sign("travel-waiting")
        finished("travel-waiting", success=False)
        closed()
        assert names(mark) == ["finding", "no-key"], names(mark)
        assert shown(mark)[1]["security_key"] == travel, shown(mark)
        alice_ok("rm ${dir}/cancel-wait")
        machine.succeed("systemctl stop travel-key")
        machine.succeed("rm -f ${otherUnpluggedFile} ${otherTouchFile}")
        plug_in("popup key", "${unpluggedFile}")

    with subtest("skagent status shows the keys under their security keys"):
        # The desk key plugged in, its PIN cached by a signature; the travel
        # key gone, named by its pairing; a key never used, apart.
        touch()
        sign_ok()
        closed()
        listed = alice_ok("XDG_RUNTIME_DIR=${dir} skagent status")
        # One space for each run of them: lining up is the unit tests' part.
        flat = re.sub(r" +", " ", listed)
        # Named in the configuration, without an emoji of its own.
        assert flat.startswith("Desk 5C NFC:\n Status: ● plugged in\n Serial: 12 345 678\n Pairing: pairing-"), listed
        assert " 🦊 github-work:\n Fingerprint: SHA256:" in flat, listed
        assert " PIN: ✓ cached for " in flat, listed
        assert f"🐸 Travel key:\n Status: ○ not plugged in\n Pairing: {pairing}\n" in flat, listed
        assert "Not on a known security key yet:" in listed and " 🔑 other:\n" in flat, listed
        assert "\x1b" not in listed, "colored, though not on a terminal"
        assert "…" not in listed and " · " not in listed, listed
        as_json = json.loads(alice_ok("XDG_RUNTIME_DIR=${dir} skagent status --json 2>/dev/null"))
        by_name = {security_key["name"]: security_key for security_key in as_json["security_keys"]}
        desk_key, travel_key = by_name["Desk 5C NFC"], by_name["Travel key"]
        assert desk_key["serial"] == 12345678 and desk_key["plugged_in"], desk_key
        assert [key["label"] for key in desk_key["ssh_keys"]] == ["github-work"], desk_key
        assert desk_key["ssh_keys"][0]["pin_kept_until"] > time.time(), desk_key
        assert travel_key["pairing"] == pairing and not travel_key["plugged_in"], travel_key
        assert [key["label"] for key in travel_key["ssh_keys"]] == ["travel"], travel_key
        assert "other" in [key["label"] for key in as_json["unbound"]["ssh_keys"]], as_json
        # An SSH endpoint cannot answer a control operation.
        alice_ok("mkdir -p ${dir}/skagent/ssh-only; ln -s ${socket} ${dir}/skagent/ssh-only/control.sock")
        status, out = alice("XDG_RUNTIME_DIR=${dir} skagent status --instance ssh-only")
        assert status != 0, out

    with subtest("resident enrollment leaves the key made by OpenSSH alone, then creates the default application"):
        enroll = "XDG_RUNTIME_DIR=${dir} skagent ssh new --type ed25519-sk"
        mark = len(popup_log())
        requested = touches()
        status, out = alice(f"{enroll} --application ssh:example")
        assert status != 0 and "nothing was replaced" in out, out
        closed()
        assert names(mark) == ["finding", "pin", "failed"], shown(mark)
        assert touches() == requested
        mark = len(popup_log())
        touch()
        status, out = alice(f"{enroll} > ~/resident.pub")
        assert status == 0, (out, journal("skagent"))
        closed()
        assert touches() == requested + 1 and names(mark) == ["finding", "pin", "touch", "signed"], shown(mark)
        for screen in shown(mark):
            assert screen["request"]["kind"] == "create-ssh-key", screen
            assert screen["key"]["label"] == "On-device ssh:", screen
            assert screen["key"]["kind"] == {"algorithm": "sk-ssh-ed25519@openssh.com"}, screen
        line = alice_ok("cat ~/resident.pub").strip()
        assert re.fullmatch(r"sk-ssh-ed25519@openssh.com AAAA\S+ ssh:", line), line
        assert line in alice_ok("SSH_AUTH_SOCK=${socket} ssh-add -L")
        touch()
        sign_ok()  # The original OpenSSH key is still usable.
        closed()

    with subtest("a security key unplugged while its PIN is asked for fails as unplugged"):
        alice_ok("XDG_RUNTIME_DIR=${dir} skagent forget")
        alice_ok("touch ${dir}/hold-pin")
        mark = len(popup_log())
        start_sign("unplugged")
        retry(lambda _last_try: "pin" in names(mark), timeout_seconds=10)
        machine.succeed("systemctl stop testkey")
        machine.wait_until_fails("fido2-token -L | grep -F 'popup key'")
        alice_ok("rm ${dir}/hold-pin")
        finished("unplugged", success=False)
        closed()
        assert names(mark) == ["finding", "pin", "failed"], names(mark)
        assert shown(mark)[-1]["reason"] == "unplugged", shown(mark)

    with subtest("a permanent PIN block survives reinsertion and never prompts for another PIN"):
        # Only the disposable virtual key starts with one try. Reuse its saved
        # credentials, so the agent still has to verify the known pairing.
        machine.succeed(
            "systemd-run --unit last-try --setenv SKAGENT_TESTKEY_PIN=${pin}"
            " ${testkey}/bin/skagent-testkey --name 'popup key' --serial 12345678 --pin-retries 1"
            " --state-file ${keyState} --unplugged-file ${unpluggedFile}"
        )
        machine.wait_until_succeeds("fido2-token -L | grep -F 'popup key' >/dev/null")
        assert "pin retries: 1" in tries()
        alice_ok("echo 000000 > ${dir}/answers")
        mark = len(popup_log())
        status, out = sign()
        assert status != 0, out
        retry(lambda _last_try: "locked" in names(mark), timeout_seconds=10)
        assert names(mark) == ["finding", "pin", "locked"], names(mark)
        assert shown(mark)[-1]["security_key"] == desk, shown(mark)
        assert "pin retries: 0" in tries()
        unplug("popup key", "${unpluggedFile}")
        plug_in("popup key", "${unpluggedFile}")
        assert "pin retries: 0" in tries()
        for action in ("sign", "load", "ssh new", "ssh new --type ed25519-sk", "age new"):
            mark = len(popup_log())
            status, out = sign() if action == "sign" else alice(f"XDG_RUNTIME_DIR=${dir} skagent {action}")
            assert status != 0, (action, out)
            retry(lambda _last_try: "locked" in names(mark), timeout_seconds=10)
            assert set(names(mark)) <= {"finding", "locked"}, (action, names(mark))
        assert "touch requested" not in journal("last-try")
        machine.fail("test -e /home/alice/msg.sig")
        machine.succeed("systemctl stop last-try")
        machine.wait_until_fails("fido2-token -L | grep -F 'popup key' >/dev/null")

    with subtest("a popup that fails to start fails the request, not the agent"):
        machine.succeed("systemctl stop skagent")
        machine.wait_until_fails("test -e ${socket}")
        machine.succeed("${agent "skagent-broken" "/run/current-system/sw/bin/false"}")
        machine.wait_for_file("${socket}")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_sk")
        status, out = sign()
        assert status != 0, out
        assert "starting the popup" in journal("skagent-broken")
        assert "ED25519-SK" in alice_ok("SSH_AUTH_SOCK=${socket} ssh-add -l")

    with subtest("PINs reach neither the journal nor the popup log"):
        for unit in ["skagent", "skagent-broken"]:
            assert "${pin}" not in messages(unit), f"PIN in the {unit} journal"
        assert "${pin}" not in "\n".join(popup_log()), "PIN in a message to the popup"
  '';
}
