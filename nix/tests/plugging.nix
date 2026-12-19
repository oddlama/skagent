# Security keys plugged in and unplugged at every moment of a request, in
# one VM: the key a request waits for, and an unrelated one. Two virtual
# keys that unplug keeping their credentials (--unplugged-file), the agent
# with a short plug-in timeout, and the fake popup giving final screens
# their moment as skagent-pinentry does (`linger`): a state that comes
# meanwhile is held back, which is where a request after a wait that ran
# out once asked for a PIN after the user was told it was too late.
#
# What the agent, the popup and both keys logged is read back as one
# timeline: a failed check prints it.
{
  pkgs,
  package,
  testkey,
}:
let
  common = import ./common.nix { inherit pkgs; };
  pin = "246810";
  dir = "/run/skagent-alice";
  socket = "${dir}/agent.sock";
  deskTouch = "/run/desk-touch";
  otherTouch = "/run/other-touch";
  # While these exist, the keys are unplugged.
  deskUnplugged = "/run/desk-unplugged";
  otherUnplugged = "/run/other-unplugged";
  popupLog = "${dir}/log";
  ssh = "${pkgs.openssh}/bin/ssh";
in
pkgs.testers.runNixOSTest {
  name = "skagent-plugging";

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
    users.users.alice.isNormalUser = true;
  };

  testScript = ''
    import json
    import re
    import shlex
    import time

    # (when, unit, what): the journal's monotonic microseconds.
    Event = tuple[int, str, str]
    # A moment of the test: the journal's clock, and the popup log's length.
    Mark = tuple[int, int]
    desk_serial = "serial=12345678"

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

    def popup_log() -> list[str]:
        return machine.succeed("cat ${popupLog} 2>/dev/null || true").splitlines()

    def mark() -> Mark:
        uptime = float(machine.succeed("cut -d' ' -f1 /proc/uptime"))
        return (int(uptime * 1_000_000), len(popup_log()))

    def events(since: Mark) -> list[Event]:
        """What the agent (its popup's stderr included) and both keys logged since `since`, in order."""
        out = machine.succeed("journalctl -o json --no-pager -u skagent -u desk-key -u other-key")
        found: list[Event] = []
        for line in out.splitlines():
            entry = json.loads(line)
            message = entry.get("MESSAGE")
            at = int(entry["__MONOTONIC_TIMESTAMP"])
            if isinstance(message, str) and at >= since[0]:
                found.append((at, entry.get("_SYSTEMD_UNIT", "").removesuffix(".service"), message))
        # By time, and in the journal's order where that is the same.
        return sorted(found, key=lambda found_event: found_event[0])

    def timeline(since: Mark) -> str:
        """The events since `since`, for a check that failed to print."""
        start = since[0]
        return "\n" + "\n".join(f"{(at - start) / 1e6:8.3f}s {unit:9} {text}" for at, unit, text in events(since))

    def when(since: Mark, text: str, unit: str = "") -> int:
        """When `text` was first logged since `since` (by `unit`), or -1."""
        return next((at for at, by, said in events(since) if text in said and unit in by), -1)

    def count(since: Mark, text: str, unit: str = "") -> int:
        return len([said for _, by, said in events(since) if text in said and unit in by])

    def popup_did(since: Mark, what: str) -> list[str]:
        """The states the popup `what` (shown, received, held back) since `since`, by name or seq."""
        prefix = f"fake-popup: {what} "
        return [said.split(prefix, 1)[1] for _, _, said in events(since) if prefix in said]

    def shown(since: Mark) -> list[str]:
        return [said.split("state=", 1)[1] for said in popup_did(since, "shown")]

    def sent(since: Mark) -> list[dict]:
        """The states the agent sent the popup since `since`, whole."""
        lines = popup_log()[since[1]:]
        messages = [json.loads(line) for line in lines if line.startswith("{")]
        return [message["state"] for message in messages if message["type"] == "show"]

    def wait_shown(since: Mark, name: str, count: int = 1) -> None:
        def check(last_try: bool) -> bool:
            done = shown(since).count(name) >= count
            if last_try and not done:
                print(timeline(since))
            return done

        retry(check, timeout_seconds=30)

    def no_popup() -> None:
        """Waits until the popup of the scenario before is gone: each starts afresh."""
        retry(lambda _last_try: popup_log()[-1:] in ([], ["exit"]), timeout_seconds=20)

    def popup_exited(since: Mark) -> None:
        retry(lambda _last_try: count(since, "fake-popup: exited") > 0, timeout_seconds=20)

    def touch(name: str) -> None:
        machine.succeed(f"touch /run/{name}-touch")

    def touches(since: Mark, name: str) -> int:
        return count(since, "touch requested", f"{name}-key")

    def unplug(name: str) -> None:
        """Unplugs the key `name`, and waits until the agent noticed."""
        since = mark()
        machine.succeed(f"touch /run/{name}-unplugged")
        machine.wait_until_fails(f"fido2-token -L | grep -F '{name} key' >/dev/null", timeout=10)
        retry(lambda _last_try: when(since, "a security key was unplugged") > 0, timeout_seconds=10)

    def plug_in(name: str) -> None:
        """Plugs the key `name` in, and waits until the agent noticed and knows its serial."""
        since = mark()
        machine.succeed(f"rm -f /run/{name}-unplugged")
        machine.wait_until_succeeds(f"fido2-token -L | grep -F '{name} key' >/dev/null", timeout=10)
        retry(lambda _last_try: when(since, "a security key was plugged in") > 0, timeout_seconds=10)

    def start_sign(unit: str, key: str = "id_one") -> None:
        alice_ok(f"echo {unit} > ~/{unit}")
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice --setenv SSH_AUTH_SOCK=${socket}"
            f" ${pkgs.openssh}/bin/ssh-keygen -Y sign -f /home/alice/{key}.pub -n test /home/alice/{unit}"
        )

    def start_login(unit: str) -> None:
        """ssh offering both keys, as it would every key the agent has."""
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice --setenv SSH_AUTH_SOCK=${socket}"
            " ${ssh} -F /dev/null -o IdentitiesOnly=yes -i /home/alice/id_one.pub -i /home/alice/id_two.pub"
            " -o UserKnownHostsFile=/home/alice/known_hosts -o StrictHostKeyChecking=accept-new"
            " -o BatchMode=yes localhost true"
        )

    def finished(unit: str, since: Mark, success: bool = True) -> None:
        machine.wait_until_succeeds(
            f"systemctl show {unit} -p ActiveState --value | grep -E '^(inactive|failed)$' >/dev/null", timeout=60
        )
        status = machine.succeed(f"systemctl show {unit} -p ExecMainStatus --value").strip()
        assert (status == "0") == success, (unit, status, timeline(since))

    def nothing_after(since: Mark, last: str) -> None:
        """The popup got nothing after the state `last`, held back or not, and left by itself."""
        popup_exited(since)
        received = popup_did(since, "received")
        assert received and received[-1].endswith(f"state={last}"), timeline(since)
        assert not count(since, "killing it"), timeline(since)

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("sshd.service")
    for name, serial, key_pin in [("desk", 12345678, "${pin}"), ("other", 87654321, "135790")]:
        machine.succeed(
            f"systemd-run --unit {name}-key --setenv SKAGENT_TESTKEY_PIN={key_pin}"
            f" ${testkey}/bin/skagent-testkey --touch file --touch-file /run/{name}-touch"
            f" --name '{name} key' --serial {serial} --unplugged-file /run/{name}-unplugged"
        )
        machine.wait_until_succeeds(f"fido2-token -L | grep -F '{name} key' >/dev/null")

    with subtest("two SSH keys on the desk key, bound to it by their first signatures"):
        machine.succeed("touch ${otherUnplugged}")
        machine.wait_until_fails("fido2-token -L | grep -F 'other key' >/dev/null")
        for application in ["one", "two"]:
            touch("desk")
            alice_ok(
                "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=${pin}"
                f" ssh-keygen -q -t ed25519-sk -O resident -O verify-required -O application=ssh:{application}"
                f" -N ''' -C {application} -f ~/id_{application}"
            )
        alice_ok("install -d -m 700 ~/.ssh && cat ~/id_one.pub ~/id_two.pub > ~/.ssh/authorized_keys")
        machine.succeed("install -d -m 0700 -o alice -g users ${dir}")
        alice_ok("umask 077 && echo ${pin} > ${dir}/pin && touch ${dir}/linger")
        alice_ok(
            "printf '[security-keys.12345678]\\nname = \"Desk 5C NFC\"\\n"
            "[security-keys.87654321]\\nname = \"Other key\"\\n' > ${dir}/config.toml"
        )
        machine.succeed(
            "systemd-run --unit skagent --uid alice --setenv SKAGENT_TEST_POPUP_DIR=${dir}"
            " ${package}/bin/skagent serve --log skagent=debug --socket ${socket}"
            " --config ${dir}/config.toml --no-pairing --plug-in-timeout 6s"
            " --popup /run/current-system/sw/bin/fake-popup"
        )
        machine.wait_for_file("${socket}")
        retry(lambda _last_try: "machine sleeps (logind)" in journal("skagent"), timeout_seconds=10)
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_one ~/id_two")
        # Each key's first signature, with the desk key alone plugged in,
        # binds it to the desk key's serial.
        for key in ["id_one", "id_two"]:
            since = mark()
            unit = f"bind-{key}"
            start_sign(unit, key)
            wait_shown(since, "touch")
            touch("desk")
            finished(unit, since)
        assert alice_ok("cat ~/.local/state/skagent/bindings.toml").count("serial = 12345678") == 2
        since = mark()
        start_login("first-login")
        wait_shown(since, "touch")
        touch("desk")
        finished("first-login", since)
        # The other key stays unplugged but where a scenario plugs it in.

    with subtest("the security key plugged in while the request waits for it: it goes on"):
        unplug("desk")
        no_popup()
        since = mark()
        start_sign("waited")
        wait_shown(since, "no-key")
        plug_in("desk")
        # Its PIN went with the unplug.
        wait_shown(since, "touch")
        touch("desk")
        finished("waited", since)
        assert shown(since) == ["finding", "no-key", "pin", "touch", "signed"], timeline(since)
        assert 0 < when(since, "state=no-key") < when(since, "a security key was plugged in") < when(since, "state=pin"), timeline(since)
        assert desk_serial in [said for _, _, said in events(since) if "a security key was plugged in" in said][0], timeline(since)

    with subtest("an unrelated security key coming and going while the request waits changes what the popup says, not the countdown"):
        unplug("desk")
        no_popup()
        since = mark()
        start_sign("elsewhere")
        wait_shown(since, "no-key")
        plug_in("other")
        wait_shown(since, "wrong-key")
        unplug("other")
        wait_shown(since, "no-key", 2)
        plug_in("desk")
        wait_shown(since, "touch")
        touch("desk")
        finished("elsewhere", since)
        assert shown(since) == ["finding", "no-key", "wrong-key", "no-key", "pin", "touch", "signed"], timeline(since)
        waits = [state["wait"] for state in sent(since) if state["name"] in ("no-key", "wrong-key")]
        assert len({wait["total_ms"] for wait in waits}) == 1, waits
        lefts = [wait["left_ms"] for wait in waits]
        assert lefts == sorted(lefts, reverse=True) and lefts[0] > lefts[-1], waits
        assert touches(since, "other") == 0, timeline(since)

    with subtest("the wait runs out, and a plug-in while the popup says so asks nothing"):
        unplug("desk")
        no_popup()
        since = mark()
        start_sign("too-late")
        wait_shown(since, "no-key")
        wait_shown(since, "failed")
        plug_in("desk")
        finished("too-late", since, success=False)
        nothing_after(since, "failed")
        assert sent(since)[-1]["reason"] == "not-plugged-in", sent(since)
        assert touches(since, "desk") == 0, timeline(since)
        assert count(since, "the wait for the security key ran out") == 1, timeline(since)

    with subtest("ssh with two keys of a missing security key waits once, and nothing follows the failure"):
        unplug("desk")
        no_popup()
        since = mark()
        started = time.monotonic()
        start_login("missing")
        wait_shown(since, "failed")
        # While the popup says it wasn't plugged in: ssh's second key
        # waits for nothing.
        plug_in("desk")
        finished("missing", since, success=False)
        took = time.monotonic() - started
        nothing_after(since, "failed")
        assert count(since, "waiting for the security key to be plugged in") == 1, timeline(since)
        assert count(since, "ran out a moment ago and it still isn't plugged in: not waiting again serial=12345678") == 1, timeline(since)
        assert not popup_did(since, "held back"), timeline(since)
        assert touches(since, "desk") == 0, timeline(since)
        # One wait (6 s), not one for each key.
        assert took < 11, (took, timeline(since))

    with subtest("two requests at once for a missing security key: the one in line neither waits again nor says it again"):
        unplug("desk")
        no_popup()
        since = mark()
        start_sign("first-in-line")
        wait_shown(since, "no-key")
        start_sign("second-in-line")
        finished("first-in-line", since, success=False)
        finished("second-in-line", since, success=False)
        popup_exited(since)
        # The second took the popup after the first, showed it was looking
        # behind the failure, and ended without a word of its own: what it
        # showed was dropped, not asked.
        assert shown(since) == ["finding", "no-key", "failed"], timeline(since)
        assert count(since, "waiting for the security key to be plugged in") == 1, timeline(since)
        assert count(since, "not waiting again serial=12345678") == 1, timeline(since)
        assert [state["name"] for state in sent(since)] == ["finding", "no-key", "failed", "finding"], timeline(since)
        assert count(since, "its request ended") == 1, timeline(since)
        plug_in("desk")

    with subtest("unplugged while its PIN is asked for: the prompt ends at once, and no PIN goes anywhere"):
        alice_ok("skagent forget --socket ${socket}")
        alice_ok("touch ${dir}/hold-pin")
        no_popup()
        since = mark()
        start_sign("gone-at-pin")
        wait_shown(since, "pin")
        unplug("desk")
        # Before anyone typed the PIN.
        wait_shown(since, "failed")
        assert sent(since)[-1]["reason"] == "unplugged", sent(since)
        alice_ok("rm ${dir}/hold-pin")
        finished("gone-at-pin", since, success=False)
        nothing_after(since, "failed")
        assert count(since, "unplugged while its PIN was asked for device=") == 1, timeline(since)
        plug_in("desk")
        device = machine.succeed("fido2-token -L | grep -F 'desk key' | cut -d: -f1").strip()
        assert "pin retries: 8" in machine.succeed(f"fido2-token -I {device}"), timeline(since)

    with subtest("an unrelated security key plugged in and out during the PIN and the touch changes nothing"):
        alice_ok("touch ${dir}/hold-pin")
        no_popup()
        since = mark()
        start_sign("unrelated")
        wait_shown(since, "pin")
        plug_in("other")
        alice_ok("rm ${dir}/hold-pin")
        wait_shown(since, "touch")
        unplug("other")
        touch("desk")
        finished("unrelated", since)
        assert shown(since) == ["finding", "pin", "touch", "signed"], timeline(since)
        assert touches(since, "other") == 0 and touches(since, "desk") == 1, timeline(since)

    with subtest("unplugged while it waits for the touch: the popup says so at once"):
        no_popup()
        since = mark()
        start_sign("gone-at-touch")
        wait_shown(since, "touch")
        retry(lambda _last_try: touches(since, "desk") > 0, timeout_seconds=15)
        unplug("desk")
        finished("gone-at-touch", since, success=False)
        nothing_after(since, "failed")
        assert sent(since)[-1]["reason"] == "unplugged", sent(since)
        assert count(since, "unplugged before answering", "desk-key") == 1, timeline(since)
        plug_in("desk")

    with subtest("unplugged and plugged in again while the result has its moment: nothing follows"):
        no_popup()
        since = mark()
        start_sign("after")
        wait_shown(since, "touch")
        touch("desk")
        wait_shown(since, "signed")
        unplug("desk")
        plug_in("desk")
        finished("after", since)
        nothing_after(since, "signed")

    with subtest("PINs never reach the journal"):
        for unit in ["skagent", "desk-key", "other-key"]:
            assert "${pin}" not in messages(unit), unit
  '';
}
