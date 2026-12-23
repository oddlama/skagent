# Identity lines that name several age identities, any of which will do
# (`skagent age identity --any`, or with several recipients): with an
# identity on each of two security keys, age and rage decrypt with whichever
# is plugged in, in the line's order, and ask in the popup for either when
# neither is. In full, the line also encrypts to both; by hashes, it doesn't.
#
# Identity lines of several keys (version 2) with two virtual keys of their
# own serials that unplug keeping their credentials. The key at hand decrypts
# and the other isn't waited for (age and rage); both plugged in, the line's
# order decides; a file for the second key takes a touch of each in one popup
# ("once more" the second time); neither plugged in and none coming in time,
# the popup's `failed` says `not-plugged-in` without a key and age that nobody
# answered; neither plugged in, the popup's `any-key` names both YubiKeys and
# the decryption it is for, and the decryption goes on in it once one is
# plugged in; `age -e -i` with a full line encrypts to both, with a short one
# it is refused; agenix-rekey's `ageWrapper` calls with the line as the one
# master identity next to an offline key (three stanzas), and a batch of three
# files through it for one touch of the backup key. Rehearse restoring each
# identity on its own in an empty agent with only its authenticator present.
# For a single named identity, prefer a present unresolved credential over an absent one.
{
  pkgs,
  package,
  testkey,
}:
let
  common = import ./common.nix { inherit pkgs; };
  pin = "246810";
  dir = "/run/skagent-alice";
  controlSocket = "${dir}/skagent/default/control.sock";
  popupLog = "${dir}/log";
  # What alice's commands need to find the agent's socket for age requests.
  environment = "XDG_RUNTIME_DIR=${dir}";
in
pkgs.testers.runNixOSTest {
  name = "skagent-age-any-of";

  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      package
      testkey
      common.fakePopup
      pkgs.age
      pkgs.libfido2
      pkgs.rage
    ];
    security.polkit.enable = true;
    # A logind session for alice: PINs are only cached while lock and sleep
    # can be watched.
    services.getty.autologinUser = "alice";
    security.pam.services.login.rules.session.systemd.args = [ "type=wayland" ];
    users.users.alice.isNormalUser = true;
  };

  testScript = ''
    import json
    import shlex

    def alice(command: str) -> tuple[int, str]:
        return machine.execute(f"su - alice -c {shlex.quote('export ${environment}; ' + command)} 2>&1")

    def alice_ok(command: str) -> str:
        status, out = alice(command)
        assert status == 0, f"{command!r} exited {status}: {out}"
        return out

    def journal(unit: str) -> str:
        return machine.succeed(f"journalctl -u {unit} --no-pager -o cat")

    def touches(key: str) -> int:
        return journal(f"key-{key}").count("touch requested")

    def touch(key: str) -> None:
        machine.succeed(f"touch /run/{key}-touch")

    def unplug(key: str) -> None:
        machine.succeed(f"touch /run/{key}-unplugged")
        machine.wait_until_fails(f"fido2-token -L | grep -F '{key} key' >/dev/null", timeout=10)

    def plug_in(key: str) -> None:
        machine.succeed(f"rm -f /run/{key}-unplugged")
        machine.wait_until_succeeds(f"fido2-token -L | grep -F '{key} key' >/dev/null", timeout=10)

    def background(command: str) -> None:
        """Runs `command` as alice without waiting: its output goes to ~/out, its exit status to ~/status."""
        alice_ok("rm -f ~/out ~/status")
        script = f"${environment} sh -c {shlex.quote(command)} > ~/out 2>&1; echo $? > ~/status"
        machine.succeed(f"su - alice -c {shlex.quote(script)} >/dev/null 2>&1 &")

    def done() -> bool:
        return machine.execute("test -e /home/alice/status")[0] == 0

    def finished() -> tuple[int, str]:
        machine.wait_for_file("/home/alice/status")
        status = int(machine.succeed("cat /home/alice/status").strip())
        return status, machine.succeed("cat /home/alice/out")

    def touched_as_asked(command: str) -> tuple[int, str, list[str]]:
        """Runs `command`, touching whichever key asks: its exit status, its output, and the keys touched, in order."""
        before = {key: touches(key) for key in ["work", "backup"]}
        given: list[str] = []
        background(command)
        while not done():
            for key in ["work", "backup"]:
                if touches(key) - before[key] > given.count(key):
                    touch(key)
                    machine.wait_until_fails(f"test -e /run/{key}-touch", timeout=30)
                    given.append(key)
        status, out = finished()
        return status, out, given

    def popup_log() -> list[str]:
        # Whole lines: the fake popup may be writing the last one.
        return machine.succeed("cat ${popupLog} 2>/dev/null || true").split("\n")[:-1]

    def shown(since: int) -> list[dict]:
        shows = [json.loads(line) for line in popup_log()[since:] if line.startswith("{")]
        return [message["state"] for message in shows if message["type"] == "show"]

    def names(since: int) -> list[str]:
        return [state["name"] for state in shown(since)]

    def closed() -> None:
        retry(lambda _last_try: popup_log()[-1:] == ["exit"], timeout_seconds=10)

    machine.wait_for_unit("multi-user.target")
    machine.wait_until_succeeds("loginctl show-user alice -p Sessions --value | grep . >/dev/null")
    machine.succeed("install -d -m 0700 -o alice -g users ${dir}")
    machine.succeed("install -m 0600 -o alice -g users /dev/null ${dir}/pin")
    machine.succeed("echo ${pin} > ${dir}/pin")
    for key, serial in [("work", 11111111), ("backup", 22222222)]:
        machine.succeed(
            f"systemd-run --unit key-{key} --setenv SKAGENT_TESTKEY_PIN=${pin}"
            f" ${testkey}/bin/skagent-testkey --touch file --touch-file /run/{key}-touch"
            f" --touch-timeout 5 --name '{key} key' --serial {serial} --unplugged-file /run/{key}-unplugged"
        )
        machine.wait_until_succeeds(f"fido2-token -L | grep -F '{key} key' >/dev/null")
    machine.succeed(
        "systemd-run --unit skagent --uid alice --setenv SKAGENT_TEST_POPUP_DIR=${dir}"
        " --setenv XDG_RUNTIME_DIR=${dir} ${package}/bin/skagent serve --no-pairing --log skagent=debug"
        " --plug-in-timeout 20s --popup /run/current-system/sw/bin/fake-popup"
    )
    machine.wait_for_file("${controlSocket}")
    retry(lambda _last_try: "machine sleeps (logind)" in journal("skagent"), timeout_seconds=10)

    with subtest("an identity on each security key, and identity lines naming both"):
        recipients = {}
        for key, other in [("work", "backup"), ("backup", "work")]:
            unplug(other)
            status, out, given = touched_as_asked("skagent age new")
            assert status == 0 and given == [key, key], (out, given)
            recipients[key] = out.splitlines()[0]
            plug_in(other)
        closed()
        work, backup = recipients["work"], recipients["backup"]
        # Every identity the agent knows, in full, in the order it knows them.
        alice_ok("skagent age identity --any > ~/any.txt")
        assert alice("skagent age identity --short")[0] != 0
        alice_ok("skagent age identity --any --short > ~/both-short.txt")
        lines = alice_ok("cat ~/any.txt").splitlines()
        assert [line for line in lines if line.startswith("# Recipient: ")] == [f"# Recipient: {work}", f"# Recipient: {backup}"], lines
        assert 3800 < len(lines[-1]) < 4000, len(lines[-1])
        # The backup first, by hashes: one short line.
        alice_ok(f"skagent age identity --short {backup} {work} > ~/backup-first.txt")
        short = alice_ok("cat ~/backup-first.txt").splitlines()[-1]
        assert short.startswith("AGE-PLUGIN-SKAGENT-1") and len(short) < 100, short
        alice_ok(f"echo for-both | age -r {work} -r {backup} -o ~/both.age")
        alice_ok(f"echo for-work | age -r {work} -o ~/work.age")

    with subtest("the key at hand decrypts, and the other one isn't waited for"):
        unplug("work")
        for client in ["age", "rage"]:
            mark = len(popup_log())
            status, out, given = touched_as_asked(f"{client} -d -i ~/any.txt ~/both.age")
            assert status == 0 and "for-both" in out and given == ["backup"], (client, out, given)
            closed()
            assert "any-key" not in names(mark), (client, names(mark))
        plug_in("work")

    with subtest("with both plugged in, the line's order decides"):
        status, out, given = touched_as_asked("age -d -i ~/backup-first.txt ~/both.age")
        assert status == 0 and "for-both" in out and given == ["backup"], (out, given)
        status, out, given = touched_as_asked("age -d -i ~/any.txt ~/both.age")
        assert status == 0 and "for-both" in out and given == ["work"], (out, given)
        closed()

    with subtest("a file for the second key: the first opens nothing, the second does, in one popup"):
        mark = len(popup_log())
        status, out, given = touched_as_asked("age -d -i ~/backup-first.txt ~/work.age")
        assert status == 0 and "for-work" in out and given == ["backup", "work"], (out, given)
        closed()
        assert popup_log()[mark:].count("start") == 1, popup_log()[mark:]
        assert names(mark)[-1] == "signed" and "failed" not in names(mark), names(mark)
        touch_states = [state for state in shown(mark) if state["name"] == "touch"]
        assert [state["again"] for state in touch_states] == [False, True], touch_states

    with subtest("with neither plugged in and none coming in time, the popup says so, and age does"):
        unplug("work")
        unplug("backup")
        mark = len(popup_log())
        status, out = alice("age -d -i ~/any.txt ~/both.age")
        assert status != 0 and "nobody answered in time" in out, out
        closed()
        assert names(mark) == ["any-key", "failed"], names(mark)
        failed = shown(mark)[-1]
        assert failed["reason"] == "not-plugged-in" and failed["request"]["kind"] == "decrypt", failed
        # Either would have done: neither is shown as the one missing.
        assert failed["key"] is None, failed
        assert "none of the 2 security keys asked for was plugged in within 20 s" in journal("skagent")

    with subtest("with neither plugged in, the popup asks for either, and the decryption goes on in it"):
        mark = len(popup_log())
        before = touches("backup")
        background("age -d -i ~/any.txt ~/both.age")
        retry(lambda _last_try: "any-key" in names(mark), timeout_seconds=10)
        asked = shown(mark)[names(mark).index("any-key")]
        assert [key["name"] for key in asked["security_keys"]] == ["YubiKey 11 111 111", "YubiKey 22 222 222"], asked
        # Which file, from age's command line, and where age runs; and the
        # command line, the shell that ran it passed over.
        by = {
            "kind": "program",
            "name": "age",
            "file": "~/both.age",
            "directory": "~",
            "command": {"words": ["age", "-d", "-i", "~/any.txt", "~/both.age"]},
        }
        assert asked["request"] == {"kind": "decrypt", "by": by}, asked
        plug_in("backup")
        retry(lambda _last_try: touches("backup") > before, timeout_seconds=20)
        touch("backup")
        status, out = finished()
        assert status == 0 and "for-both" in out, out
        closed()
        assert popup_log()[mark:].count("start") == 1, popup_log()[mark:]
        assert names(mark)[0] == "any-key" and names(mark)[-1] == "signed", names(mark)
        plug_in("work")

    with subtest("in full, the line encrypts to both keys; by hashes, not at all"):
        alice_ok("echo to-both | age -e -i ~/any.txt -o ~/to-both.age")
        for key, other in [("work", "backup"), ("backup", "work")]:
            unplug(other)
            alice_ok(f"skagent age identity {recipients[key]} > ~/{key}.txt")
            status, out, given = touched_as_asked(f"age -d -i ~/{key}.txt ~/to-both.age")
            assert status == 0 and "to-both" in out and given == [key], (key, out, given)
            plug_in(other)
        status, out = alice("echo nothing | age -e -i ~/backup-first.txt -o ~/nothing.age")
        assert status != 0 and "encrypt to their recipients with -r" in out, out
        closed()

    with subtest("agenix-rekey's calls, with one master identity file naming both keys"):
        # What agenix-rekey's ageWrapper runs (nix/lib.nix) for a master
        # identity file that is neither age-plugin-yubikey's nor
        # age-plugin-fido2-hmac's: `-e -i` with it and every
        # extraEncryptionPubkeys to encrypt, `-d -i` to decrypt.
        alice_ok("age-keygen -pq -o ~/offline.key 2>/dev/null")
        offline = alice_ok("age-keygen -y ~/offline.key").strip()
        wrapper = (
            "#!/bin/sh\n"
            f'if [ "$1" = encrypt ]; then shift; exec rage -e -i ~/any.txt -r {offline} "$@"; fi\n'
            'shift; exec rage -d -i ~/any.txt "$@"\n'
        )
        alice_ok(f"printf %s {shlex.quote(wrapper)} > ~/ageWrapper && chmod +x ~/ageWrapper")
        for n in range(3):
            alice_ok(f"echo secret-{n} | ~/ageWrapper encrypt -o ~/secret-{n}.age")
            # The two security keys and the offline key.
            stanzas = int(alice_ok(f"grep -a -c '^-> mlkem768x25519 ' ~/secret-{n}.age").strip())
            assert stanzas == 3, stanzas
        assert "secret-0" in alice_ok("age -d -i ~/offline.key ~/secret-0.age")
        # `skagent batch -- agenix rekey` with the backup key alone: one touch.
        unplug("work")
        status, out, given = touched_as_asked(
            "skagent batch -- sh -c 'for n in 0 1 2; do ~/ageWrapper decrypt ~/secret-$n.age || exit 1; done'"
        )
        assert status == 0 and given == ["backup"], (out, given)
        assert all(f"secret-{n}" in out for n in range(3)), out
        plug_in("work")

    with subtest("a fresh installation decrypts the saved file with either independent backup"):
        closed()
        machine.succeed("systemctl stop skagent")
        assert work != backup
        for key, other in [("backup", "work"), ("work", "backup")]:
            unplug(other)
            unit = f"restore-{key}"
            machine.fail(f"test -e /home/alice/.local/state/skagent/{unit}")
            machine.succeed(
                f"systemd-run --unit {unit} --uid alice --setenv SKAGENT_TEST_POPUP_DIR=${dir}"
                f" --setenv XDG_RUNTIME_DIR=${dir} ${package}/bin/skagent --instance {unit} serve"
                " --no-pairing --popup /run/current-system/sw/bin/fake-popup"
            )
            machine.wait_for_file(f"${dir}/skagent/{unit}/control.sock")
            prefix = f"SKAGENT_INSTANCE={unit}"
            assert "No age identities known" in alice_ok(f"{prefix} skagent age list")
            if key == "backup":
                unplug(key)
                plug_in(other)
                assert json.loads(alice_ok(f"{prefix} skagent load --json"))["age_identities"] == 1
                unplug(other)
                plug_in(key)
            before = touches(key)
            assert json.loads(alice_ok(f"{prefix} skagent load --json"))["age_identities"] == 1
            assert not alice_ok(f"{prefix} skagent age list 2>/dev/null").strip()
            assert touches(key) == before
            status, out, given = touched_as_asked(f"{prefix} age -d -i ~/{key}.txt -o ~/{unit}.out ~/both.age")
            assert status == 0 and given == [key], (key, out, given)
            assert alice_ok(f"cat ~/{unit}.out") == "for-both\n"
            assert alice_ok(f"{prefix} skagent age list 2>/dev/null").strip() == recipients[key]
            closed()
            machine.succeed(f"systemctl stop {unit}")
            plug_in(other)

    with subtest("no PIN reaches the journal"):
        for unit in ("skagent", "restore-backup", "restore-work"):
            assert "${pin}" not in journal(unit)
  '';
}
