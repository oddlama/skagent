# Post-quantum SSH keys derived from a (virtual) security key, end to end
# against stock OpenSSH 10.6, whose sshd has only an ssh-mldsa44-ed25519
# host key: every session ssh binds the agent to is bound to a post-quantum
# host key. `skagent ssh new --type mldsa44-ed25519` makes a key; ssh-add
# lists it, ssh logs in with it, directly and through a forwarded agent, and
# ssh-keygen verifies what it signed; a key whose destination is this host
# signs its logins, which takes the bind to have verified; a key of the
# policy unlocked holds its seed; a removed key comes back from its line,
# and a machine that never knew it derives the same key from its
# descriptor alone.
#
# Derived `ssh-mldsa44-ed25519` keys against stock OpenSSH 10.6, whose sshd
# has only a post-quantum host key, so every session is bound to one: `skagent
# ssh new --type mldsa44-ed25519` (the PIN and two touches, the descriptor
# naming the type), `ssh-add -l` and `-L`, a login and sshd's log of the key,
# `ssh-keygen -Y verify` of two signatures of the same data that differ, none
# without a touch, a forwarded login named by the host keys the binds
# verified, no bind refused, a key whose configured destination is this host
# signing its logins, an unlocked key signing without a touch, a removed key
# recovered from its line (longer than recoveries took before), and on a fresh
# machine the same key derived from the descriptor alone, while the descriptor
# without its type gives another key; an `ssh.toml` of 181 post-quantum keys
# read whole, and `ssh-add -l` listing as many as fit into 256 KiB, not
# refusing them all. Git selection skips an unloaded fingerprint and an
# unloaded key file, then returns the large derived key in full. Also
# checks device capabilities without interaction and exports removed keys.
# `next` runs the same client keys against an upstream 87-only host, then
# exercises a detached unlock with a full composite line, migrates a login
# to a derived 87 key, verifies a real Git commit and
# enrolls an independent spare before retiring the old authorization. From
# empty state the wrong device can't restore the first key. Restore the
# spare by configuration and load, the first by its exported line. Check
# each by a new login to the constrained destination, not just a listing.
{
  pkgs,
  package,
  testkey,
  next ? false,
}:
let
  ssh = if next then import ./openssh-pq.nix pkgs else pkgs.openssh;
  hostType = if next then "mldsa87-p384" else "mldsa44-ed25519";
  common = import ./common.nix { inherit pkgs; };
  pin = "246810";
  sparePin = "864209";
  socketDir = "/run/skagent-alice";
  socket = "${socketDir}/skagent/default/ssh.sock";
  controlSocket = "${socketDir}/skagent/default/control.sock";
  touchFile = "/run/testkey-touch";
  answerFile = "${socketDir}/pin";
  promptLog = "${socketDir}/prompts";
  # What alice's commands need to find the agent.
  environment = "XDG_RUNTIME_DIR=${socketDir} SSH_AUTH_SOCK=${socket}";
in
pkgs.testers.runNixOSTest {
  name = if next then "skagent-ssh-mldsa87" else "skagent-ssh-post-quantum";

  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      package
      testkey
      common.testAskpass
      pkgs.libfido2
      ssh
    ]
    ++ pkgs.lib.optional next pkgs.gitMinimal;
    programs.ssh.package = ssh;
    services.openssh = {
      enable = true;
      package = ssh;
      # Only OpenSSH 10's post-quantum host key.
      hostKeys = [
        {
          type = hostType;
          path = "/etc/ssh/ssh_host_${hostType}_key";
        }
      ];
    };
    security.polkit.enable = true;
    # A logind session for alice: PINs are only cached while lock and sleep
    # can be watched.
    services.getty.autologinUser = "alice";
    security.pam.services.login.rules.session.systemd.args = [ "type=wayland" ];
    users.users.alice.isNormalUser = true;
  };

  testScript = ''
    import base64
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

    def touched() -> None:
        """Touches the key once it asks, and waits until it took the touch."""
        touch()
        machine.wait_until_fails("test -e ${touchFile}", timeout=30)

    def background(command: str) -> None:
        """Runs `command` as alice without waiting: its output goes to ~/job.out, its exit status to ~/job.status."""
        alice_ok("rm -f ~/job.out ~/job.status")
        script = f"export ${environment}; {command} > ~/job.out 2>&1; echo $? > ~/job.status"
        machine.succeed(f"su - alice -c {shlex.quote(script)} >/dev/null 2>&1 &")

    def finished() -> tuple[int, str]:
        machine.wait_for_file("/home/alice/job.status")
        status = int(machine.succeed("cat /home/alice/job.status").strip())
        return status, machine.succeed("cat /home/alice/job.out")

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

    def logged_in(key: str) -> None:
        """A login with the derived key in `key`, one touch offered."""
        touch()
        status, out = alice(login_command(key))
        assert status == 0 and "logged-in" in out, out

    def quietly(key: str) -> None:
        """A login with `key` that asks nothing: no PIN, no touch."""
        before = counts()
        status, out = alice(login_command(key))
        assert status == 0 and "logged-in" in out, out
        assert counts() == before, (before, counts())

    def fingerprint(key: str) -> str:
        return alice_ok(f"ssh-keygen -lf ~/{key}").split()[1]

    def listed() -> str:
        """What ssh-add -L lists; it exits 1 when that is nothing."""
        return alice("ssh-add -L")[1]

    def start_agent(unit: str, *args: str) -> None:
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice"
            " --setenv SKAGENT_TEST_ANSWER_FILE=${answerFile}"
            " --setenv SKAGENT_TEST_ASKPASS_LOG=${promptLog}"
            f" --setenv XDG_RUNTIME_DIR=${socketDir} ${package}/bin/skagent serve --no-pairing --no-touch-notification"
            f" --askpass /run/current-system/sw/bin/test-askpass {' '.join(args)}"
        )
        machine.wait_for_file("${socket}")
        machine.wait_for_file("${controlSocket}")
        retry(lambda _last_try: "machine sleeps (logind)" in journal(unit), timeout_seconds=10)

    def stop_agent(unit: str) -> None:
        machine.succeed(f"systemctl stop {unit}")
        machine.wait_until_fails("test -e ${socket}")
        machine.wait_until_fails("test -e ${controlSocket}")

    def unbound(unit: str) -> None:
        """No session-bind was refused: each verified, the post-quantum host key's included."""
        assert "refused to bind a connection to its SSH session" not in journal(unit), journal(unit)

    descriptor = r"skagent:v1:portable:touch:mldsa44-ed25519:[0-9a-f]{32}"
    state = "/home/alice/.local/state/skagent/default/ssh.toml"
    pq_login = "-o IdentitiesOnly=yes -i ~/pq.pub -o BatchMode=yes localhost"
    units = ["skagent"]

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("sshd.service")
    machine.wait_until_succeeds("loginctl show-user alice -p Sessions --value | grep . >/dev/null")
    machine.succeed(
        "systemd-run --unit testkey --setenv SKAGENT_TESTKEY_PIN=${pin}"
        " ${testkey}/bin/skagent-testkey --touch file --touch-file ${touchFile}"
        " --touch-timeout 3 --name 'test key one' --serial 11111111 --unplugged-file /run/primary-away"
    )
    machine.wait_until_succeeds("fido2-token -L | grep -F 'test key one' >/dev/null")
    machine.succeed("install -d -m 0700 -o alice -g users ${socketDir}")
    machine.succeed("install -m 0600 -o alice -g users /dev/null ${answerFile}")
    machine.succeed("echo ${pin} > ${answerFile}")
    start_agent("skagent")

    with subtest("public device capabilities never prompt or create credentials"):
        before = counts()
        report = json.loads(alice_ok("skagent devices --json"))
        assert len(report) == 1, report
        assert set(report[0]) == {"product", "path", "observation"}, report
        assert report[0]["observation"]["state"] == "reported", report
        info = report[0]["observation"]["info"]
        assert set(info) == {"versions", "algorithms", "pin_protocols", "firmware", "extensions",
                             "credential_management", "resident_keys", "pin_set"}, info
        assert "hmac-secret" in info["extensions"] and info["pin_set"], info
        assert "COSE algorithms" in alice_ok("skagent devices")
        assert counts() == before

    with subtest("a new post-quantum key takes the PIN and two touches, and its descriptor names its type"):
        before = counts()
        status, out = touching("skagent ssh new --type mldsa44-ed25519 --create-credential --comment 'post-quantum'", 2)
        assert status == 0, out
        line = out.splitlines()[0]
        assert re.fullmatch(rf"ssh-mldsa44-ed25519 AAAA\S+ {descriptor} post-quantum", line), line
        assert counts() == (before[0] + 1, before[1] + 2), (before, counts())
        alice_ok(f"echo {shlex.quote(line)} > ~/pq.pub")
        # ssh-add lists it as ssh-keygen reads its line.
        assert line in listed()
        keys = alice_ok("ssh-add -l")
        assert f"{fingerprint('pq.pub')} skagent:v1:" in keys and "(MLDSA44-ED25519)" in keys, keys
        assert "ssh-mldsa44-ed25519 AAAA" in machine.succeed(f"cat {state}")
        # Longer than the 1024 bytes a recovery took before.
        assert len(line) > 1024, len(line)
        status, out = alice("skagent ssh new --type mldsa65-ed448")
        assert status != 0 and "mldsa44-ed25519" in out, out

    with subtest("Git selects a derived key by file or fingerprint, skipping absent preferences"):
        alice_ok('ssh-keygen -q -t ed25519 -N "" -f ~/unloaded')
        missing = fingerprint("unloaded.pub")
        expected = "key::" + " ".join(line.split()[:2])
        before = counts()
        for name in ["sk-work.pub", "ssh-work.pub", "ecdsa-work.pub"]:
            alice_ok(f"cp ~/pq.pub ~/{name}")
            selected = alice_ok(f"skagent git-signing-key {missing} {name}")
            assert selected.strip() == expected, selected
        selected = alice_ok(f"skagent git-signing-key unloaded.pub {fingerprint('pq.pub')}")
        assert selected.strip() == expected and counts() == before, selected

    with subtest("a login takes a touch and the cached PIN, in a session bound to the post-quantum host key"):
        alice_ok("install -d -m 700 ~/.ssh && cp ~/pq.pub ~/.ssh/authorized_keys")
        before = counts()
        logged_in("pq.pub")
        assert counts() == (before[0], before[1] + 1), (before, counts())
        known = alice_ok("cat ~/.ssh/known_hosts")
        assert "ssh-${hostType}" in known and "ssh-ed25519" not in known, known
        assert "signed with a derived key" in journal("skagent")
        accepted = machine.succeed("journalctl --no-pager -o cat | grep 'Accepted publickey for alice'")
        assert f"MLDSA44-ED25519 {fingerprint('pq.pub')}" in accepted, accepted
        unbound("skagent")

    with subtest("what it signs verifies with stock ssh-keygen, signed anew each time"):
        alice_ok("echo \"alice $(cat ~/pq.pub)\" > ~/allowed && echo hello > ~/msg")
        before = counts()
        for signature in ["one.sig", "two.sig"]:
            touch()
            alice_ok(f"ssh-keygen -Y sign -f ~/pq.pub -n test < ~/msg > ~/{signature}")
            verified = alice_ok(f"ssh-keygen -Y verify -f ~/allowed -I alice -n test -s ~/{signature} < ~/msg")
            assert "Good" in verified and "MLDSA44-ED25519" in verified, verified
        assert counts() == (before[0], before[1] + 2), (before, counts())
        # Hedged, like OpenSSH's: the same data, two signatures.
        assert alice_ok("cat ~/one.sig") != alice_ok("cat ~/two.sig")
        # Other data: no.
        alice_ok("echo other > ~/other")
        status, out = alice("ssh-keygen -Y verify -f ~/allowed -I alice -n test -s ~/one.sig < ~/other")
        assert status != 0, out

    with subtest("without a touch there is no signature"):
        touched_before = touches()
        status, out = alice(login_command("pq.pub"))
        assert status != 0 and "logged-in" not in out, out
        assert touches() == touched_before + 1

    with subtest("through a forwarded agent: a touch, for a login the bound host keys name"):
        from_there = shlex.quote(f"ssh {pq_login} echo inner")
        before = counts()
        status, out = touching(f"ssh -A {pq_login} {from_there}", 2)
        assert status == 0 and "inner" in out, out
        assert counts() == (before[0], before[1] + 2), (before, counts())
        # Named by known_hosts for the post-quantum host key each bind verified.
        signed = journal("skagent")
        assert "to localhost (through your agent forwarded to localhost)" in signed, signed
        unbound("skagent")

    with subtest("a key whose destination is this host signs its logins there: its bind verified"):
        configuration = f'[keys."{fingerprint("pq.pub")}"]\nderived = "{line}"\ndestinations = ["localhost"]\n'
        alice_ok(f"printf %s {shlex.quote(configuration)} > ${socketDir}/destinations.toml")
        stop_agent("skagent")
        start_agent("skagent-destinations", "--config ${socketDir}/destinations.toml")
        units.append("skagent-destinations")
        assert "hold no host key skagent knows for this destination" not in journal("skagent-destinations")
        before = counts()
        logged_in("pq.pub")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        unbound("skagent-destinations")
        # Signed data isn't a login: refused before the key is asked.
        before = counts()
        status, out = alice("ssh-keygen -Y sign -f ~/pq.pub -n test < ~/msg")
        assert status != 0, out
        assert counts() == before, (before, counts())

    with subtest("a post-quantum key of the policy unlocked holds its seed, and signs logins without a touch"):
        status, out = touching("skagent ssh new --type ${hostType} --policy unlocked --comment held", 1)
        assert status == 0, out
        held = out.splitlines()[0]
        assert re.fullmatch(r"ssh-${hostType} AAAA\S+ skagent:v1:portable:unlocked:${hostType}:[0-9a-f]{32} held", held), held
        alice_ok(f"echo {shlex.quote(held)} > ~/held.pub && cat ~/held.pub >> ~/.ssh/authorized_keys")
        alice_ok("skagent forget")
        before = counts()
        logged_in("held.pub")
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert "unlocked the key" in journal("skagent-destinations")
        quietly("held.pub")
        quietly("held.pub")

    if "${hostType}" == "mldsa87-p384":
        with subtest("a full 87 line selects a detached unlock that lasts unplugged but not past forget"):
            status, out = touching("skagent ssh new --type mldsa87-p384 --policy unlocked-detached --comment " + "d" * 256, 1)
            assert status == 0, out
            detached = out.splitlines()[0]
            assert len(detached) > 3900 and ":unlocked-detached:mldsa87-p384:" in detached
            alice_ok(f"echo {shlex.quote(detached)} > ~/detached.pub && cat ~/detached.pub >> ~/.ssh/authorized_keys")
            status, out = touching(f"skagent ssh unlock {shlex.quote(detached)}", 1)
            assert status == 0, out
            machine.succeed("touch /run/primary-away")
            machine.wait_until_fails("fido2-token -L | grep -F 'test key one' >/dev/null")
            quietly("detached.pub")
            alice_ok("skagent forget")
            machine.succeed("rm /run/primary-away")
            machine.wait_until_succeeds("fido2-token -L | grep -F 'test key one' >/dev/null")
            before = counts()
            logged_in("detached.pub")
            assert counts() == (before[0] + 1, before[1] + 1)

    with subtest("a removed key comes back from its line, which ssh.toml checks"):
        alice_ok("ssh-add -d ~/pq.pub")
        assert line not in listed()
        before = counts()
        alice_ok("skagent ssh export ~/saved.json")
        assert alice("skagent ssh export ~/saved.json")[0] != 0
        assert alice_ok("stat -c %a ~/saved.json").strip() == "600"
        saved = json.loads(alice_ok("cat ~/saved.json"))
        assert saved["version"] == 1
        assert [k["line"] for k in saved["keys"] if k["removed"]] == [line], saved
        recovered = alice_ok(f"skagent ssh recover {shlex.quote(line)} 2>/dev/null").strip()
        assert recovered == line, recovered
        assert counts() == before, (before, counts())
        assert line in listed()

    with subtest("a machine that never knew the key derives the same one from its descriptor alone"):
        stop_agent("skagent-destinations")
        machine.succeed(f"mv {state} {state}.before")
        start_agent("skagent-fresh")
        units.append("skagent-fresh")
        assert "ssh-mldsa44-ed25519" not in listed()
        only_descriptor = line.split()[2]
        before = counts()
        status, out = touching(f"skagent ssh recover {only_descriptor}", 1)
        assert status == 0, out
        assert out.splitlines()[0].split()[:3] == line.split()[:3], (out, line)
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        logged_in("pq.pub")
        # The same id without the type is the ssh-ed25519 key of that id:
        # another salt, another answer, and its key isn't the composite's
        # Ed25519 half, the last 32 bytes of either key's blob.
        classic = only_descriptor.replace(":mldsa44-ed25519:", ":")
        status, out = touching(f"skagent ssh recover {classic}", 1)
        assert status == 0, out
        other = out.splitlines()[0]
        assert re.fullmatch(rf"ssh-ed25519 AAAA\S+ {re.escape(classic)}", other), other
        composite = base64.b64decode(line.split()[1])
        assert len(composite) == 4 + 19 + 4 + 1344, len(composite)
        assert base64.b64decode(other.split()[1])[-32:] != composite[-32:]

    if "${hostType}" == "mldsa87-p384":
        with subtest("migrate a login to 87, sign and recover it without relying on the old key"):
            status, out = touching("skagent ssh new --type mldsa87-p384 --comment " + "x" * 256, 1)
            assert status == 0, out
            new_line = out.splitlines()[0]
            assert new_line.startswith("ssh-mldsa87-p384 AAAA") and new_line in listed()
            alice_ok(f"echo {shlex.quote(new_line)} > ~/next.pub && cat ~/next.pub >> ~/.ssh/authorized_keys")
            assert fingerprint("next.pub") in alice_ok("ssh-add -l")
            assert line.split()[1] in alice_ok("${pkgs.openssh}/bin/ssh-add -L")
            assert new_line.split()[1] in alice_ok("skagent git-signing-key next.pub")
            trial = "ssh -S none -o PreferredAuthentications=publickey -o PubkeyAcceptedAlgorithms=ssh-mldsa87-p384 -o IdentitiesOnly=yes -i ~/next.pub localhost true"
            status, out = touching(trial, 1)
            assert status == 0, out
            assert f"MLDSA87-P384 {fingerprint('next.pub')}" in machine.succeed("journalctl --no-pager -o cat | grep 'Accepted publickey for alice'")
            status, out = touching(f"ssh -A {pq_login} {shlex.quote(trial)}", 2)
            assert status == 0, out
            unbound("skagent-fresh")
            alice_ok('echo "alice $(cat ~/next.pub)" > ~/allowed')
            touch()
            alice_ok("ssh-keygen -Y sign -f ~/next.pub -n test < ~/msg > ~/next.sig")
            alice_ok("ssh-keygen -Y verify -f ~/allowed -I alice -n test -s ~/next.sig < ~/msg")
            assert alice("ssh-keygen -Y verify -f ~/allowed -I alice -n test -s ~/one.sig < ~/msg")[0] != 0
            assert alice(trial)[0] != 0, "login without user presence"

        with subtest("Git selects the full composite key through defaultKeyCommand and verifies the commit"):
            primary = fingerprint("next.pub")
            alice_ok(
                "git init -q ~/repo && cd ~/repo && git config user.name alice"
                " && git config user.email alice@example.com && git config gpg.format ssh"
                " && git config gpg.ssh.program ${ssh}/bin/ssh-keygen"
                " && git config gpg.ssh.defaultKeyCommand 'skagent git-signing-key'"
                f" && git config skagent.signingKey {primary}"
                " && git config gpg.ssh.allowedSignersFile ~/allowed"
            )
            touch()
            alice_ok("git -C ~/repo commit -q -S --allow-empty -m signed")
            assert primary in alice_ok("git -C ~/repo verify-commit HEAD")

        with subtest("authorize a second authenticator before retiring the old login"):
            # Never copy the first key's state. Only one device is present at
            # a time, so each trial has to use that device and its own PIN.
            machine.succeed("touch /run/primary-away")
            machine.wait_until_fails("fido2-token -L | grep -F 'test key one' >/dev/null")
            machine.succeed(
                "systemd-run --unit spare --setenv SKAGENT_TESTKEY_PIN=${sparePin}"
                " ${testkey}/bin/skagent-testkey --touch file --touch-file ${touchFile}"
                " --touch-timeout 5 --name 'independent spare' --serial 22222222"
            )
            machine.wait_until_succeeds("fido2-token -L | grep -F 'independent spare' >/dev/null")
            machine.succeed("echo ${sparePin} > ${answerFile}")
            status, out = touching("skagent ssh new --create-credential --type mldsa87-p384 --comment spare", 2)
            assert status == 0, out
            spare_line = out.splitlines()[0]
            alice_ok(f"echo {shlex.quote(spare_line)} > ~/spare.pub && cat ~/spare.pub >> ~/.ssh/authorized_keys")
            spare = fingerprint("spare.pub")
            assert spare != primary
            spare_trial = trial.replace("next.pub", "spare.pub")
            touch()
            alice_ok(spare_trial)
            assert f"MLDSA87-P384 {spare}" in machine.succeed("journalctl --no-pager -o cat | grep 'Accepted publickey for alice'")
            alice_ok("cat ~/next.pub ~/spare.pub > ~/.ssh/authorized_keys")
            assert alice(login_command("pq.pub"))[0] != 0
            alice_ok("skagent ssh export ~/next.json")
            exported = json.loads(alice_ok("cat ~/next.json"))
            saved_lines = {k["fingerprint"]: k["line"] for k in exported["keys"]
                           if k["algorithm"] == "ssh-mldsa87-p384" and k["verified"] and not k["removed"]}
            assert saved_lines == {primary: new_line, spare: spare_line}
            alice_ok("ssh-add -d ~/next.pub")
            assert new_line not in listed() and new_line in alice_ok("skagent ssh list --removed")
            stop_agent("skagent-fresh")

        def restored_keys() -> dict[str, dict]:
            inventory = json.loads(alice_ok("skagent status --json 2>/dev/null"))
            return {k["fingerprint"]: k for device in inventory["security_keys"] for k in device["derived_keys"]}

        with subtest("empty state: the spare can't recover the primary and must prove its own configured key"):
            alice_ok("mv ~/.local/state/skagent/default ~/previous-instance")
            policy = "".join(
                f'[keys."{fp}"]\nderived = "{saved_lines[fp]}"\nsecurity-key = "{serial}"\ndestinations = ["localhost"]\n'
                for fp, serial in [(primary, 11111111), (spare, 22222222)]
            )
            alice_ok(f"printf %s {shlex.quote(policy)} > ${socketDir}/restored.toml")
            start_agent("skagent-fresh", "--config ${socketDir}/restored.toml")
            assert "ssh-mldsa87-p384" not in listed()
            restore = f"skagent ssh recover {shlex.quote(saved_lines[primary])}"
            status, out = touching(restore, 1)
            assert status != 0 and "derives another key than the line's" in journal("skagent-fresh"), out
            assert "ssh-mldsa87-p384" not in listed()
            assert json.loads(alice_ok("skagent load --json"))["derived_keys"] == 1
            restored = restored_keys()
            assert set(restored) == {spare} and restored[spare]["unchecked"]
            spare_touches = journal("spare").count("touch requested")
            touch()
            alice_ok(spare_trial)
            assert journal("spare").count("touch requested") == spare_touches + 1
            assert not restored_keys()[spare]["unchecked"]
            assert alice("ssh-keygen -Y sign -f ~/spare.pub -n test < ~/msg")[0] != 0
            assert journal("spare").count("touch requested") == spare_touches + 1

        with subtest("the original authenticator restores its own fingerprint and the same destination policy"):
            machine.succeed("systemctl stop spare")
            machine.wait_until_fails("fido2-token -L | grep -F 'independent spare' >/dev/null")
            machine.succeed("echo ${pin} > ${answerFile} && rm /run/primary-away")
            machine.wait_until_succeeds("fido2-token -L | grep -F 'test key one' >/dev/null")
            status, out = touching(restore, 1)
            assert status == 0 and new_line in out.splitlines(), out
            restored = restored_keys()
            assert set(restored) == {primary, spare} and restored[primary]["line"] == new_line
            assert all(not k["unchecked"] and k["destinations"] == ["localhost"] for k in restored.values())
            before = touches()
            touch()
            alice_ok(trial)
            assert touches() == before + 1
            before = counts()
            assert alice("ssh-keygen -Y sign -f ~/next.pub -n test < ~/msg")[0] != 0
            assert counts() == before

    with subtest("a listing ssh reads whole: more keys than fit into 256 KiB leave the last ones out"):
        # 181 post-quantum keys, more than skagent makes now, in a file as an
        # agent before could have written it: read whole, listed as far as
        # ssh reads, never all refused.
        stop_agent("skagent-fresh")
        entry = machine.succeed(f"cat {state}").split("public-key = ")[0].split("[[key]]")[1]
        status, lines = alice(
            'for i in $(seq 181); do ssh-keygen -q -t mldsa44-ed25519 -N "" -C "" -f ~/many'
            " && cat ~/many.pub && rm ~/many ~/many.pub; done"
        )
        assert status == 0, lines
        publics = lines.split()
        publics = [" ".join(publics[i:i + 2]) for i in range(0, len(publics), 2)]
        assert len(publics) == 181, len(publics)
        machine.succeed(f"echo 'version = 1' > {state}")
        for start in range(0, 181, 20):
            chunk = "".join(
                f'[[key]]{entry}public-key = "{public}"\ncomment = "skagent:v1:portable:touch:mldsa44-ed25519:{index:032x}"\n'
                for index, public in enumerate(publics[start:start + 20], start)
            )
            machine.succeed(f"printf %s {shlex.quote(chunk)} >> {state}")
        start_agent("skagent-many")
        units.append("skagent-many")
        status, out = alice("ssh-add -l")
        assert status == 0, out
        shown = len(out.splitlines())
        assert 170 < shown < 181, (shown, out[:200])
        assert "left keys out of the listing" in journal("skagent-many")
        assert "can't read the derived SSH keys" not in journal("skagent-many")
        stop_agent("skagent-many")

    with subtest("PINs never reach the journal"):
        for unit in units:
            assert "${pin}" not in messages(unit) and "${sparePin}" not in messages(unit), unit
  '';
}
