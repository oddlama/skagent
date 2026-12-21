# SSH signatures in `skagent batch`, end to end: a derived key of the
# policy touch and an sk key with `touch-logins = "batch"`, stock ssh against a
# real sshd. One touch for each key, on a prompt that names the batch;
# members waiting for the first; --signatures; every way a batch ends;
# signed data, the popup and forwarded logins, which a batch doesn't serve.
#
# SSH signatures in `skagent batch` with a derived key of the policy touch and
# an sk key with `touch-logins = "batch"` against sshd: one touch for each key
# on a prompt that names the batch (a typed PIN, or a cached PIN's
# confirmation; a no ends the request), logins at once waiting for the first,
# the sk key signing with `up=false`, signed data following
# `touch-signatures`, `--signatures` refusing the next one and `--files`
# serving none, the notification's count, every end while the command waits
# (Stop, forget, `--for`, an unplug), keys removed and added back while the
# batch runs, forwarded logins, two isolated instances,
# `touch-logins = "always"`, and the popup's grant and key kind. The same
# scenarios run with stock SSH and the default Ed25519 key, then with the
# pinned upstream SSH and an ML-DSA-87/P-384 key. Don't replace the stock run.
{
  pkgs,
  package,
  testkey,
  next ? false,
}:
let
  openssh = if next then import ./openssh-pq.nix pkgs else pkgs.openssh;
  algorithm = if next then "ssh-mldsa87-p384" else "ssh-ed25519";
  common = import ./common.nix { inherit pkgs; };
  pin = "246810";
  socketDir = "/run/skagent-alice";
  socket = "${socketDir}/skagent/default/ssh.sock";
  controlSocket = "${socketDir}/skagent/default/control.sock";
  touchFile = "/run/testkey-touch";
  answerFile = "${socketDir}/pin";
  promptLog = "${socketDir}/prompts";
  popupLog = "${socketDir}/log";
  # What askpass answers a confirmation with, while it exists: yes without.
  confirmFile = "${socketDir}/confirm";
  # While this exists, the test key is unplugged, keeping its credentials.
  unpluggedFile = "/run/testkey-unplugged";
  notifications = common.notificationSetup socketDir;
  notificationLog = "${socketDir}/notifications";
  askpass = "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=${pin}";
  # What alice's commands need to find the agent.
  environment = "XDG_RUNTIME_DIR=${socketDir} SSH_AUTH_SOCK=${socket}";

  ssh = "ssh -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o BatchMode=yes";
  # What batches run, installed in alice's home so the prompts name them
  # by short commands.
  scripts = {
    # Logs in with the key $1, $2 times.
    logins = ''
      for i in $(seq "$2"); do
        ${ssh} -i ~/"$1" localhost echo "logged-in $i" || exit 1
      done
    '';
    # Three logins with the key $1 at once.
    at-once = ''
      for i in 1 2 3; do
        ${ssh} -i ~/"$1" localhost echo "at-once $i" > ~/at-once-$i 2>&1 &
      done
      wait
      cat ~/at-once-1 ~/at-once-2 ~/at-once-3
    '';
    # Signs ~/msg with the key $1, $2 times.
    signs = ''
      for i in $(seq "$2"); do
        ssh-keygen -Y sign -f ~/"$1" -n test < ~/msg > /dev/null || exit 1
      done
      echo signed
    '';
    # Logs in with each key named, says so, and logs in with the last once
    # more once told to.
    gated = ''
      rm -f ~/first
      for key in "$@"; do
        ${ssh} -i ~/"$key" localhost echo "first $key" || exit 1
      done
      touch ~/first
      while [ ! -e ~/go ]; do sleep 0.1; done
      for key; do last=$key; done
      ${ssh} -i ~/"$last" localhost echo second
    '';
    # Logs in with each key named, says so, and once told to, with each
    # again.
    twice = ''
      rm -f ~/first
      for key in "$@"; do
        ${ssh} -i ~/"$key" localhost echo "first $key" || exit 1
      done
      touch ~/first
      while [ ! -e ~/go ]; do sleep 0.1; done
      for key in "$@"; do
        ${ssh} -i ~/"$key" localhost echo "second $key" || exit 1
      done
    '';
    # Logs in twice with the key $1, and from there with it again, through
    # the agent it forwards.
    forwarded = ''
      for i in 1 2; do
        ${ssh} -A -i ~/"$1" localhost "${ssh} -i ~/$1 localhost echo inner $i" || exit 1
      done
    '';
  };
  installScripts = pkgs.lib.concatStringsSep "\n" (
    pkgs.lib.mapAttrsToList (
      name: text:
      "install -m 0755 -o alice -g users ${pkgs.writeShellScript name text} /home/alice/${name}"
    ) scripts
  );
in
pkgs.testers.runNixOSTest {
  name = if next then "skagent-ssh-batch-mldsa87" else "skagent-ssh-batch";

  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      package
      testkey
      common.fakeNotifications
      common.fakePopup
      common.testAskpass
      pkgs.libfido2
      openssh
    ];
    programs.ssh.package = openssh;
    services.openssh = {
      enable = true;
      package = openssh;
    };
    security.polkit.enable = true;
    # A logind session for alice: PINs are only cached, and batches only
    # kept, while lock and sleep can be watched.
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
        # Without the time of day, whose microseconds may spell a PIN.
        return re.sub(r"T\d\d:\d\d:\d\d\.\d+Z", "", journal(unit))

    def touches() -> int:
        return journal("testkey").count("touch requested")

    def prompts() -> int:
        return machine.succeed("cat ${promptLog} 2>/dev/null || true").count("Enter PIN")

    def confirmations() -> list[str]:
        return [line for line in machine.succeed("cat ${promptLog} 2>/dev/null || true").splitlines() if line.startswith("Use ")]

    def latest_prompt() -> str:
        return machine.succeed("tail -n 1 ${promptLog}").strip()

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
        return f"${ssh} -i ~/{key} localhost echo logged-in"

    def notified() -> list[str]:
        return machine.succeed("cat ${notificationLog} 2>/dev/null || true").splitlines()

    def start_agent(unit: str, *args: str, popup: bool = False, config: str = "config.toml", instance: str = "default") -> None:
        socket = f"${socketDir}/skagent/{instance}/ssh.sock"
        prompt = "--popup /run/current-system/sw/bin/fake-popup" if popup else "--askpass /run/current-system/sw/bin/test-askpass"
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice --setenv SKAGENT_INSTANCE={instance}"
            " --setenv DBUS_SESSION_BUS_ADDRESS=${notifications.address}"
            " --setenv SKAGENT_TEST_ANSWER_FILE=${answerFile}"
            " --setenv SKAGENT_TEST_ASKPASS_LOG=${promptLog}"
            " --setenv SKAGENT_TEST_CONFIRM_FILE=${confirmFile}"
            " --setenv SKAGENT_TEST_POPUP_DIR=${socketDir}"
            f" --setenv XDG_RUNTIME_DIR=${socketDir} ${package}/bin/skagent serve --no-pairing --no-touch-notification"
            f" {prompt} --config ${socketDir}/{config} {' '.join(args)}"
        )
        machine.wait_for_file(socket)
        retry(lambda _last_try: "machine sleeps (logind)" in journal(unit), timeout_seconds=10)
        alice_ok(f"SSH_AUTH_SOCK={socket} ssh-add ~/id_sk")

    def stop_agent(unit: str) -> None:
        machine.succeed(f"systemctl stop {unit}")
        machine.wait_until_fails("test -e ${socket}")
        machine.wait_until_fails("test -e ${controlSocket}")

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("sshd.service")
    machine.wait_until_succeeds("loginctl show-user alice -p Sessions --value | grep . >/dev/null")
    machine.succeed(
        "systemd-run --unit testkey --setenv SKAGENT_TESTKEY_PIN=${pin}"
        " ${testkey}/bin/skagent-testkey --touch file --touch-file ${touchFile}"
        " --touch-timeout 3 --name 'test key one' --unplugged-file ${unpluggedFile}"
    )
    machine.wait_until_succeeds("fido2-token -L | grep -F 'test key one' >/dev/null")
    machine.succeed("install -d -m 0700 -o alice -g users ${socketDir}")
    machine.succeed("install -m 0600 -o alice -g users /dev/null ${answerFile}")
    machine.succeed("echo ${pin} > ${answerFile}")
    machine.succeed("${builtins.elemAt notifications.start 0}")
    machine.wait_for_file("${socketDir}/bus")
    machine.succeed("${builtins.elemAt notifications.start 1}")
    machine.wait_until_succeeds("${notifications.ready}")
    machine.succeed("""
    ${installScripts}
    """)

    with subtest("a derived key and an sk key with touch-logins = batch, for sshd"):
        # The sk key: verify-required, and sshd takes its signatures
        # without the present flag.
        touch()
        alice_ok(
            "${askpass} ssh-keygen -q -t ed25519-sk -O resident -O verify-required"
            " -O application=ssh:batch -N ''' -C alice@batch -f ~/id_sk"
        )
        alice_ok("install -d -m 700 ~/.ssh && echo \"no-touch-required,verify-required $(cat ~/id_sk.pub)\" > ~/.ssh/authorized_keys")
        sk = alice_ok("ssh-keygen -lf ~/id_sk.pub").split()[1]
        alice_ok(
            f"printf '[keys.\"%s\"]\\ntouch-logins = \"batch\"\\ntouch-signatures = \"batch\"\\n' '{sk}'"
            " > ${socketDir}/config.toml"
        )
        alice_ok("echo hello > ~/msg")
        start_agent("skagent")
        status, out = touching("skagent ssh new ${pkgs.lib.optionalString next "--type mldsa87-p384 "}--create-credential --comment batched", 2)
        assert status == 0, out
        public_line = out.splitlines()[0]
        assert public_line.startswith("${algorithm} "), public_line
        alice_ok(f"echo {shlex.quote(public_line)} > ~/derived.pub && cat ~/derived.pub >> ~/.ssh/authorized_keys")
        # Outside a batch: a touch each, and the host key accepted.
        for key in ["derived.pub", "id_sk.pub"]:
            status, out = touching(login_command(key), 1)
            assert status == 0 and "logged-in" in out, out

    batched = '"./logins derived.pub 3" asks for without a touch, for up to 10 minutes (a batch)'

    with subtest("a derived key's logins in a batch take one touch, on a prompt that names the batch"):
        alice_ok("skagent forget")
        before = counts()
        status, out = touching("skagent batch -- ./logins derived.pub 3", 1)
        assert status == 0 and out.count("logged-in") == 3, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        prompted = latest_prompt()
        assert prompted.startswith("Enter PIN for batched") and f", and then sign the logins {batched}" in prompted, prompted
        agent_log = journal("skagent")
        assert "the batch started for the key" in agent_log, agent_log
        assert agent_log.count("signed in a batch with its seed, without a touch") == 2, agent_log
        # The command is done, and the batch with it: a touch again.
        touched_before = touches()
        status, out = touching(login_command("derived.pub"), 1)
        assert status == 0 and touches() == touched_before + 1, out

    with subtest("logins at once wait for the first one's touch, and a cached PIN asks to confirm the batch"):
        asked = len(confirmations())
        before = counts()
        status, out = touching("skagent batch -- ./at-once derived.pub", 1)
        assert status == 0 and out.count("at-once") == 3, out
        assert counts() == (before[0], before[1] + 1), (before, counts())
        said = confirmations()
        assert len(said) == asked + 1 and '"./at-once derived.pub" asks for without a touch' in said[-1], said

    with subtest("an sk key with touch-logins = batch signs its batch's further logins with up=false"):
        before = counts()
        status, out = touching("skagent batch -- ./logins id_sk.pub 3", 1)
        assert status == 0 and out.count("logged-in") == 3, out
        assert counts() == (before[0] + 1, before[1] + 1), (before, counts())
        assert "signed in a batch, without a touch" in journal("skagent")

    with subtest("signed data follows touch-signatures: a touch each for the derived key, one for the sk key"):
        asked = len(confirmations())
        before = counts()
        status, out = touching("skagent batch -- ./signs derived.pub 2", 2)
        assert status == 0 and "signed" in out, out
        assert counts() == (before[0], before[1] + 2), (before, counts())
        assert len(confirmations()) == asked, confirmations()
        before = counts()
        status, out = touching("skagent batch -- ./signs id_sk.pub 3", 1)
        assert status == 0 and "signed" in out, out
        assert counts()[1] == before[1] + 1, (before, counts())

    with subtest("a batch for a number of signatures refuses its command's next one, and one for files serves none"):
        before = counts()
        status, out = touching("skagent batch --signatures 2 -- ./logins derived.pub 3", 1)
        assert status != 0 and out.count("logged-in") == 2, out
        assert counts()[1] == before[1] + 1, (before, counts())
        assert "refused to sign: the batch made the signatures it was started for" in journal("skagent")
        retry(lambda _last_try: any(line.endswith("./logins derived.pub 3 | Ended: 2 of 2 signatures made. The command's further ones are refused.") for line in notified()), timeout_seconds=10)
        assert "up to 2 of the logins" in confirmations()[-1], confirmations()[-1]
        # A batch for files: logins are ordinary, a touch each.
        before = counts()
        status, out = touching("skagent batch --files 1 -- ./logins derived.pub 2", 2)
        assert status == 0 and out.count("logged-in") == 2, out
        assert counts()[1] == before[1] + 2, (before, counts())

    with subtest("the batch's notification counts its signatures"):
        machine.succeed("rm -f /home/alice/go")
        background("skagent batch -- ./gated derived.pub")
        touched()
        machine.wait_for_file("/home/alice/first")
        retry(lambda _last_try: any(re.search(r"skagent batch: ./gated derived.pub \| 1 signature made without a touch", line) for line in notified()), timeout_seconds=10)
        alice_ok("touch ~/go")
        status, out = finished()
        assert status == 0 and "second" in out, out

    def shown_for(command: str) -> int:
        """How many notifications were shown for the batch of `command`."""
        return len([line for line in notified() if line.startswith("notify ") and f"skagent batch: {command} |" in line])

    def ended(options: str, action: str, reason: str, after: int = 1) -> None:
        """A batch's first login; then `action` ends it while its command waits; then the command's next login takes a touch (`after` touches)."""
        machine.succeed("rm -f /home/alice/go /home/alice/first")
        logged = journal("skagent").count("the batch ended")
        shown = shown_for("./gated derived.pub")
        background(f"skagent batch {options} -- ./gated derived.pub")
        touched()
        machine.wait_for_file("/home/alice/first")
        # Pressed in the batch's own notification, once it shows.
        retry(lambda _last_try: shown_for("./gated derived.pub") > shown, timeout_seconds=10)
        if action:
            machine.succeed(action)
        retry(lambda _last_try: journal("skagent").count("the batch ended") > logged, timeout_seconds=15)
        assert f"reason={reason}" in journal("skagent").split("the batch ended")[-1].splitlines()[0], journal("skagent")
        machine.succeed("rm -f ${unpluggedFile}")
        alice_ok("touch ~/go")
        for _ in range(after):
            touched()
        status, out = finished()
        assert status == 0 and "second" in out, out

    with subtest("a batch ends with Stop, skagent forget, its time and an unplug, and its next login takes a touch"):
        ended("", "echo stop > ${notificationLog}.press", "stopped by the user")
        ended("", "su - alice -c 'XDG_RUNTIME_DIR=${socketDir} skagent forget'", "PINs were dropped (lock, sleep or a request to forget them)")
        ended("--for 4s", "", "its time is up")
        # Plugged in again, it is picked by a touch: nothing tells it is the same key.
        ended("", "touch ${unpluggedFile}", "the security key was unplugged", after=2)

    with subtest("removing a key lets go of what the batch keeps for it, and the batch goes on"):
        # Since the replug the sk key's security key is picked by a touch, once.
        status, out = touching(login_command("id_sk.pub"), 2)
        assert status == 0 and "logged-in" in out, out
        machine.succeed("rm -f /home/alice/go /home/alice/first")
        background("skagent batch -- ./twice derived.pub id_sk.pub")
        touched()
        touched()
        machine.wait_for_file("/home/alice/first")
        agent_log = journal("skagent")
        started, ended_before = agent_log.count("the batch started for the key"), agent_log.count("the batch ended")
        # Both removed while the command waits, and added again.
        alice_ok("ssh-add -d ~/derived.pub && ssh-add -d ~/id_sk.pub")
        alice_ok(f"skagent ssh recover {shlex.quote(alice_ok('cat ~/derived.pub').strip())}")
        alice_ok("ssh-add ~/id_sk")
        before = counts()
        alice_ok("touch ~/go")
        # The batch kept nothing for them any more: a touch each, and the
        # PIN their removal dropped; the batch goes on and starts again.
        touched()
        touched()
        status, out = finished()
        assert status == 0 and out.count("second") == 2, out
        assert counts() == (before[0] + 2, before[1] + 2), (before, counts())
        agent_log = journal("skagent")
        assert agent_log.count("the batch started for the key") == started + 2, agent_log
        assert agent_log.count("the batch ended") == ended_before, "the batch ended"

    with subtest("a removal that can't be written down still lets go of what the batch keeps for the key"):
        state = "/home/alice/.local/state/skagent/default/ssh.toml"
        machine.succeed("rm -f /home/alice/go /home/alice/first")
        background("skagent batch -- ./gated derived.pub")
        touched()
        machine.wait_for_file("/home/alice/first")
        saved = machine.succeed(f"cat {state}")
        # Changed under the agent: it writes nothing into it, and the key
        # stays.
        alice_ok(f"echo '# changed' >> {state}")
        status, out = alice("ssh-add -d ~/derived.pub")
        assert status != 0, out
        assert "changed since skagent read it" in journal("skagent")
        assert "batched" in alice_ok("ssh-add -L")
        # Holding nothing: the command's next login takes a touch.
        alice_ok("touch ~/go")
        touched()
        status, out = finished()
        assert status == 0 and "second" in out, out
        # As it was: the agent writes into it again.
        alice_ok(f"printf %s {shlex.quote(saved)} > {state}")

    with subtest("forwarded logins are never a batch's"):
        before = counts()
        # The first login, and each login from there.
        status, out = touching("skagent batch -- ./forwarded derived.pub", 3)
        assert status == 0 and out.count("inner") == 2, out
        assert counts()[1] == before[1] + 3, (before, counts())

    with subtest("a no to the batch's confirmation ends the request, before the key is asked"):
        machine.succeed("echo no > ${confirmFile}")
        before = counts()
        status, out = alice("skagent batch -- ./logins derived.pub 1")
        assert status != 0, out
        assert counts() == before, (before, counts())
        machine.succeed("rm ${confirmFile}")

    with subtest("independent instances never inherit keys or grants"):
        start_agent("skagent-second", instance="second")
        assert public_line not in alice_ok("SKAGENT_INSTANCE=second skagent ssh list")
        assert public_line in alice_ok("SKAGENT_INSTANCE=second skagent --instance default ssh list")
        assert public_line not in alice_ok("skagent --instance second ssh list")
        machine.fail("test -e /home/alice/.local/state/skagent/second/ssh.toml")
        machine.succeed("systemctl stop skagent-second")

    with subtest("a derived key with touch-logins = always is never a batch's"):
        stop_agent("skagent")
        derived = alice_ok("ssh-keygen -lf ~/derived.pub").split()[1]
        alice_ok(f"printf '[keys.\"%s\"]\\ntouch-logins = \"always\"\\n' '{derived}' > ${socketDir}/always.toml")
        start_agent("skagent-always", config="always.toml")
        before = counts()
        status, out = touching("skagent batch -- ./logins derived.pub 2", 2)
        assert status == 0 and out.count("logged-in") == 2, out
        assert counts()[1] == before[1] + 2, (before, counts())
        assert "the batch started for the key" not in journal("skagent-always")
        stop_agent("skagent-always")

    with subtest("a signature the batch granted whose PIN went idle asks for the PIN alone, naming the batch"):
        sk = alice_ok("ssh-keygen -lf ~/id_sk.pub").split()[1]
        start_agent("skagent-idle", f"--pin-policy fingerprint={sk},idle=3s")
        machine.succeed("rm -f /home/alice/go /home/alice/first")
        before = counts()
        background("skagent batch -- ./gated id_sk.pub")
        touched()
        machine.wait_for_file("/home/alice/first")
        # The PIN goes idle while the command waits.
        machine.sleep(5)
        alice_ok("touch ~/go")
        status, out = finished()
        assert status == 0 and "second" in out, out
        # Two PINs, and one touch: the batch's.
        assert counts() == (before[0] + 2, before[1] + 1), (before, counts())
        prompted = latest_prompt()
        assert 'without a touch: you started the batch for "./gated id_sk.pub" with this key' in prompted, prompted
        assert "then touch" not in prompted, prompted
        stop_agent("skagent-idle")

    with subtest("with a PIN policy that keeps no PIN, no batch keeps anything, and no prompt offers one"):
        start_agent("skagent-uncached", "--pin-lifetime 0")
        for key in ["derived.pub", "id_sk.pub"]:
            before = counts()
            status, out = touching(f"skagent batch -- ./logins {key} 2", 2)
            assert status == 0 and out.count("logged-in") == 2, out
            # The PIN and a touch, each time.
            assert counts() == (before[0] + 2, before[1] + 2), (key, before, counts())
            assert "(a batch)" not in latest_prompt(), latest_prompt()
        agent_log = journal("skagent-uncached")
        assert "the key's PIN policy keeps no PIN, so nothing is kept" in agent_log, agent_log
        assert "the batch started for the key" not in agent_log, agent_log
        stop_agent("skagent-uncached")

    with subtest("in the popup, the first login's card names the batch, its touch starts it, and the further logins show nothing"):
        start_agent("skagent-popup", popup=True)
        mark = len(machine.succeed("cat ${popupLog} 2>/dev/null || true").splitlines())
        before = counts()
        status, out = touching("skagent batch -- ./logins derived.pub 3", 1)
        assert status == 0 and out.count("logged-in") == 3, out
        assert counts()[1] == before[1] + 1, (before, counts())
        shown = [json.loads(entry) for entry in machine.succeed("cat ${popupLog}").splitlines()[mark:] if entry.startswith("{")]
        states = [message["state"] for message in shown if message["type"] == "show"]
        assert [popup_state["name"] for popup_state in states] == ["finding", "pin", "touch", "signed"], states
        for popup_state in states[1:]:
            # The login is what is asked; the batch is on the card.
            assert popup_state["request"]["kind"] == "login", popup_state
            kind = popup_state["key"]["kind"]
            assert kind["algorithm"] == "${algorithm}" and kind["touch"] == "every-signature", kind
            assert kind.get("post_quantum", False) == ${if next then "True" else "False"}, kind
            assert popup_state["key"]["fingerprint"] == derived, popup_state
            granted = popup_state["grant"]["what"]
            assert granted["kind"] == "batch", popup_state
            assert granted["of"] == {"kind": "signatures", "scope": {"logins": True}}, popup_state
            assert granted["command"]["words"] == ["./logins", "derived.pub", "3"], popup_state
        # Who asked: the batch's command, with the batch in front of it.
        command = states[1]["request"]["by"]["command"]
        assert command["wrappers"][:2] == ["skagent", "batch"], command
        assert "the batch started for the key" in journal("skagent-popup")

    with subtest("in the popup, a batch whose number is reached says so, with its command, and stays"):
        mark = len(machine.succeed("cat ${popupLog}").splitlines())
        before = counts()
        status, out = touching("skagent batch --signatures 1 -- ./logins derived.pub 2", 1)
        assert out.count("logged-in") == 1, out
        assert counts()[1] == before[1] + 1, (before, counts())
        shown = [json.loads(entry) for entry in machine.succeed("cat ${popupLog}").splitlines()[mark:] if entry.startswith("{")]
        failed = [message["state"] for message in shown if message["type"] == "show" and message["state"]["name"] == "failed"]
        assert failed and failed[-1]["reason"] == "batch-used-up", shown
        assert failed[-1]["used_up"] == {"of": "signatures", "count": 1, "command": {"words": ["./logins", "derived.pub", "2"]}}, failed
        stop_agent("skagent-popup")

    with subtest("PINs never reach the journal"):
        for unit in ["skagent", "skagent-second", "skagent-always", "skagent-idle", "skagent-uncached", "skagent-popup"]:
            assert "${pin}" not in messages(unit), unit
  '';
}
